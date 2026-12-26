//! Protected named check runner with sanitized env, zero-`unsafe` process-group timeout
//! cleanup (`process-wrap`), `RegexSet` secret redaction, and `ConfinedDir` log reads.

use crate::model::{env_get, sha256_hex, ConfinedDir, LinchpinError, Result};
use process_wrap::std::{ChildWrapper, CommandWrap, ProcessGroup};
use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, LazyLock};
use std::time::{Duration, Instant};
use uuid::Uuid;

const KEEP_BYTES: usize = 256 * 1024;
const TAIL_BYTES: usize = 4096;
const ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "TZ",
    "TMPDIR",
    "XDG_CACHE_HOME",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "VIRTUAL_ENV",
    "JAVA_HOME",
    "GOROOT",
    "GOPATH",
    "GOCACHE",
    "GOMODCACHE",
    "GOTOOLCHAIN",
    "PYTHONPATH",
];

static NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$").unwrap());
static SENSITIVE_SET: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new([
        r"(?i)(password|passwd|token|secret|credential)",
        r"(?i)(api[_.-]?key|x-api-key|private[ _-]?key)",
        r"(?i)(authorization|bearer\s|(set-)?cookie\s*:)",
        r"\bA[KS]IA[0-9A-Z]{16}\b",
        r"://[^/\s]+@",
        r"(?i)(github_pat_|gh[pousr]_|-----BEGIN(?:\s|$))",
    ])
    .unwrap()
});
static KEY_ONLY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(password|passwd|token|secret|credential|api[_.-]?key|x-api-key|authorization|(set-)?cookie)\s*[:=]\s*$").unwrap()
});

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CheckSpec {
    pub argv: Vec<String>,
    #[serde(default = "default_timeout")]
    pub timeout: u64,
}

fn default_timeout() -> u64 {
    120
}

#[derive(Debug, Deserialize)]
struct PlanDoc {
    checks: BTreeMap<String, CheckSpec>,
}

pub fn runs_dir() -> PathBuf {
    if let Some(d) = env_get("RUNS") {
        return PathBuf::from(d);
    }
    let home = env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(home).join(".local/state/linchpin/runs")
}

fn validate_names(names: &[String], specs: &BTreeMap<String, CheckSpec>) -> Result<()> {
    if names.is_empty() || names.len() > 32 {
        return Err(LinchpinError::Usage(
            "select 1..32 distinct checks".to_string(),
        ));
    }
    let uniq: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    if uniq.len() != names.len() {
        return Err(LinchpinError::Usage(
            "select 1..32 distinct checks".to_string(),
        ));
    }
    for n in names {
        if !NAME_RE.is_match(n) || !specs.contains_key(n) {
            return Err(LinchpinError::Usage(format!(
                "invalid or unknown check name: {n:?}"
            )));
        }
    }
    Ok(())
}

pub fn load_plan_bytes(
    raw: &[u8],
    names: &[String],
) -> Result<(String, BTreeMap<String, CheckSpec>)> {
    let text = std::str::from_utf8(raw)
        .map_err(|e| LinchpinError::Usage(format!("plan is not valid UTF-8: {e}")))?;
    let val: toml::Value = toml::from_str(text)
        .map_err(|e| LinchpinError::Usage(format!("invalid TOML plan: {e}")))?;
    let table = val
        .as_table()
        .ok_or_else(|| LinchpinError::Usage("expected [checks.NAME] tables".to_string()))?;
    if table.len() != 1 || !table.contains_key("checks") {
        return Err(LinchpinError::Usage(
            "expected [checks.NAME] tables".to_string(),
        ));
    }
    let doc: PlanDoc = toml::from_str(text)
        .map_err(|e| LinchpinError::Usage(format!("invalid check definition: {e}")))?;
    validate_names(names, &doc.checks)?;
    for (name, spec) in &doc.checks {
        if !NAME_RE.is_match(name) {
            return Err(LinchpinError::Usage(format!(
                "invalid check name: {name:?}"
            )));
        }
        if spec.argv.is_empty() || spec.argv.iter().any(|s| s.is_empty() || s.contains('\0')) {
            return Err(LinchpinError::Usage(format!(
                "{name} requires an argv array of nonempty strings"
            )));
        }
        if !(1..=3600).contains(&spec.timeout) {
            return Err(LinchpinError::Usage(format!(
                "{name} timeout must be an integer from 1 to 3600"
            )));
        }
    }
    Ok((sha256_hex(raw), doc.checks))
}

pub fn load_plan(path: &Path, names: &[String]) -> Result<(String, BTreeMap<String, CheckSpec>)> {
    load_plan_bytes(&fs::read(path)?, names)
}

fn sanitized_env() -> BTreeMap<String, String> {
    ENV_ALLOWLIST
        .iter()
        .filter_map(|k| env::var(k).ok().map(|v| ((*k).to_string(), v)))
        .collect()
}

fn redact_text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut in_pem = false;
    let mut redact_next = false;
    text.lines()
        .map(|l| {
            let trimmed = l.trim();
            if l.contains("-----BEGIN ") || l.contains("-----BEGIN\t") || trimmed == "-----BEGIN" {
                in_pem = true;
                redact_next = false;
                "[REDACTED]"
            } else if in_pem {
                if l.contains("-----END") {
                    in_pem = false;
                }
                "[REDACTED]"
            } else if redact_next && !trimmed.is_empty() {
                redact_next = false;
                "[REDACTED]"
            } else if SENSITIVE_SET.is_match(l) {
                redact_next = KEY_ONLY_RE.is_match(l);
                "[REDACTED]"
            } else {
                redact_next = false;
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn redact_tail(bytes: &[u8]) -> (String, bool) {
    let redacted = redact_text(bytes);
    let truncated = bytes.len() > TAIL_BYTES || redacted.len() > TAIL_BYTES;
    let slice = if redacted.len() > TAIL_BYTES {
        let mut start = redacted.len() - TAIL_BYTES;
        while start < redacted.len() && !redacted.is_char_boundary(start) {
            start += 1;
        }
        &redacted[start..]
    } else {
        redacted.as_str()
    };
    (slice.to_string(), truncated)
}

pub struct CommandOutcome {
    pub status: String,
    pub exit_code: Option<i32>,
    pub output: Vec<u8>,
    pub truncated: bool,
    pub duration_ms: u128,
}

struct ProcessGroupGuard {
    child: Box<dyn ChildWrapper>,
    reaped: bool,
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Runs `argv` directly (no shell) inside a dedicated POSIX process group via `process-wrap`.
/// Zero `unsafe` code; avoids post-reap `killpg` PID reuse and detaches `setsid` pipe holders on timeout.
pub fn run_isolated_command(
    argv: &[String],
    cwd: Option<&Path>,
    timeout_secs: u64,
) -> Result<CommandOutcome> {
    if argv.is_empty() {
        return Err(LinchpinError::Usage("empty command argv".to_string()));
    }
    let start = Instant::now();
    let mut wrap = CommandWrap::with_new(&argv[0], |cmd| {
        cmd.args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear()
            .envs(sanitized_env());
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
    });
    wrap.wrap(ProcessGroup::leader());
    let mut guard = ProcessGroupGuard {
        child: wrap
            .spawn()
            .map_err(|e| LinchpinError::Io(format!("spawn {}: {e}", argv[0])))?,
        reaped: false,
    };
    let mut stdout = guard.child.stdout().take().expect("stdout piped");
    let mut stderr = guard.child.stderr().take().expect("stderr piped");
    let (tx_out, rx_out) = mpsc::channel();
    let (tx_err, rx_err) = mpsc::channel();
    let t_out = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        let _ = tx_out.send(buf);
    });
    let t_err = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        let _ = tx_err.send(buf);
    });
    let deadline = start + Duration::from_secs(timeout_secs);
    let (mut status_str, mut exit_code) = loop {
        match guard.child.try_wait()? {
            Some(status) => {
                guard.reaped = true;
                let st = if status.success() { "pass" } else { "fail" };
                break (st.to_string(), status.code());
            }
            None if Instant::now() >= deadline => {
                let _ = guard.child.kill();
                let _ = guard.child.wait();
                guard.reaped = true;
                break ("timeout".to_string(), None);
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    let recv_bounded = |rx: &mpsc::Receiver<Vec<u8>>| -> (Vec<u8>, bool) {
        let rem = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(rem) {
            Ok(buf) => (buf, false),
            Err(mpsc::RecvTimeoutError::Timeout) => (Vec::new(), true),
            Err(mpsc::RecvTimeoutError::Disconnected) => (Vec::new(), false),
        }
    };
    let (mut combined, mut out_to) = recv_bounded(&rx_out);
    let (mut tail_err, mut err_to) = recv_bounded(&rx_err);
    if out_to || err_to {
        status_str = "timeout".to_string();
        exit_code = None;
        // Terminate any lingering same-group grandchildren holding stdout/stderr open.
        let _ = guard.child.kill();
        if out_to {
            if let Ok(b) = rx_out.recv_timeout(Duration::from_millis(300)) {
                combined = b;
                out_to = false;
            }
        }
        if err_to {
            if let Ok(b) = rx_err.recv_timeout(Duration::from_millis(300)) {
                tail_err = b;
                err_to = false;
            }
        }
    }
    // Detach reader threads still blocked on `setsid` grandchildren so timeout returns promptly.
    if !out_to {
        let _ = t_out.join();
    }
    if !err_to {
        let _ = t_err.join();
    }
    combined.extend_from_slice(&tail_err);
    // Redact over the full buffer before truncating so PEM BEGIN markers cannot be trimmed off.
    let mut output = redact_text(&combined).into_bytes();
    let truncated = combined.len() > KEEP_BYTES || output.len() > KEEP_BYTES;
    if output.len() > KEEP_BYTES {
        let mut keep_start = output.len() - KEEP_BYTES;
        while keep_start < output.len() && (output[keep_start] & 0xC0) == 0x80 {
            keep_start += 1;
        }
        output.drain(..keep_start);
    }
    Ok(CommandOutcome {
        status: status_str,
        exit_code,
        output,
        truncated,
        duration_ms: start.elapsed().as_millis(),
    })
}

fn git_checkout_info() -> Value {
    let commit = Command::new("git")
        .args(["--no-optional-locks", "rev-parse", "--verify", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    let dirty = Command::new("git")
        .args(["--no-optional-locks", "status", "--porcelain"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| !o.stdout.is_empty());
    json!({"commit": commit, "dirty": dirty})
}

pub fn run_selected_in(
    names: &[String],
    plan_sha256: &str,
    specs: &BTreeMap<String, CheckSpec>,
    dry_run: bool,
    runs_root: &Path,
) -> Result<Value> {
    validate_names(names, specs)?;
    if dry_run {
        let planned: Vec<Value> = names
            .iter()
            .map(|n| json!({"name": n, "argv": specs[n].argv, "timeout": specs[n].timeout}))
            .collect();
        return Ok(json!({
            "dry_run": true,
            "plan_sha256": plan_sha256,
            "checks": planned,
            "status": "dry_run",
        }));
    }
    let run_id = Uuid::new_v4().simple().to_string();
    let dir = runs_root.join(&run_id);
    fs::create_dir_all(&dir)?;
    let mut results = Vec::new();
    let mut overall = "pass";
    for name in names {
        let spec = &specs[name];
        let out = run_isolated_command(&spec.argv, None, spec.timeout)?;
        let log_file = format!("{name}.log");
        fs::write(dir.join(&log_file), &out.output)?;
        if out.status != "pass" {
            overall = "fail";
        }
        results.push(json!({
            "name": name,
            "status": out.status,
            "exit_code": out.exit_code,
            "duration_ms": out.duration_ms as u64,
            "truncated": out.truncated,
            "log": log_file,
        }));
    }
    let git = git_checkout_info();
    let record = json!({
        "run_id": run_id,
        "plan_sha256": plan_sha256,
        "commit": git["commit"],
        "dirty": git["dirty"],
        "status": overall,
        "checks": results,
    });
    fs::write(dir.join("run.json"), serde_json::to_vec_pretty(&record)?)?;
    Ok(record)
}

pub fn run_selected(
    names: &[String],
    plan_sha256: &str,
    specs: &BTreeMap<String, CheckSpec>,
    dry_run: bool,
) -> Result<Value> {
    run_selected_in(names, plan_sha256, specs, dry_run, &runs_dir())
}

pub fn read_results_in(run_id: &str, check_names: &[String], runs_root: &Path) -> Result<Value> {
    if !run_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || run_id.is_empty()
    {
        return Err(LinchpinError::Usage(format!("invalid run_id: {run_id:?}")));
    }
    let dir = runs_root.join(run_id);
    let confined =
        ConfinedDir::open(&dir).map_err(|_| LinchpinError::NotFound(format!("run {run_id}")))?;
    let raw = confined
        .read_to_string("run.json")
        .map_err(|_| LinchpinError::NotFound(format!("run {run_id}")))?;
    let mut doc: Value = serde_json::from_str(&raw)?;
    if !check_names.is_empty() {
        let wanted: BTreeSet<&str> = check_names.iter().map(String::as_str).collect();
        if let Some(arr) = doc.get_mut("checks").and_then(Value::as_array_mut) {
            for item in arr.iter_mut() {
                let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                if wanted.contains(name) {
                    if let Some(log_p) = item.get("log").and_then(Value::as_str) {
                        let rel = if Path::new(log_p).is_absolute() {
                            Path::new(log_p)
                                .strip_prefix(confined.root())
                                .ok()
                                .and_then(Path::to_str)
                                .ok_or_else(|| {
                                    LinchpinError::Usage(format!(
                                        "check log path escapes run directory: {log_p:?}"
                                    ))
                                })?
                        } else {
                            log_p
                        };
                        let bytes = confined.read(rel)?;
                        let (tail, tail_trunc) = redact_tail(&bytes);
                        item["tail"] = json!(tail);
                        item["tail_truncated"] = json!(tail_trunc);
                    }
                }
            }
        }
    }
    Ok(doc)
}

pub fn read_results(run_id: &str, check_names: &[String]) -> Result<Value> {
    read_results_in(run_id, check_names, &runs_dir())
}

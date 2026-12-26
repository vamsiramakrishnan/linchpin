//! Protected named check runner with sanitized env, process-group timeout cleanup, and log redaction.

use crate::model::{env_get, sha256_hex, LinchpinError, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;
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
static SENSITIVE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(password|passwd|token|secret|api[_.-]?key|x-api-key|private[ _-]?key|credential|authorization|bearer\s|(set-)?cookie\s*:|\bA[KS]IA[0-9A-Z]{16}\b|://[^/\s]+@|github_pat_|gh[pousr]_|-----BEGIN)",
    )
    .unwrap()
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

pub fn load_plan(path: &Path, names: &[String]) -> Result<(String, BTreeMap<String, CheckSpec>)> {
    let raw = fs::read(path)?;
    let text = std::str::from_utf8(&raw)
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
    Ok((sha256_hex(&raw), doc.checks))
}

fn sanitized_env() -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for key in ENV_ALLOWLIST {
        if let Ok(val) = env::var(key) {
            out.insert((*key).to_string(), val);
        }
    }
    out
}

fn redact_tail(bytes: &[u8]) -> (String, bool) {
    let text = String::from_utf8_lossy(bytes);
    let mut in_pem = false;
    let redacted = text
        .lines()
        .map(|l| {
            if l.contains("-----BEGIN ") {
                in_pem = true;
                "[REDACTED]"
            } else if in_pem {
                if l.contains("-----END ") {
                    in_pem = false;
                }
                "[REDACTED]"
            } else if SENSITIVE_RE.is_match(l) {
                "[REDACTED]"
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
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

fn kill_group(pid: i32) {
    #[allow(unsafe_code)]
    // SAFETY: pid belongs to our spawned child's dedicated process group created by setpgid(0, 0).
    unsafe {
        let _ = libc::killpg(pid, libc::SIGKILL);
    }
}

pub fn run_isolated_command(
    argv: &[String],
    cwd: Option<&Path>,
    timeout_secs: u64,
) -> Result<CommandOutcome> {
    if argv.is_empty() {
        return Err(LinchpinError::Usage("empty command argv".to_string()));
    }
    let start = Instant::now();
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .envs(sanitized_env());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    #[allow(unsafe_code)]
    // SAFETY: setpgid(0, 0) is async-signal-safe per POSIX.1-2008 and allocates nothing.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| LinchpinError::Io(format!("spawn {}: {e}", argv[0])))?;
    let pid = child.id() as i32;
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let (tx_out, rx_out) = std::sync::mpsc::channel();
    let (tx_err, rx_err) = std::sync::mpsc::channel();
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
        match child.try_wait()? {
            Some(status) => {
                let code = status.code();
                let st = if status.success() { "pass" } else { "fail" };
                break (st.to_string(), code);
            }
            None if Instant::now() >= deadline => {
                kill_group(pid);
                let _ = child.wait();
                break ("timeout".to_string(), None);
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    let recv_bounded = |rx: &std::sync::mpsc::Receiver<Vec<u8>>| -> (Vec<u8>, bool) {
        let rem = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(rem) {
            Ok(buf) => (buf, false),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => (Vec::new(), true),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => (Vec::new(), false),
        }
    };
    let (mut combined, out_to) = recv_bounded(&rx_out);
    let (err_bytes, err_to) = recv_bounded(&rx_err);
    if out_to || err_to {
        status_str = "timeout".to_string();
        exit_code = None;
    }
    // Always terminate any lingering grandchildren holding process-group resources.
    kill_group(pid);
    if out_to {
        combined = rx_out
            .recv_timeout(Duration::from_millis(500))
            .unwrap_or_default();
    }
    let tail_err = if err_to {
        rx_err
            .recv_timeout(Duration::from_millis(500))
            .unwrap_or_default()
    } else {
        err_bytes
    };
    let _ = t_out.join();
    let _ = t_err.join();
    combined.extend_from_slice(&tail_err);
    let truncated = combined.len() > KEEP_BYTES;
    if truncated {
        let keep_start = combined.len() - KEEP_BYTES;
        combined.drain(..keep_start);
    }
    Ok(CommandOutcome {
        status: status_str,
        exit_code,
        output: combined,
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

pub fn run_selected(
    names: &[String],
    plan_sha256: &str,
    specs: &BTreeMap<String, CheckSpec>,
    dry_run: bool,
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
    let dir = runs_dir().join(&run_id);
    fs::create_dir_all(&dir)?;
    let mut results = Vec::new();
    let mut overall = "pass";
    for name in names {
        let spec = &specs[name];
        let out = run_isolated_command(&spec.argv, None, spec.timeout)?;
        let log_file = format!("{name}.log");
        let log_path = dir.join(&log_file);
        fs::write(&log_path, &out.output)?;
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

pub fn read_results(run_id: &str, check_names: &[String]) -> Result<Value> {
    if !run_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || run_id.is_empty()
    {
        return Err(LinchpinError::Usage(format!("invalid run_id: {run_id:?}")));
    }
    let dir = runs_dir().join(run_id);
    let raw = fs::read_to_string(dir.join("run.json"))
        .map_err(|_| LinchpinError::NotFound(format!("run {run_id}")))?;
    let dir_canon = dir
        .canonicalize()
        .map_err(|_| LinchpinError::NotFound(format!("run {run_id}")))?;
    let mut doc: Value = serde_json::from_str(&raw)?;
    if !check_names.is_empty() {
        let wanted: BTreeSet<&str> = check_names.iter().map(String::as_str).collect();
        if let Some(arr) = doc.get_mut("checks").and_then(Value::as_array_mut) {
            for item in arr.iter_mut() {
                let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                if wanted.contains(name) {
                    if let Some(log_p) = item.get("log").and_then(Value::as_str) {
                        let resolved = if Path::new(log_p).is_absolute() {
                            let c = Path::new(log_p).canonicalize().map_err(|_| {
                                LinchpinError::Usage(format!("invalid check log path: {log_p:?}"))
                            })?;
                            if !c.starts_with(&dir_canon) {
                                return Err(LinchpinError::Usage(format!(
                                    "check log path escapes run directory: {log_p:?}"
                                )));
                            }
                            c
                        } else {
                            crate::model::safe_join(&dir_canon, log_p)?
                        };
                        if let Ok(bytes) = fs::read(&resolved) {
                            let (tail, tail_trunc) = redact_tail(&bytes);
                            item["tail"] = json!(tail);
                            item["tail_truncated"] = json!(tail_trunc);
                        }
                    }
                }
            }
        }
    }
    Ok(doc)
}

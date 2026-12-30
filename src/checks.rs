//! Protected named check runner with sanitized env, zero-`unsafe` process-group timeout
//! cleanup (`process-wrap`), `RegexSet` secret redaction, and `ConfinedDir` log reads.

use crate::model::{env_get, sha256_hex, ConfinedDir, LinchpinError, Result};
use process_wrap::std::{ChildWrapper, CommandWrap, ProcessGroup};
use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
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

#[expect(
    clippy::expect_used,
    reason = "compile-time constant regex literal verified by tests"
)]
static NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$").expect("valid static regex literal")
});
#[expect(
    clippy::expect_used,
    reason = "compile-time constant regex literal verified by tests"
)]
static SENSITIVE_SET: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new([
        r"(?i)(password|passwd|token|secret|credential)",
        r"(?i)(api[_.-]?key|x-api-key|private[ _-]?key)",
        r"(?i)(authorization|bearer\s|(set-)?cookie\s*:)",
        r"\bA[KS]IA[0-9A-Z]{16}\b",
        r"://[^/\s]+@",
        r"(?i)(github_pat_|gh[pousr]_|-----BEGIN(?:\s|$))",
    ])
    .expect("valid static regex set literal")
});
#[expect(
    clippy::expect_used,
    reason = "compile-time constant regex literal verified by tests"
)]
static KEY_ONLY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(password|passwd|token|secret|credential|api[_.-]?key|x-api-key|authorization|(set-)?cookie)\s*[:=]\s*$").expect("valid static regex literal")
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

fn sanitized_env(more: &[&str]) -> BTreeMap<String, String> {
    ENV_ALLOWLIST
        .iter()
        .chain(more)
        .filter_map(|k| env::var(k).ok().map(|v| ((*k).to_string(), v)))
        .collect()
}

const READ_CHUNK: usize = 8 * 1024;
const LONG_LINE_LIMIT: usize = 64 * 1024;
const OVERLAP_BYTES: usize = 128;

fn redact_line<'a>(l: &'a str, in_pem: &mut bool, redact_next: &mut bool) -> &'a str {
    let trimmed = l.trim();
    if l.contains("-----BEGIN ") || l.contains("-----BEGIN\t") || trimmed == "-----BEGIN" {
        *in_pem = true;
        *redact_next = false;
        "[REDACTED]"
    } else if *in_pem {
        if l.contains("-----END") {
            *in_pem = false;
        }
        "[REDACTED]"
    } else if *redact_next && !trimmed.is_empty() {
        *redact_next = false;
        "[REDACTED]"
    } else if SENSITIVE_SET.is_match(l) {
        *redact_next = KEY_ONLY_RE.is_match(l);
        "[REDACTED]"
    } else {
        *redact_next = false;
        l
    }
}

/// The text without lines that may hold something secret.
pub(crate) fn redact_text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut in_pem = false;
    let mut redact_next = false;
    text.lines()
        .map(|l| redact_line(l, &mut in_pem, &mut redact_next))
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Default)]
struct BoundedOutput {
    tail: Vec<u8>,
    raw_bytes: usize,
    redacted_bytes: usize,
}

struct BoundedRedactor {
    tail: VecDeque<u8>,
    line_buf: Vec<u8>,
    emitted_any_line: bool,
    in_pem: bool,
    redact_next: bool,
    streaming_long: bool,
    long_redacted: bool,
    long_ended_pem: bool,
    long_overlap: Vec<u8>,
    long_emitted_tail: VecDeque<u8>,
    long_raw_len: usize,
    raw_bytes: usize,
    redacted_bytes: usize,
}

impl BoundedRedactor {
    fn new() -> Self {
        Self {
            tail: VecDeque::new(),
            line_buf: Vec::new(),
            emitted_any_line: false,
            in_pem: false,
            redact_next: false,
            streaming_long: false,
            long_redacted: false,
            long_ended_pem: false,
            long_overlap: Vec::new(),
            long_emitted_tail: VecDeque::new(),
            long_raw_len: 0,
            raw_bytes: 0,
            redacted_bytes: 0,
        }
    }

    fn push_tail(&mut self, bytes: &[u8]) {
        self.redacted_bytes = self.redacted_bytes.saturating_add(bytes.len());
        if bytes.len() >= KEEP_BYTES {
            self.tail.clear();
            self.tail.extend(&bytes[bytes.len() - KEEP_BYTES..]);
        } else {
            let excess = (self.tail.len() + bytes.len()).saturating_sub(KEEP_BYTES);
            if excess > 0 {
                self.tail.drain(..excess);
            }
            self.tail.extend(bytes);
        }
    }

    fn push_deque_capped(d: &mut VecDeque<u8>, bytes: &[u8]) {
        if bytes.len() >= KEEP_BYTES {
            d.clear();
            d.extend(&bytes[bytes.len() - KEEP_BYTES..]);
        } else {
            let excess = (d.len() + bytes.len()).saturating_sub(KEEP_BYTES);
            if excess > 0 {
                d.drain(..excess);
            }
            d.extend(bytes);
        }
    }

    fn emit_line_bytes(&mut self, bytes: &[u8]) {
        if self.emitted_any_line {
            self.push_tail(b"\n");
        }
        self.push_tail(bytes);
        self.emitted_any_line = true;
    }

    fn emit_line_tail_deque(&mut self, d: &mut VecDeque<u8>, orig_len: usize) {
        if self.emitted_any_line {
            self.push_tail(b"\n");
        }
        if orig_len >= KEEP_BYTES {
            self.redacted_bytes = self.redacted_bytes.saturating_add(orig_len);
            let (a, b) = d.as_slices();
            self.tail.clear();
            self.tail.extend(a);
            self.tail.extend(b);
        } else {
            let (a, b) = d.as_slices();
            let a_vec = a.to_vec();
            let b_vec = b.to_vec();
            self.push_tail(&a_vec);
            self.push_tail(&b_vec);
        }
        d.clear();
        self.emitted_any_line = true;
    }

    fn update_overlap(&mut self, combined: &[u8]) {
        let start = combined.len().saturating_sub(OVERLAP_BYTES);
        self.long_overlap.clear();
        self.long_overlap.extend_from_slice(&combined[start..]);
    }

    fn enter_streaming_long(&mut self) {
        let text = String::from_utf8_lossy(&self.line_buf);
        if text.contains("-----BEGIN ")
            || text.contains("-----BEGIN\t")
            || text.trim_start() == "-----BEGIN"
        {
            self.in_pem = true;
            self.redact_next = false;
            self.long_redacted = true;
            self.long_ended_pem = false;
        } else if self.in_pem {
            self.long_redacted = true;
            self.long_ended_pem = text.contains("-----END");
        } else if (self.redact_next && !text.trim().is_empty()) || SENSITIVE_SET.is_match(&text) {
            self.redact_next = false;
            self.long_redacted = true;
        } else {
            self.long_redacted = false;
            self.long_emitted_tail.clear();
            Self::push_deque_capped(&mut self.long_emitted_tail, &self.line_buf);
            self.long_raw_len = self.line_buf.len();
        }
        let start = self.line_buf.len().saturating_sub(OVERLAP_BYTES);
        self.long_overlap.clear();
        self.long_overlap.extend_from_slice(&self.line_buf[start..]);
        self.line_buf.clear();
        self.streaming_long = true;
    }

    fn feed_streaming_long(&mut self, seg: &[u8]) {
        for chunk in seg.chunks(LONG_LINE_LIMIT) {
            let mut win_bytes = Vec::with_capacity(self.long_overlap.len() + chunk.len());
            win_bytes.extend_from_slice(&self.long_overlap);
            win_bytes.extend_from_slice(chunk);
            let win = String::from_utf8_lossy(&win_bytes);
            if self.long_redacted {
                if self.in_pem && !self.long_ended_pem && win.contains("-----END") {
                    self.long_ended_pem = true;
                }
            } else if win.contains("-----BEGIN ") || win.contains("-----BEGIN\t") {
                self.in_pem = true;
                self.redact_next = false;
                self.long_redacted = true;
                self.long_ended_pem = win.contains("-----END");
                self.long_emitted_tail.clear();
            } else if SENSITIVE_SET.is_match(&win) {
                self.redact_next = false;
                self.long_redacted = true;
                self.long_emitted_tail.clear();
            } else {
                self.long_raw_len = self.long_raw_len.saturating_add(chunk.len());
                Self::push_deque_capped(&mut self.long_emitted_tail, chunk);
            }
            self.update_overlap(&win_bytes);
        }
    }

    fn push_line_bytes(&mut self, mut seg: &[u8]) {
        while !seg.is_empty() {
            if self.streaming_long {
                self.feed_streaming_long(seg);
                return;
            }
            let avail = LONG_LINE_LIMIT.saturating_sub(self.line_buf.len());
            if seg.len() <= avail {
                self.line_buf.extend_from_slice(seg);
                return;
            }
            self.line_buf.extend_from_slice(&seg[..avail]);
            seg = &seg[avail..];
            self.enter_streaming_long();
        }
    }

    fn finish_line(&mut self) {
        if self.streaming_long {
            if self.long_redacted {
                if self.in_pem && self.long_ended_pem {
                    self.in_pem = false;
                }
                self.emit_line_bytes(b"[REDACTED]");
            } else {
                if self.long_emitted_tail.back() == Some(&b'\r') {
                    self.long_emitted_tail.pop_back();
                    self.long_raw_len = self.long_raw_len.saturating_sub(1);
                }
                let mut d = std::mem::take(&mut self.long_emitted_tail);
                let orig_len = self.long_raw_len;
                self.emit_line_tail_deque(&mut d, orig_len);
            }
            self.streaming_long = false;
            self.long_redacted = false;
            self.long_ended_pem = false;
            self.long_overlap.clear();
            self.long_raw_len = 0;
        } else {
            if self.line_buf.last() == Some(&b'\r') {
                self.line_buf.pop();
            }
            let raw = std::mem::take(&mut self.line_buf);
            let text = String::from_utf8_lossy(&raw);
            let redacted = redact_line(&text, &mut self.in_pem, &mut self.redact_next);
            self.emit_line_bytes(redacted.as_bytes());
        }
    }

    fn push_chunk(&mut self, chunk: &[u8]) {
        self.raw_bytes = self.raw_bytes.saturating_add(chunk.len());
        let mut rest = chunk;
        while let Some(pos) = rest.iter().position(|&b| b == b'\n') {
            self.push_line_bytes(&rest[..pos]);
            self.finish_line();
            rest = &rest[pos + 1..];
        }
        self.push_line_bytes(rest);
    }

    fn finish(mut self) -> BoundedOutput {
        if !self.line_buf.is_empty() || self.streaming_long {
            self.finish_line();
        }
        BoundedOutput {
            tail: self.tail.into_iter().collect(),
            raw_bytes: self.raw_bytes,
            redacted_bytes: self.redacted_bytes,
        }
    }
}

/// Everything as it is, up to the same size.
fn read_stream_raw<R: Read>(mut reader: R) -> BoundedOutput {
    let mut out = BoundedOutput::default();
    let mut buf = [0u8; READ_CHUNK];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.raw_bytes = out.raw_bytes.saturating_add(n);
                out.tail.extend_from_slice(&buf[..n]);
                if out.tail.len() > 2 * KEEP_BYTES {
                    out.tail.drain(..out.tail.len() - KEEP_BYTES);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    out
}

fn read_stream_bounded<R: Read>(mut reader: R) -> BoundedOutput {
    let mut redactor = BoundedRedactor::new();
    let mut buf = [0u8; READ_CHUNK];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => redactor.push_chunk(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    redactor.finish()
}

fn read_stream<R: Read>(reader: R, raw: bool) -> BoundedOutput {
    if raw {
        read_stream_raw(reader)
    } else {
        read_stream_bounded(reader)
    }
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
    run_program(argv, cwd, timeout_secs, &[], &[], false)
}

/// [`run_isolated_command`] for a program whose output Linchpin reads. It can get more of the
/// environment: `pass` names variables to hand on, and `set` gives new ones.
///
/// The output is as the program printed it. A line that looks like a secret can be the one that
/// matters, so call [`redact_text`] before showing any of it, and not before reading it.
pub(crate) fn run_isolated_command_raw(
    argv: &[String],
    cwd: Option<&Path>,
    timeout_secs: u64,
    pass: &[&str],
    set: &[(&str, &str)],
) -> Result<CommandOutcome> {
    run_program(argv, cwd, timeout_secs, pass, set, true)
}

fn run_program(
    argv: &[String],
    cwd: Option<&Path>,
    timeout_secs: u64,
    pass: &[&str],
    set: &[(&str, &str)],
    raw: bool,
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
            .envs(sanitized_env(pass))
            .envs(set.iter().copied());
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
    let stdout = guard
        .child
        .stdout()
        .take()
        .ok_or_else(|| LinchpinError::Io("child stdout pipe unavailable".to_string()))?;
    let stderr = guard
        .child
        .stderr()
        .take()
        .ok_or_else(|| LinchpinError::Io("child stderr pipe unavailable".to_string()))?;
    let (tx_out, rx_out) = mpsc::channel();
    let (tx_err, rx_err) = mpsc::channel();
    let t_out = std::thread::spawn(move || {
        let _ = tx_out.send(read_stream(stdout, raw));
    });
    let t_err = std::thread::spawn(move || {
        let _ = tx_err.send(read_stream(stderr, raw));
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
    let recv_bounded = |rx: &mpsc::Receiver<BoundedOutput>| -> (BoundedOutput, bool) {
        let rem = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(rem) {
            Ok(out) => (out, false),
            Err(mpsc::RecvTimeoutError::Timeout) => (BoundedOutput::default(), true),
            Err(mpsc::RecvTimeoutError::Disconnected) => (BoundedOutput::default(), false),
        }
    };
    let (mut out_res, mut out_to) = recv_bounded(&rx_out);
    let (mut err_res, mut err_to) = recv_bounded(&rx_err);
    if out_to || err_to {
        status_str = "timeout".to_string();
        exit_code = None;
        // Terminate any lingering same-group grandchildren holding stdout/stderr open.
        let _ = guard.child.kill();
        if out_to {
            if let Ok(b) = rx_out.recv_timeout(Duration::from_millis(300)) {
                out_res = b;
                out_to = false;
            }
        }
        if err_to {
            if let Ok(b) = rx_err.recv_timeout(Duration::from_millis(300)) {
                err_res = b;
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
    let raw_total = out_res.raw_bytes.saturating_add(err_res.raw_bytes);
    let sep_len = usize::from(!out_res.tail.is_empty() && !err_res.tail.is_empty());
    let red_total = out_res
        .redacted_bytes
        .saturating_add(err_res.redacted_bytes)
        .saturating_add(sep_len);
    let mut output = out_res.tail;
    if !err_res.tail.is_empty() {
        if !output.is_empty() {
            output.push(b'\n');
        }
        output.extend_from_slice(&err_res.tail);
    }
    let truncated = raw_total > KEEP_BYTES || red_total > KEEP_BYTES;
    if output.len() > KEEP_BYTES {
        output.drain(..output.len() - KEEP_BYTES);
    }
    if truncated {
        let mut keep_start = 0;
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedCheck {
    pub name: String,
    pub argv: Vec<String>,
    pub timeout: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRunEntry {
    pub name: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub truncated: bool,
    pub log: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CheckRunRecord {
    DryRun {
        dry_run: bool,
        plan_sha256: String,
        checks: Vec<PlannedCheck>,
        status: String,
    },
    Executed {
        run_id: String,
        plan_sha256: String,
        commit: Option<String>,
        dirty: Option<bool>,
        status: String,
        checks: Vec<CheckRunEntry>,
    },
}

impl CheckRunRecord {
    pub fn status(&self) -> &str {
        match self {
            Self::DryRun { status, .. } | Self::Executed { status, .. } => status,
        }
    }

    pub fn run_id(&self) -> Option<&str> {
        match self {
            Self::DryRun { .. } => None,
            Self::Executed { run_id, .. } => Some(run_id),
        }
    }
}

pub fn run_selected_in(
    names: &[String],
    plan_sha256: &str,
    specs: &BTreeMap<String, CheckSpec>,
    dry_run: bool,
    runs_root: &Path,
) -> Result<CheckRunRecord> {
    validate_names(names, specs)?;
    if dry_run {
        let planned: Vec<PlannedCheck> = names
            .iter()
            .map(|n| PlannedCheck {
                name: n.clone(),
                argv: specs[n].argv.clone(),
                timeout: specs[n].timeout,
            })
            .collect();
        return Ok(CheckRunRecord::DryRun {
            dry_run: true,
            plan_sha256: plan_sha256.to_string(),
            checks: planned,
            status: "dry_run".to_string(),
        });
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
        results.push(CheckRunEntry {
            name: name.clone(),
            status: out.status,
            exit_code: out.exit_code,
            duration_ms: out.duration_ms as u64,
            truncated: out.truncated,
            log: log_file,
        });
    }
    let git = git_checkout_info();
    let record = CheckRunRecord::Executed {
        run_id,
        plan_sha256: plan_sha256.to_string(),
        commit: git["commit"].as_str().map(String::from),
        dirty: git["dirty"].as_bool(),
        status: overall.to_string(),
        checks: results,
    };
    fs::write(dir.join("run.json"), serde_json::to_vec_pretty(&record)?)?;
    Ok(record)
}

pub fn run_selected(
    names: &[String],
    plan_sha256: &str,
    specs: &BTreeMap<String, CheckSpec>,
    dry_run: bool,
) -> Result<CheckRunRecord> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_regexes_compile_and_match() {
        assert!(NAME_RE.is_match("unit-check_1.0"));
        assert!(!NAME_RE.is_match("../escape"));
        assert!(SENSITIVE_SET.is_match("Authorization: Bearer abc"));
        assert!(KEY_ONLY_RE.is_match("password:"));
    }

    #[test]
    fn raw_output_is_kept_as_it_is_and_says_when_it_was_cut() {
        let print = |argv: &[&str]| {
            let argv: Vec<String> = argv.iter().map(|a| (*a).to_string()).collect();
            run_isolated_command_raw(&argv, None, 30, &[], &[]).unwrap()
        };
        let small = print(&["printf", "a token\\n\\nlast"]);
        assert_eq!(small.output, b"a token\n\nlast");
        assert!(!small.truncated);

        let bytes = |n: usize| print(&["head", "-c", &n.to_string(), "/dev/zero"]);
        let full = bytes(KEEP_BYTES);
        assert_eq!((full.output.len(), full.truncated), (KEEP_BYTES, false));
        for n in [KEEP_BYTES + 1, 3 * KEEP_BYTES + 1] {
            let cut = bytes(n);
            assert_eq!((cut.output.len(), cut.truncated), (KEEP_BYTES, true));
        }
    }
}

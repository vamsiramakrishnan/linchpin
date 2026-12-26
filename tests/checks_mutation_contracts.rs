//! Targeted contract tests killing all 55 killable surviving mutants in `src/checks.rs` (Phase 3D-2).
//! Note: 4 mutants are mathematically equivalent (`190:35 > -> >=` and `323:21 > -> >=` because when
//! `len == limit`, `start == 0` is a no-op; `192:21 < -> <=` and `325:26 < -> <=` because valid UTF-8
//! always ends at a char boundary before `len`), 2 are defensive unwind-only drop guards (`217:9`,
//! `217:12` in `ProcessGroupGuard::drop` — normal and timeout paths always set `reaped = true`),
//! and 2 (`193:19 += -> *=`, `326:24 += -> *=`) are expected infinite-loop timeouts.

use linchpin::checks::{
    load_plan_bytes, read_results_in, run_isolated_command, run_selected_in, runs_dir,
};
use linchpin::model::LinchpinError;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn write_run(root: &Path, run_id: &str, log_bytes: &[u8]) {
    let dir = root.join(run_id);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("c.log"), log_bytes).unwrap();
    fs::write(
        dir.join("run.json"),
        json!({"run_id": run_id, "checks": [{"name": "c", "log": "c.log"}]}).to_string(),
    )
    .unwrap();
}

#[test]
fn plan_loading_validates_timeout_default_top_level_table_names_and_argv() {
    // Omitted timeout defaults to 120 (kills 68:5 x2).
    let (sha, specs) = load_plan_bytes(
        br#"[checks.a]
argv = ["true"]
"#,
        &["a".to_string()],
    )
    .unwrap();
    assert_eq!(specs["a"].timeout, 120);

    // Extra top-level table rejected (kills 117:25).
    assert!(matches!(
        load_plan_bytes(
            br#"[checks.a]
argv = ["true"]
[other]
k = 1
"#,
            &["a".to_string()],
        ),
        Err(LinchpinError::Usage(_))
    ));

    // Empty argv, empty argv element, and NUL byte rejected (kills 131:33, 131:74).
    for bad_plan in [
        "[checks.a]\nargv = []\n",
        "[checks.a]\nargv = [\"\"]\n",
        "[checks.a]\nargv = [\"a\\u0000b\"]\n",
    ] {
        assert!(
            matches!(
                load_plan_bytes(bad_plan.as_bytes(), &["a".to_string()]),
                Err(LinchpinError::Usage(_))
            ),
            "expected Usage error for plan {bad_plan:?}"
        );
    }

    // Name count boundaries: 0 -> Err, 32 -> Ok, 33 -> Err (kills 85:5, 85:25, 85:40 x2).
    let mut plan33 = String::new();
    let names33: Vec<String> = (0..33).map(|i| format!("c{i}")).collect();
    for n in &names33 {
        plan33.push_str(&format!("[checks.{n}]\nargv = [\"true\"]\n"));
    }
    assert!(matches!(
        load_plan_bytes(plan33.as_bytes(), &[]),
        Err(LinchpinError::Usage(_))
    ));
    assert!(load_plan_bytes(plan33.as_bytes(), &names33[..32]).is_ok());
    assert!(matches!(
        load_plan_bytes(plan33.as_bytes(), &names33),
        Err(LinchpinError::Usage(_))
    ));

    // Unknown valid name and invalid regex name rejected in run_selected_in (kills 85:5, 97:33).
    let dir = TempDir::new().unwrap();
    assert!(matches!(
        run_selected_in(&["unknown".to_string()], &sha, &specs, true, dir.path()),
        Err(LinchpinError::Usage(_))
    ));
    assert!(matches!(
        run_selected_in(&["bad/name".to_string()], &sha, &specs, true, dir.path()),
        Err(LinchpinError::Usage(_))
    ));
    assert!(matches!(
        run_selected_in(&[], &sha, &specs, true, dir.path()),
        Err(LinchpinError::Usage(_))
    ));
}

#[test]
fn redact_text_and_redact_tail_enforce_pem_multiline_secret_and_utf8_4k_boundaries() {
    let dir = TempDir::new().unwrap();

    // run_id character validation (kills 422:49, 422:57, 422:62, 423:9).
    for valid in ["run-1", "run_1"] {
        write_run(dir.path(), valid, b"hello");
        assert!(read_results_in(valid, &["c".to_string()], dir.path()).is_ok());
    }
    for bad in ["", "run/1"] {
        assert!(
            matches!(
                read_results_in(bad, &["c".to_string()], dir.path()),
                Err(LinchpinError::Usage(_))
            ),
            "expected invalid run_id rejection for {bad:?}"
        );
    }

    let read_tail = |id: &str, bytes: &[u8]| -> (String, bool) {
        write_run(dir.path(), id, bytes);
        let doc = read_results_in(id, &["c".to_string()], dir.path()).unwrap();
        let item = &doc["checks"][0];
        (
            item["tail"].as_str().unwrap().to_string(),
            item["tail_truncated"].as_bool().unwrap(),
        )
    };

    // PEM header with tab and bare header must redact following lines (kills 163:72).
    for (id, body) in [
        (
            "pem-tab",
            b"-----BEGIN\tKEY\nsecret_line\n-----END".as_slice(),
        ),
        ("pem-bare", b"-----BEGIN\nsecret_line\n-----END".as_slice()),
    ] {
        let (tail, trunc) = read_tail(id, body);
        assert!(!trunc);
        assert!(!tail.contains("secret_line"), "leaked PEM body: {tail:?}");
        assert!(tail.contains("[REDACTED]"));
    }

    // Multi-line key-only secret redacts next non-empty line, keeps normal line (kills 172:38).
    // Value must not match SENSITIVE_SET keywords or line 175 masks a broken line 172.
    let (tail, _) = read_tail("ml", b"password:\nhunter2_value\nnormal");
    assert!(!tail.contains("hunter2_value"), "leaked secret: {tail:?}");
    assert!(
        tail.contains("normal"),
        "over-redacted normal line: {tail:?}"
    );

    // Exact 4096 bytes -> not truncated; small -> not truncated (kills 189:33 <, ==, >=, 189:64 <, ==, >=).
    let exact = "a".repeat(4096);
    let (tail, trunc) = read_tail("t4096", exact.as_bytes());
    assert!(!trunc);
    assert_eq!(tail.len(), 4096);
    let (tail, trunc) = read_tail("tsmall", b"hello");
    assert!(!trunc);
    assert_eq!(tail, "hello");

    // Raw > 4096, redacted <= 4096 (kills 189:46, 189:33 ==).
    let raw_big = format!("token={}", "a".repeat(4100));
    let (tail, trunc) = read_tail("traw", raw_big.as_bytes());
    assert!(trunc);
    assert_eq!(tail, "[REDACTED]");

    // Raw <= 4096, redacted > 4096 (kills 189:46, 189:64 ==, 190:35 ==, 191:40 x2).
    let red_big = format!("-----BEGIN\n{}", "a\n".repeat(1000));
    assert!(red_big.len() <= 4096);
    let (tail, trunc) = read_tail("tred", red_big.as_bytes());
    assert!(trunc);
    assert!(tail.len() <= 4096 && !tail.is_empty());

    // UTF-8 multibyte boundary at start=6 inside 'é' (kills 192:21 ==, >, 192:38, 192:41, 193:19 -=).
    let utf8 = format!("{}\u{00e9}{}", "a".repeat(5), "b".repeat(4095));
    assert_eq!(utf8.len(), 4102);
    let (tail, trunc) = read_tail("tutf8", utf8.as_bytes());
    assert!(trunc);
    assert_eq!(tail, "b".repeat(4095));
}

#[test]
fn run_isolated_command_enforces_256k_keep_bytes_utf8_boundary_and_single_pipe_timeout() {
    let py = |code: &str, timeout: u64| {
        run_isolated_command(
            &["python3".to_string(), "-c".to_string(), code.to_string()],
            None,
            timeout,
        )
        .unwrap()
    };

    // Exact 262_144 bytes -> not truncated; small -> not truncated (kills 19:31, 322:36/65 <, ==, >=).
    let exact = py("import sys; sys.stdout.write('a'*262144)", 10);
    assert_eq!(exact.status, "pass");
    assert!(!exact.truncated);
    assert_eq!(exact.output.len(), 262_144);

    let small = py("import sys; sys.stdout.write('hello')", 10);
    assert_eq!(small.status, "pass");
    assert!(!small.truncated);
    assert_eq!(small.output, b"hello");

    // Raw > 256K, redacted <= 256K (kills 322:49, 322:36 ==).
    let raw_big = py("import sys; sys.stdout.write('token='+'a'*262144)", 10);
    assert!(raw_big.truncated);
    assert_eq!(raw_big.output, b"[REDACTED]");

    // Raw <= 256K, redacted > 256K (kills 322:49, 322:65 ==, 323:21 ==, 324:43 x2).
    let red_big = py(
        "import sys; sys.stdout.write('-----BEGIN\\n'+'a\\n'*60000)",
        10,
    );
    assert!(red_big.truncated);
    assert!(red_big.output.len() <= 262_144 && !red_big.output.is_empty());
    assert!(std::str::from_utf8(&red_big.output)
        .unwrap()
        .contains("[REDACTED]"));

    // UTF-8 multibyte boundary at keep_start=6 inside 'é'
    // (kills 325:26 ==, >, 325:41, 325:64 x2, 325:72, 326:24 -=).
    let utf8 = py(
        "import sys; sys.stdout.write('a'*5+'\\u00e9'+'b'*262143)",
        10,
    );
    assert!(utf8.truncated);
    assert_eq!(
        std::str::from_utf8(&utf8.output).unwrap(),
        "b".repeat(262_143)
    );

    // Grandchild holding ONLY stderr open while parent exits 0 immediately (kills 294:15).
    let to = py(
        "import subprocess; subprocess.Popen(['sleep','2'], stdout=subprocess.DEVNULL, stdin=subprocess.DEVNULL, start_new_session=True)",
        1,
    );
    assert_eq!(to.status, "timeout");
    assert_eq!(to.exit_code, None);
}

#[test]
fn cli_check_and_results_capture_git_state_and_runs_dir() {
    assert!(!runs_dir().as_os_str().is_empty());

    let dir = TempDir::new().unwrap();
    let repo = dir.path().join("repo");
    let runs = dir.path().join("runs");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&runs).unwrap();

    for args in [
        &["init"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "test"][..],
    ] {
        assert!(Command::new("git")
            .args(args)
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
    }
    fs::write(repo.join("README"), "init\n").unwrap();
    assert!(Command::new("git")
        .args(["add", "README"])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());

    let plan = dir.path().join("quality.toml");
    fs::write(
        &plan,
        "[checks.ok]\nargv = [\"python3\", \"-c\", \"print('ok-output')\"]\ntimeout = 10\n",
    )
    .unwrap();

    // Clean repo: 40-char commit SHA, dirty == false (kills 77:5, 340:5, 351:18, 416:5).
    let out1 = Command::new(env!("CARGO_BIN_EXE_linchpin"))
        .env("LINCHPIN_RUNS", &runs)
        .current_dir(&repo)
        .args(["check", "ok", "--plan", plan.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let v1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(v1["status"], json!("pass"));
    assert_eq!(v1["commit"].as_str().unwrap().len(), 40);
    assert_eq!(v1["dirty"], json!(false));

    // Fetch stored results via CLI (kills 467:5).
    let run_id = v1["run_id"].as_str().unwrap();
    let res_out = Command::new(env!("CARGO_BIN_EXE_linchpin"))
        .env("LINCHPIN_RUNS", &runs)
        .args(["results", run_id, "--check", "ok"])
        .output()
        .unwrap();
    assert!(res_out.status.success());
    let rv: Value = serde_json::from_slice(&res_out.stdout).unwrap();
    assert!(rv["checks"][0]["tail"]
        .as_str()
        .unwrap()
        .contains("ok-output"));

    // Dirty repo: dirty == true (kills 351:18).
    fs::write(repo.join("dirty.txt"), "untracked\n").unwrap();
    let out2 = Command::new(env!("CARGO_BIN_EXE_linchpin"))
        .env("LINCHPIN_RUNS", &runs)
        .current_dir(&repo)
        .args(["check", "ok", "--plan", plan.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out2.status.success());
    let v2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(v2["dirty"], json!(true));
}

#[test]
fn isolated_command_bounds_memory_on_large_output() {
    let dir = TempDir::new().unwrap();
    let runs = dir.path().join("runs");
    let plan = dir.path().join("quality.toml");
    fs::write(
        &plan,
        r#"[checks.flood]
argv = ["python3", "-c", "import sys; chunk=b'x'*65536\nfor _ in range(512):\n sys.stdout.buffer.write(chunk); sys.stderr.buffer.write(chunk)\nsys.stdout.buffer.flush(); sys.stderr.buffer.flush()"]
timeout = 20

[checks.big_pem]
argv = ["python3", "-c", "import sys; sys.stdout.write('-----BEGIN RSA PRIVATE KEY-----\\n' + 'S'*(16*1024*1024) + '\\n-----END RSA PRIVATE KEY-----\\n')"]
timeout = 20
"#,
    )
    .unwrap();
    let measure = format!(
        r#"import json, os, resource, subprocess
env = dict(os.environ, LINCHPIN_RUNS={runs:?})
p = subprocess.run([{bin:?}, "check", "flood", "big_pem", "--plan", {plan:?}], capture_output=True, text=True, env=env)
rss_kb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
print(json.dumps({{"rc": p.returncode, "rss_kb": rss_kb, "stdout": p.stdout, "stderr": p.stderr}}))
"#,
        runs = runs.to_str().unwrap(),
        bin = env!("CARGO_BIN_EXE_linchpin"),
        plan = plan.to_str().unwrap(),
    );
    let out = Command::new("python3")
        .args(["-c", &measure])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let m: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(m["rc"], json!(0), "linchpin stderr={}", m["stderr"]);
    let rss_kb = m["rss_kb"].as_u64().unwrap();
    assert!(
        rss_kb < 48 * 1024,
        "expected peak RSS < 48 MiB on 64 MiB flood, got {rss_kb} KiB ({:.1} MiB)",
        rss_kb as f64 / 1024.0
    );
    let record: Value = serde_json::from_str(m["stdout"].as_str().unwrap()).unwrap();
    let run_id = record["run_id"].as_str().unwrap();
    assert_eq!(record["status"], json!("pass"));
    assert_eq!(record["checks"][0]["truncated"], json!(true));
    assert_eq!(record["checks"][1]["truncated"], json!(true));
    let flood_log = fs::read(runs.join(run_id).join("flood.log")).unwrap();
    assert!(flood_log.len() <= 256 * 1024);
    let pem_log = fs::read_to_string(runs.join(run_id).join("big_pem.log")).unwrap();
    assert!(pem_log.len() <= 256 * 1024);
    assert!(pem_log.contains("[REDACTED]"));
    assert!(!pem_log.contains("SSSSSS"));
}

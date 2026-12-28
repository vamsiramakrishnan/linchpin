//! Targeted contract tests killing surviving mutants in `src/oracle.rs` and verifying
//! Phase 3 CounterexampleOracle guarantees: killing known-bad mutants, reporting survivors
//! truthfully, and preserving target files on success, failure, timeout, and interruption.
//! Note: 2 mutants in `src/oracle.rs` are mathematically equivalent on POSIX/Linux:
//! - `86:64` (`&&` -> `||`): `target_in_tmp` and `parent` are both built directly beneath `tmp_root`
//!   from canonicalized relative workspace paths.
//! - `141:28` (`||` -> `&&` in `remove_pycache`): `entry.file_type()` does not follow symlinks, so
//!   symlinks still evaluate `true && true` and skip; for regular files, `fs::remove_dir_all`
//!   returns `ENOTDIR` (ignored) and `remove_pycache` hits `read_dir` error (ignored).

use linchpin::model::{sha256_hex, LinchpinError};
use linchpin::oracle::{run_oracle, OracleOptions};
use linchpin::syntax::changed_lines;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const CALC_PY: &str = "def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n";

fn write_calc(dir: &Path) -> (Vec<u8>, String) {
    let bytes = CALC_PY.as_bytes().to_vec();
    let sha = sha256_hex(&bytes);
    fs::write(dir.join("calc.py"), &bytes).unwrap();
    (bytes, sha)
}

fn assert_target_unchanged(dir: &Path, expected_bytes: &[u8], expected_sha: &str) {
    let actual = fs::read(dir.join("calc.py")).unwrap();
    assert_eq!(actual, expected_bytes, "workspace calc.py bytes changed");
    assert_eq!(
        sha256_hex(&actual),
        expected_sha,
        "workspace calc.py sha256 changed"
    );
}

#[test]
fn changed_lines_skips_blank_and_comment_lines_and_uses_1_based_indices() {
    let src = "\n// c1\n# c2\n/* c3 */\n* c4\nlet x = 1;\n";
    assert_eq!(changed_lines(None, src), BTreeSet::from([6]));
}

#[test]
fn oracle_validates_argv_rebases_node_modules_symlinks_excludes_build_dirs_and_cleans_pycache() {
    let dir = TempDir::new().unwrap();
    let work = dir.path();
    let (orig_bytes, orig_sha) = write_calc(work);

    // Empty argv and empty argv element rejected (kills 195:28).
    for bad_cmd in [vec![], vec![String::new()]] {
        assert!(matches!(
            run_oracle(&OracleOptions {
                work_dir: work,
                target_rel: "calc.py",
                cmd: &bad_cmd,
                base_file: None,
                explicit_lines: None,
                max_mutants: 4,
                timeout_secs: 10,
            }),
            Err(LinchpinError::Usage(_))
        ));
    }

    // Set up node_modules relative symlink and excluded build dirs.
    fs::create_dir_all(work.join("node_modules/pkg")).unwrap();
    fs::write(
        work.join("node_modules/pkg/index.js"),
        "module.exports = 1;\n",
    )
    .unwrap();
    fs::create_dir_all(work.join("node_modules/.bin")).unwrap();
    symlink("../pkg/index.js", work.join("node_modules/.bin/tool")).unwrap();
    for excluded in ["target", ".git", "__pycache__"] {
        fs::create_dir_all(work.join(excluded)).unwrap();
        fs::write(work.join(excluded).join("m"), "marker").unwrap();
    }
    fs::create_dir_all(work.join("sub")).unwrap();
    fs::create_dir_all(work.join("sub2")).unwrap();

    let state_file = TempDir::new().unwrap();
    let runs_log = state_file.path().join("runs.txt");
    let test_py = format!(
        r#"import os, pathlib, sys
sys.path.insert(0, os.getcwd())

# Rebased symlink must remain exact minimal relative path (kills 60:63).
link = os.readlink("node_modules/.bin/tool")
assert link == "../pkg/index.js", f"unexpected symlink target: {{link!r}}"
assert os.path.exists("node_modules/.bin/tool")

# Excluded directories must not be copied into the isolated workspace (kills 120:29, 120:47).
for d in ("target", ".git", "__pycache__"):
    assert not os.path.exists(d), f"excluded dir leaked: {{d}}"

# Baseline creates sub/__pycache__/stale.pyc and regular file sub2/__pycache__.
# Subsequent mutant runs must observe sub/__pycache__ removed (kills 141:31).
log = pathlib.Path({runs_log:?})
count = len(log.read_text().splitlines()) if log.exists() else 0
with log.open("a") as f:
    f.write(f"{{count}}\n")
if count == 0:
    os.makedirs("sub/__pycache__", exist_ok=True)
    pathlib.Path("sub/__pycache__/stale.pyc").write_bytes(b"stale")
    pathlib.Path("sub2/__pycache__").write_text("regular")
else:
    assert not os.path.exists("sub/__pycache__"), "sub/__pycache__ was not cleaned"
    assert pathlib.Path("sub2/__pycache__").is_file(), "regular file must remain intact"

import calc
assert calc.add(2, 3) == 5
assert calc.mul(3, 4) == 12
"#,
        runs_log = runs_log.to_str().unwrap(),
    );
    fs::write(work.join("test_env.py"), test_py).unwrap();

    let res = run_oracle(&OracleOptions {
        work_dir: work,
        target_rel: "calc.py",
        cmd: &["python3".to_string(), "test_env.py".to_string()],
        base_file: None,
        explicit_lines: None,
        max_mutants: 8,
        timeout_secs: 10,
    })
    .unwrap();
    assert_eq!(res["status"], "pass", "oracle failed: {res}");
    assert_eq!(res["killed"], 2);
    assert_eq!(res["survived"], 0);
    assert_target_unchanged(work, &orig_bytes, &orig_sha);
}

#[test]
fn oracle_first_error_line_extracts_error_fail_neq_and_nonblank_fallback_and_sets_fix_hints() {
    let dir = TempDir::new().unwrap();
    let work = dir.path();
    let (orig_bytes, orig_sha) = write_calc(work);

    // Kills 167:5 x2, 172:17, 173:17, 174:17, 176:43.
    for (script, expected) in [
        (
            "print('info\\nmy error here'); raise SystemExit(1)",
            "my error here",
        ),
        (
            "print('info\\nbuild fail here'); raise SystemExit(1)",
            "build fail here",
        ),
        (
            "print('info\\na !== b here'); raise SystemExit(1)",
            "a !== b here",
        ),
        (
            "print('\\n   \\nplain line'); raise SystemExit(1)",
            "plain line",
        ),
    ] {
        let res = run_oracle(&OracleOptions {
            work_dir: work,
            target_rel: "calc.py",
            cmd: &["python3".to_string(), "-c".to_string(), script.to_string()],
            base_file: None,
            explicit_lines: None,
            max_mutants: 4,
            timeout_secs: 10,
        })
        .unwrap();
        assert_eq!(res["status"], "baseline_fail");
        assert_eq!(res["baseline_error"], expected, "res={res}");
    }

    // no_mutants fix_hint (kills 306:29).
    fs::write(work.join("empty.py"), "x = 1\n").unwrap();
    let no_mut = run_oracle(&OracleOptions {
        work_dir: work,
        target_rel: "empty.py",
        cmd: &["true".to_string()],
        base_file: None,
        explicit_lines: None,
        max_mutants: 4,
        timeout_secs: 10,
    })
    .unwrap();
    assert_eq!(no_mut["status"], "no_mutants");
    assert!(no_mut["fix_hint"]
        .as_str()
        .unwrap()
        .contains("No non-equivalent"));

    // pass fix_hint is empty.
    let pass_res = run_oracle(&OracleOptions {
        work_dir: work,
        target_rel: "calc.py",
        cmd: &[
            "python3".to_string(),
            "-c".to_string(),
            "import calc; assert calc.add(2,3)==5 and calc.mul(3,4)==12".to_string(),
        ],
        base_file: None,
        explicit_lines: None,
        max_mutants: 8,
        timeout_secs: 10,
    })
    .unwrap();
    assert_eq!(pass_res["status"], "pass");
    assert_eq!(pass_res["fix_hint"], "");

    // fail fix_hint directs adding an assertion.
    let fail_res = run_oracle(&OracleOptions {
        work_dir: work,
        target_rel: "calc.py",
        cmd: &[
            "python3".to_string(),
            "-c".to_string(),
            "import calc; assert calc.add(2,3)==5".to_string(),
        ],
        base_file: None,
        explicit_lines: None,
        max_mutants: 8,
        timeout_secs: 10,
    })
    .unwrap();
    assert_eq!(fail_res["status"], "fail");
    assert!(fail_res["fix_hint"]
        .as_str()
        .unwrap()
        .contains("Add an assertion"));

    assert_target_unchanged(work, &orig_bytes, &orig_sha);
}

#[test]
fn oracle_kills_known_bad_mutants_and_restores_target_on_success() {
    let dir = TempDir::new().unwrap();
    let work = dir.path();
    let (orig_bytes, orig_sha) = write_calc(work);

    let state_dir = TempDir::new().unwrap();
    let diff_log = state_dir.path().join("diffs.txt");
    let script = format!(
        r#"import os, pathlib, sys
sys.path.insert(0, os.getcwd())
import calc

orig = {orig:?}.splitlines()
cur = pathlib.Path("calc.py").read_text().splitlines()
diffs = sum(1 for a, b in zip(orig, cur) if a != b) + abs(len(orig) - len(cur))
with pathlib.Path({log:?}).open("a") as f:
    f.write(f"{{diffs}}\n")

assert calc.add(2, 3) == 5, f"add wrong: {{calc.add(2, 3)}}"
assert calc.mul(3, 4) == 12, f"mul wrong: {{calc.mul(3, 4)}}"
"#,
        orig = CALC_PY,
        log = diff_log.to_str().unwrap(),
    );
    fs::write(work.join("test_strict.py"), script).unwrap();

    let res = run_oracle(&OracleOptions {
        work_dir: work,
        target_rel: "calc.py",
        cmd: &["python3".to_string(), "test_strict.py".to_string()],
        base_file: None,
        explicit_lines: None,
        max_mutants: 8,
        timeout_secs: 10,
    })
    .unwrap();
    assert_eq!(res["status"], "pass", "res={res}");
    assert_eq!(res["killed"], 2);
    assert_eq!(res["survived"], 0);
    let diffs: Vec<usize> = fs::read_to_string(&diff_log)
        .unwrap()
        .lines()
        .map(|l| l.parse().unwrap())
        .collect();
    assert_eq!(
        diffs,
        vec![0, 1, 1],
        "expected baseline(0) then single-line mutants(1,1) proving restore between mutants"
    );
    assert_target_unchanged(work, &orig_bytes, &orig_sha);
}

#[test]
fn oracle_reports_surviving_mutants_truthfully_and_preserves_target_on_failure() {
    let dir = TempDir::new().unwrap();
    let work = dir.path();
    let (orig_bytes, orig_sha) = write_calc(work);

    // Baseline failure leaves target untouched.
    let base_fail = run_oracle(&OracleOptions {
        work_dir: work,
        target_rel: "calc.py",
        cmd: &[
            "python3".to_string(),
            "-c".to_string(),
            "raise SystemExit(1)".to_string(),
        ],
        base_file: None,
        explicit_lines: None,
        max_mutants: 8,
        timeout_secs: 10,
    })
    .unwrap();
    assert_eq!(base_fail["status"], "baseline_fail");
    assert_target_unchanged(work, &orig_bytes, &orig_sha);

    // Weak test only checks add(), never mul(): line 5 mutant must survive truthfully.
    let weak = run_oracle(&OracleOptions {
        work_dir: work,
        target_rel: "calc.py",
        cmd: &[
            "python3".to_string(),
            "-c".to_string(),
            "import calc; assert calc.add(2, 3) == 5".to_string(),
        ],
        base_file: None,
        explicit_lines: None,
        max_mutants: 8,
        timeout_secs: 10,
    })
    .unwrap();
    assert_eq!(weak["status"], "fail", "weak={weak}");
    assert_eq!(weak["killed"], 1);
    assert_eq!(weak["survived"], 1);
    let surv = &weak["surviving_mutants"][0];
    assert_eq!(surv["line"], 5);
    assert!(surv["counterexample"]
        .as_str()
        .unwrap()
        .contains("calc.py:5"));
    assert!(!weak["fix_hint"].as_str().unwrap().is_empty());
    assert_target_unchanged(work, &orig_bytes, &orig_sha);
}

#[test]
fn oracle_kills_timed_out_mutant_and_restores_target_on_timeout() {
    let dir = TempDir::new().unwrap();
    let work = dir.path();
    let (orig_bytes, orig_sha) = write_calc(work);

    let state_dir = TempDir::new().unwrap();
    let diff_log = state_dir.path().join("diffs.txt");
    let script = format!(
        r#"import os, pathlib, sys, time
sys.path.insert(0, os.getcwd())
import calc

orig = {orig:?}.splitlines()
cur = pathlib.Path("calc.py").read_text().splitlines()
diffs = sum(1 for a, b in zip(orig, cur) if a != b) + abs(len(orig) - len(cur))
with pathlib.Path({log:?}).open("a") as f:
    f.write(f"{{diffs}}\n")

if calc.add(2, 3) != 5:
    time.sleep(5)
if calc.mul(3, 4) != 12:
    sys.exit(1)
"#,
        orig = CALC_PY,
        log = diff_log.to_str().unwrap(),
    );
    fs::write(work.join("test_timeout.py"), script).unwrap();

    let res = run_oracle(&OracleOptions {
        work_dir: work,
        target_rel: "calc.py",
        cmd: &["python3".to_string(), "test_timeout.py".to_string()],
        base_file: None,
        explicit_lines: None,
        max_mutants: 8,
        timeout_secs: 1,
    })
    .unwrap();
    assert_eq!(res["status"], "pass", "res={res}");
    assert_eq!(res["killed"], 2);
    assert_eq!(res["survived"], 0);
    let diffs: Vec<usize> = fs::read_to_string(&diff_log)
        .unwrap()
        .lines()
        .map(|l| l.parse().unwrap())
        .collect();
    assert_eq!(
        diffs,
        vec![0, 1, 1],
        "expected target restored after timeout before running next mutant"
    );
    assert_target_unchanged(work, &orig_bytes, &orig_sha);
}

#[test]
fn oracle_preserves_target_file_on_sigterm_and_sigint_interruption() {
    for sig in ["-TERM", "-INT"] {
        let dir = TempDir::new().unwrap();
        let work = dir.path();
        let (orig_bytes, orig_sha) = write_calc(work);

        let marker_dir = TempDir::new().unwrap();
        let marker = marker_dir.path().join("in_mutant");
        let script = format!(
            r#"import os, pathlib, sys, time
sys.path.insert(0, os.getcwd())
import calc

if calc.add(2, 3) != 5:
    pathlib.Path({marker:?}).write_text("started")
    time.sleep(3)
"#,
            marker = marker.to_str().unwrap(),
        );
        fs::write(work.join("test_int.py"), script).unwrap();
        let mut before_entries: Vec<_> = fs::read_dir(work)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        before_entries.sort();

        let mut child = Command::new(env!("CARGO_BIN_EXE_linchpin"))
            .args([
                "oracle",
                "--work-dir",
                work.to_str().unwrap(),
                "--target",
                "calc.py",
                "--timeout",
                "30",
                "--",
                "python3",
                "test_int.py",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while !marker.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(marker.exists(), "oracle did not reach mutant run for {sig}");

        let kill_ok = Command::new("kill")
            .args([sig, &child.id().to_string()])
            .status()
            .unwrap()
            .success();
        assert!(kill_ok, "kill {sig} failed");

        let status = child.wait().unwrap();
        assert!(!status.success(), "expected non-zero exit after {sig}");
        assert_target_unchanged(work, &orig_bytes, &orig_sha);

        let mut after_entries: Vec<_> = fs::read_dir(work)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        after_entries.sort();
        assert_eq!(
            after_entries, before_entries,
            "unexpected leftover files in workspace after {sig}"
        );
    }
}

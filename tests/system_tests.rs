//! Phase 5 end-to-end system tests driving the compiled `linchpin` binary
//! (run under `cargo test --release --test system_tests` to exercise `target/release/linchpin`).

use linchpin::model::sha256_hex;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_linchpin");
const HMAC_KEY: &str = "phase5-system-hmac-secret";
const ENV_CLEAR: &[&str] = &[
    "LINCHPIN_DB",
    "LINCHPIN_MANIFEST",
    "LINCHPIN_AUTH_POLICY",
    "LINCHPIN_USER",
    "LINCHPIN_WORKLOAD",
    "LINCHPIN_LANE",
    "LINCHPIN_WORKSPACE_ROOT",
    "LINCHPIN_HMAC_KEY",
    "LINCHPIN_RUNS",
    "LINCHPIN_RECEIPTS_DIR",
    "DEPWALK_DB",
    "DEPWALK_MANIFEST",
    "DEPWALK_AUTH_POLICY",
    "DEPWALK_USER",
    "DEPWALK_WORKLOAD",
    "DEPWALK_LANE",
    "DEPWALK_WORKSPACE_ROOT",
    "DEPWALK_HMAC_KEY",
    "DEPWALK_RUNS",
    "DEPWALK_RECEIPTS_DIR",
];

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn cli_cmd(db: &str) -> Command {
    let mut cmd = Command::new(BIN);
    for k in ENV_CLEAR {
        cmd.env_remove(k);
    }
    cmd.env("LINCHPIN_DB", db);
    cmd
}

fn run_json(cmd: &mut Command) -> (i32, Value, String) {
    let out = cmd.output().expect("spawn linchpin");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let val = serde_json::from_str(&stdout).unwrap_or(Value::Null);
    (code, val, stderr)
}

fn write_configs(dir: &Path) -> (PathBuf, PathBuf) {
    let policy = dir.join("presubmit.toml");
    let plan = dir.join("quality.toml");
    fs::write(
        &plan,
        "[checks.unit]\nargv = [\"python3\", \"-c\", \"print('unit-ok')\"]\ntimeout = 10\n\
         [checks.fb]\nargv = [\"python3\", \"-c\", \"print('fb-ok')\"]\ntimeout = 10\n",
    )
    .unwrap();
    fs::write(
        &policy,
        "mandatory = [\"unit\"]\nfallback = [\"fb\"]\n\n[repos]\n\"demo/pricing\" = [\"unit\"]\n\"demo/shop\" = [\"unit\"]\n",
    )
    .unwrap();
    (policy, plan)
}

fn copy_fixture_file(src: &Path, dst: &Path) {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::copy(src, dst).unwrap();
}

fn stage_complete_head(dir: &Path) -> PathBuf {
    let stage = dir.join("head_complete");
    for rel in [
        "pricing-next/index.scip",
        "pricing-next/index.ts",
        "shop/index.scip",
        "shop/checkout.ts",
        "shop/decoy.ts",
        "shop/preview.ts",
    ] {
        copy_fixture_file(&repo_root().join("examples").join(rel), &stage.join(rel));
    }
    let manifest_path = stage.join("head_complete.json");
    let manifest = json!({
        "view": "head_complete",
        "targets": [
            {
                "repo": "demo/pricing",
                "target": "ts",
                "commit": "962cc0b5de5c143233f63fa3efd04479c61aba5f",
                "indexer": "scip-typescript",
                "status": "indexed",
                "verified": true,
                "scip": "pricing-next/index.scip",
                "sha256": "093a5fe099402bedefdebb02dbabb3c7ee298c061fc18ba0acf201a1f991e91d",
                "sources": "pricing-next",
                "checksums": {
                    "index.ts": "c75f936315858cdfdf77e86392e3537016c64ad4e0352a42db984d454b1ff275"
                },
                "purl": "pkg:npm/%40demo/pricing@1.0.0",
                "service": {
                    "service.namespace": "store",
                    "service.name": "pricing",
                    "deployment.environment.name": "demo",
                    "service.version": "1.0.0"
                }
            },
            {
                "repo": "demo/shop",
                "target": "ts",
                "commit": "ff69c348333c0c5494f68a39480fe596bd5918d6",
                "indexer": "scip-typescript",
                "status": "indexed",
                "verified": true,
                "scip": "shop/index.scip",
                "sha256": "202e896c496fc5bd55607ef4821e218db6f854cf1ccacbac9456aff274eb1b54",
                "sources": "shop",
                "checksums": {
                    "checkout.ts": "0b14a0a62969f07997ce56d09124eb62e633f484825ae94ddc1a8602c8a7e3ad",
                    "decoy.ts": "c5264f6c9da72d37f7ae3d74d12e276fa02c1290884706a197534a272420ef53",
                    "preview.ts": "9137164d7efc7740e5f47d67bca8a1e4980ef9633b49d3f29d307abc4e2633f3"
                },
                "pins": {
                    "demo/pricing": "962cc0b5de5c143233f63fa3efd04479c61aba5f"
                },
                "purl": "pkg:npm/%40demo/shop@1.0.0",
                "service": {
                    "service.namespace": "store",
                    "service.name": "shop",
                    "deployment.environment.name": "demo",
                    "service.version": "1.0.0"
                }
            }
        ]
    });
    fs::write(&manifest_path, manifest.to_string()).unwrap();
    manifest_path
}

fn sqlite_integrity_ok(db: &Path) -> bool {
    let conn = match Connection::open(db) {
        Ok(c) => c,
        Err(_) => return false,
    };
    conn.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
        .is_ok_and(|s| s == "ok")
}

struct RestorePerms {
    dir: PathBuf,
    file: PathBuf,
}

impl Drop for RestorePerms {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&self.file, fs::Permissions::from_mode(0o644));
    }
}

/// `cli_cmd`, but bound by file modes even when the tests run as root, as they do in most
/// containers. Root's bypass is a capability, so drop every capability instead of changing user.
fn cli_cmd_bound_by_modes(db: &str, read_only_dir: &std::path::Path) -> Command {
    let probe = read_only_dir.join("probe");
    if fs::write(&probe, b"").is_err() {
        return cli_cmd(db);
    }
    fs::remove_file(&probe).unwrap();
    let mut cmd = Command::new("setpriv");
    cmd.args(["--bounding-set=-all", "--inh-caps=-all", BIN]);
    for k in ENV_CLEAR {
        cmd.env_remove(k);
    }
    cmd.env("LINCHPIN_DB", db);
    cmd
}

/// True while `pid` is executing. A zombie has exited and only waits for its parent to reap it,
/// but `kill -0` still succeeds on it.
fn is_running(pid: &str) -> bool {
    let out = Command::new("ps")
        .args(["-o", "stat=", "-p", pid])
        .output()
        .unwrap();
    let stat = String::from_utf8_lossy(&out.stdout).trim().to_string();
    !stat.is_empty() && !stat.starts_with('Z')
}

struct KillChildOnDrop(Option<Child>);

impl Drop for KillChildOnDrop {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[test]
fn sys_cli_pipeline_ingest_refs_diff_presubmit_verify_pr_replay_verify_rollout() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("sys.sqlite");
    let db = db_path.to_str().unwrap();
    let runs = dir.path().join("runs");
    let rcpts = dir.path().join("rcpts");
    write_configs(dir.path());

    // 1. Ingest demo, partial head, and complete head_complete views.
    let head_complete = stage_complete_head(dir.path());
    let (code, _, err) = run_json(cli_cmd(db).args([
        "ingest",
        repo_root().join("examples/demo.json").to_str().unwrap(),
    ]));
    assert_eq!(code, 0, "ingest demo failed: {err}");
    let (code, _, err) = run_json(cli_cmd(db).args([
        "ingest",
        repo_root().join("examples/head.json").to_str().unwrap(),
        "--base",
        "demo",
    ]));
    assert_eq!(code, 0, "ingest head failed: {err}");
    let (code, _, err) =
        run_json(cli_cmd(db).args(["ingest", head_complete.to_str().unwrap(), "--base", "demo"]));
    assert_eq!(code, 0, "ingest head_complete failed: {err}");

    // 2. Refs query.
    let (code, refs, err) = run_json(cli_cmd(db).args([
        "refs",
        "--view",
        "demo",
        "--repo",
        "demo/shop",
        "--file",
        "checkout.ts",
        "--line",
        "4",
        "--column",
        "10",
        "--encoding",
        "utf-16",
    ]));
    assert_eq!(code, 0, "refs failed: {err}");
    assert_eq!(refs["results"].as_array().unwrap().len(), 5, "refs={refs}");

    // 3a. Diff against head (older indexed pin) exits 0 with upgrade_impact; unindexed pin exits 3.
    {
        use linchpin::store::Store;
        let s = linchpin::store::SQLiteStore::open(db).unwrap();
        let mut unidx = s.view("head").unwrap();
        unidx["view"] = json!("head_unindexed_pin");
        for t in unidx["targets"].as_array_mut().unwrap() {
            if t["repo"] == json!(s.repos().unwrap().key("demo/shop")) {
                t["pins"] = json!({"demo/pricing": "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"});
            }
        }
        s.publish(
            "head_unindexed_pin",
            &unidx,
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
    }
    let (code, upg_diff, err) =
        run_json(cli_cmd(db).args(["diff", "demo", "head", "demo/pricing", "--require-complete"]));
    assert_eq!(
        code, 0,
        "expected exit 0 for older indexed pin diff: val={upg_diff} err={err}"
    );
    assert_eq!(upg_diff["coverage"], "indexed_scope", "diff={upg_diff}");
    assert_eq!(upg_diff["upgrade_impact"], json!(["demo/shop"]));
    let (code, partial_diff, err) = run_json(cli_cmd(db).args([
        "diff",
        "demo",
        "head_unindexed_pin",
        "demo/pricing",
        "--require-complete",
    ]));
    assert_eq!(
        code, 3,
        "expected exit 3 for partial diff: val={partial_diff} err={err}"
    );
    assert_eq!(partial_diff["coverage"], "partial", "diff={partial_diff}");

    // 3b. Diff against complete head_complete (--require-complete) exits 0.
    let (code, diff_val, err) = run_json(cli_cmd(db).args([
        "diff",
        "demo",
        "head_complete",
        "demo/pricing",
        "--require-complete",
    ]));
    assert_eq!(code, 0, "complete diff failed: val={diff_val} err={err}");
    assert_eq!(diff_val["coverage"], "indexed_scope", "diff={diff_val}");
    assert!(!diff_val["changed"].as_array().unwrap().is_empty());
    assert!(diff_val["impacted_repos"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "demo/shop"));

    // 4. Presubmit --run.
    let (code, pre, err) = run_json(
        cli_cmd(db)
            .current_dir(dir.path())
            .env("LINCHPIN_RUNS", &runs)
            .args([
                "presubmit",
                "demo",
                "head_complete",
                "demo/pricing",
                "--policy",
                "presubmit.toml",
                "--plan",
                "quality.toml",
                "--run",
            ]),
    );
    assert_eq!(code, 0, "presubmit failed: pre={pre} err={err}");
    assert_eq!(pre["run"]["status"], "pass", "pre={pre}");

    // 5. verify-pr --run with HMAC key.
    let (code, env_val, err) = run_json(
        cli_cmd(db)
            .current_dir(dir.path())
            .env("LINCHPIN_RUNS", &runs)
            .env("LINCHPIN_HMAC_KEY", HMAC_KEY)
            .args([
                "verify-pr",
                "demo",
                "head_complete",
                "demo/pricing",
                "--policy",
                "presubmit.toml",
                "--plan",
                "quality.toml",
                "--run",
                "--receipts-dir",
                rcpts.to_str().unwrap(),
            ]),
    );
    assert_eq!(code, 0, "verify-pr failed: env={env_val} err={err}");
    assert_eq!(
        env_val["axes"]["epistemic_coverage"]["status"], "COMPLETE",
        "env={env_val}"
    );
    assert_eq!(env_val["signature_alg"], "hmac-sha256");
    let rcpt_id = env_val["receipt_id"].as_str().unwrap();
    let rcpt_file = rcpts.join(format!("{rcpt_id}.json"));
    assert!(rcpt_file.is_file(), "receipt file missing: {rcpt_file:?}");

    // 6. replay.
    let (code, rep, err) = run_json(
        cli_cmd(db)
            .current_dir(dir.path())
            .env("LINCHPIN_RUNS", &runs)
            .env("LINCHPIN_HMAC_KEY", HMAC_KEY)
            .args(["replay", rcpt_id, "--receipts-dir", rcpts.to_str().unwrap()]),
    );
    assert_eq!(code, 0, "replay failed: rep={rep} err={err}");
    assert_eq!(rep["signature_valid"], true);
    assert_eq!(rep["isomorphic"], true, "rep={rep}");

    // 7. verify-rollout.
    let head_commit = env_val["head_commit"].as_str().unwrap();
    let cand_digest = env_val["candidate_digest"].as_str().unwrap();
    let image = format!("ghcr.io/demo/pricing@{cand_digest}");
    let app_file = dir.path().join("argo.json");
    fs::write(
        &app_file,
        json!({
            "kind": "Application",
            "metadata": {"name": "pricing-app"},
            "spec": {
                "project": "default",
                "source": {"repoURL": "https://example.com/gitops.git"}
            },
            "status": {
                "sync": {"revision": head_commit, "status": "Synced"},
                "health": {"status": "Healthy"},
                "summary": {"images": [image]}
            }
        })
        .to_string(),
    )
    .unwrap();
    let (code, ro, err) = run_json(cli_cmd(db).env("LINCHPIN_HMAC_KEY", HMAC_KEY).args([
        "verify-rollout",
        "--project",
        "default",
        "--name",
        "pricing-app",
        "--revision",
        head_commit,
        "--image",
        &image,
        "--envelope",
        rcpt_file.to_str().unwrap(),
        "--app-file",
        app_file.to_str().unwrap(),
        "--allow-unverified-mutation",
    ]));
    assert_eq!(code, 0, "verify-rollout failed: {err}");
    assert_eq!(ro["promotion"]["admitted"], true, "ro={ro}");
}

#[test]
fn sys_concurrent_pointer_cas_multiprocess_one_winner_no_lost_update() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("cas.sqlite");
    let db = db_path.to_str().unwrap();
    for i in 0..=8 {
        let m = dir.path().join(format!("m{i}.json"));
        fs::write(
            &m,
            json!({
                "view": format!("v{i}"),
                "targets": [{
                    "repo": "demo/a",
                    "target": "t",
                    "status": "unindexed",
                    "commit": format!("{:040x}", i + 1),
                    "files": {},
                    "gaps": []
                }]
            })
            .to_string(),
        )
        .unwrap();
        let (code, _, err) = run_json(cli_cmd(db).args(["ingest", m.to_str().unwrap()]));
        // Exit 3 means the view was published with unindexed targets.
        assert_eq!(code, 3, "ingest v{i} failed: {err}");
    }
    let (code, _, err) = run_json(cli_cmd(db).args(["pointer", "set", "live", "v0"]));
    assert_eq!(code, 0, "initial pointer set failed: {err}");

    let race = |expect: &str, candidates: Vec<String>| -> String {
        let n = candidates.len();
        let barrier = Arc::new(Barrier::new(n));
        let mut handles = Vec::new();
        for cand in candidates {
            let db_s = db.to_string();
            let exp_s = expect.to_string();
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                let (code, _, _) = run_json(
                    cli_cmd(&db_s).args(["pointer", "set", "live", &cand, "--expect", &exp_s]),
                );
                (cand, code)
            }));
        }
        let results: Vec<(String, i32)> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<&str> = results
            .iter()
            .filter(|(_, c)| *c == 0)
            .map(|(v, _)| v.as_str())
            .collect();
        assert_eq!(
            winners.len(),
            1,
            "expected exactly 1 CAS winner, got {results:?}"
        );
        let winner = winners[0].to_string();
        let (code, ptr, err) = run_json(cli_cmd(db).args(["pointer", "get", "live"]));
        assert_eq!(code, 0, "pointer get failed: {err}");
        assert_eq!(ptr["view"], json!(winner));
        winner
    };

    let mut cur = race("v0", (1..=8).map(|i| format!("v{i}")).collect());
    let mut prev = "v0".to_string();
    for round in 0..3 {
        let cands: Vec<String> = (0..=8)
            .map(|i| format!("v{i}"))
            .filter(|v| v != &cur)
            .take(6)
            .collect();
        prev = cur.clone();
        cur = race(&cur, cands);
        assert_ne!(cur, prev, "round {round} did not advance pointer");
    }

    // Rollback restores previous winner.
    let (code, rb, err) = run_json(cli_cmd(db).args(["pointer", "rollback", "live"]));
    assert_eq!(code, 0, "rollback failed: {err}");
    assert_eq!(rb["view"], json!(prev));
}

#[test]
fn sys_sigkill_during_ingest_leaves_old_or_complete_new_view() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("kill.sqlite");
    let db = db_path.to_str().unwrap();

    // Baseline ingest.
    let (code, _, err) = run_json(cli_cmd(db).args([
        "ingest",
        repo_root().join("examples/demo.json").to_str().unwrap(),
    ]));
    assert_eq!(code, 0, "baseline ingest failed: {err}");
    let (code, old_view, err) = run_json(cli_cmd(db).args(["view", "demo"]));
    assert_eq!(code, 0, "baseline view failed: {err}");
    let old_count = old_view["targets"].as_array().unwrap().len();

    // Stage 40-target manifest sharing copies of pricing/index.scip + index.ts.
    let big_dir = dir.path().join("big");
    let scip_bytes = fs::read(repo_root().join("examples/pricing/index.scip")).unwrap();
    let scip_sha = sha256_hex(&scip_bytes);
    let ts_bytes = fs::read(repo_root().join("examples/pricing/index.ts")).unwrap();
    let ts_sha = sha256_hex(&ts_bytes);
    let mut targets = Vec::new();
    for i in 0..40 {
        let sub = big_dir.join(format!("r{i}"));
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("index.scip"), &scip_bytes).unwrap();
        fs::write(sub.join("index.ts"), &ts_bytes).unwrap();
        targets.push(json!({
            "repo": format!("demo/r{i}"),
            "target": "ts",
            "commit": format!("{:040x}", i + 100),
            "indexer": "scip-typescript",
            "status": "indexed",
            "verified": true,
            "scip": format!("r{i}/index.scip"),
            "sha256": scip_sha,
            "sources": format!("r{i}"),
            "checksums": {"index.ts": ts_sha}
        }));
    }
    let big_manifest = big_dir.join("big.json");
    fs::write(
        &big_manifest,
        json!({"view": "demo", "targets": targets}).to_string(),
    )
    .unwrap();
    let new_count = 40usize;

    for delay_ms in [10u64, 30, 60, 100, 150] {
        let mut child = cli_cmd(db)
            .args(["ingest", big_manifest.to_str().unwrap()])
            .env("LLVM_PROFILE_FILE", "/dev/null")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(delay_ms));
        let _ = Command::new("kill")
            .args(["-9", &child.id().to_string()])
            .status();
        let _ = child.wait();

        assert!(
            sqlite_integrity_ok(&db_path),
            "SQLite integrity failed after SIGKILL at {delay_ms}ms"
        );
        let conn = Connection::open(&db_path).unwrap();
        let mut stmt = conn.prepare("SELECT facts_sha256 FROM batches").unwrap();
        for sha in stmt.query_map([], |r| r.get::<_, String>(0)).unwrap() {
            let sha = sha.unwrap();
            let bytes = fs::read(format!("{db}.blobs/sha256/{sha}.lpf"));
            assert_eq!(sha256_hex(&bytes.unwrap()), sha, "SIGKILL at {delay_ms}ms");
        }
        let (code, v, err) = run_json(cli_cmd(db).args(["view", "demo"]));
        assert_eq!(code, 0, "view failed after SIGKILL at {delay_ms}ms: {err}");
        let got = v["targets"].as_array().unwrap().len();
        assert!(
            got == old_count || got == new_count,
            "partial view observed after SIGKILL at {delay_ms}ms: got {got} targets (expected {old_count} or {new_count})"
        );
    }
}

#[test]
fn sys_locked_readonly_corrupt_and_full_disk_databases() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("db.sqlite");
    let db = db_path.to_str().unwrap();
    let (code, _, err) = run_json(cli_cmd(db).args([
        "ingest",
        repo_root().join("examples/demo.json").to_str().unwrap(),
    ]));
    assert_eq!(code, 0, "ingest failed: {err}");
    let (code, _, err) = run_json(cli_cmd(db).args(["pointer", "set", "live", "demo"]));
    assert_eq!(code, 0, "pointer set failed: {err}");

    // 1. Transient lock (300ms): succeeds via busy_timeout.
    let db_lock = db_path.clone();
    let holder = thread::spawn(move || {
        let conn = Connection::open(&db_lock).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
        thread::sleep(Duration::from_millis(300));
        conn.execute_batch("COMMIT").unwrap();
    });
    thread::sleep(Duration::from_millis(50));
    let (code, _, err) = run_json(cli_cmd(db).args(["pointer", "set", "live", "demo"]));
    holder.join().unwrap();
    assert_eq!(code, 0, "transient lock should succeed: {err}");

    // 2. Persistent lock (>20s busy_timeout): exits cleanly non-zero without corruption.
    let db_lock2 = db_path.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let holder2 = thread::spawn(move || {
        let conn = Connection::open(&db_lock2).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
        tx.send(()).unwrap();
        thread::sleep(Duration::from_secs(22));
        let _ = conn.execute_batch("ROLLBACK");
    });
    rx.recv().unwrap();
    let t0 = Instant::now();
    let (code, _, _) = run_json(cli_cmd(db).args(["pointer", "set", "live", "demo"]));
    let elapsed = t0.elapsed();
    holder2.join().unwrap();
    assert_ne!(code, 0, "persistent lock must fail cleanly");
    assert!(elapsed >= Duration::from_secs(18), "elapsed={elapsed:?}");
    assert!(sqlite_integrity_ok(&db_path));

    // 3. Read-only directory and file.
    let ro_dir = dir.path().join("ro");
    fs::create_dir_all(&ro_dir).unwrap();
    let ro_db = ro_dir.join("ro.sqlite");
    fs::copy(&db_path, &ro_db).unwrap();
    fs::set_permissions(&ro_db, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
    let _guard = RestorePerms {
        dir: ro_dir.clone(),
        file: ro_db.clone(),
    };
    let ro_plain_uri = format!("file:{}?mode=ro", ro_db.display());
    let (code, _, _) =
        run_json(cli_cmd_bound_by_modes(&ro_plain_uri, &ro_dir).args(["view", "demo"]));
    assert_ne!(
        code, 0,
        "plain mode=ro without -shm in 0555 dir must fail cleanly"
    );
    let ro_uri = format!("file:{}?mode=ro&immutable=1", ro_db.display());
    let (code, _, err) = run_json(cli_cmd_bound_by_modes(&ro_uri, &ro_dir).args(["view", "demo"]));
    assert_eq!(code, 0, "read-only immutable URI view failed: {err}");
    let (code, _, _) = run_json(
        cli_cmd_bound_by_modes(ro_db.to_str().unwrap(), &ro_dir)
            .args(["pointer", "set", "live", "demo"]),
    );
    assert_ne!(code, 0, "read-only pointer set must fail");
    let (code, _, _) = run_json(
        cli_cmd_bound_by_modes(ro_db.to_str().unwrap(), &ro_dir).args([
            "ingest",
            repo_root().join("examples/demo.json").to_str().unwrap(),
        ]),
    );
    assert_ne!(code, 0, "read-only ingest must fail");
    drop(_guard);

    // 4. Corrupt DB files.
    for (name, bytes) in [
        (
            "garbage.sqlite",
            b"not a sqlite database at all!".as_slice(),
        ),
        (
            "badhdr.sqlite",
            b"SQLite format 3\0CORRUPT_HEADER_BYTES_0123456789".as_slice(),
        ),
    ] {
        let cp = dir.path().join(name);
        fs::write(&cp, bytes).unwrap();
        let (c1, _, _) = run_json(cli_cmd(cp.to_str().unwrap()).args(["view", "demo"]));
        assert_ne!(c1, 0, "corrupt DB view must fail for {name}");
        let (c2, _, _) = run_json(cli_cmd(cp.to_str().unwrap()).args([
            "ingest",
            repo_root().join("examples/demo.json").to_str().unwrap(),
        ]));
        assert_ne!(c2, 0, "corrupt DB ingest must fail for {name}");
    }

    // 5a. Full-disk simulation via RLIMIT_FSIZE on a fresh database.
    let fsize_db = dir.path().join("fsize.sqlite");
    let demo = repo_root().join("examples/demo.json");
    let out = Command::new("sh")
        .args([
            "-c",
            "trap '' XFSZ; ulimit -f 32; exec \"$@\"",
            "--",
            BIN,
            "ingest",
            demo.to_str().unwrap(),
        ])
        .env("LINCHPIN_DB", &fsize_db)
        .env("LLVM_PROFILE_FILE", "/dev/null")
        .output()
        .unwrap();
    assert!(!out.status.success(), "RLIMIT_FSIZE ingest must fail");
    assert!(
        out.status.code().is_some(),
        "expected clean exit code, not signal termination: {:?}",
        out.status
    );

    // 5b. Full-disk simulation via RLIMIT_FSIZE on an already-populated database.
    // The existing view must stay intact and readable with integrity_check == ok.
    let fsize_existing = dir.path().join("fsize_existing.sqlite");
    fs::copy(&db_path, &fsize_existing).unwrap();
    let existing_len = fs::metadata(&fsize_existing).unwrap().len();
    let block_limit = (existing_len / 512) + 8;
    let big_dir = dir.path().join("fsize_big");
    let scip_bytes = fs::read(repo_root().join("examples/pricing/index.scip")).unwrap();
    let scip_sha = sha256_hex(&scip_bytes);
    let ts_bytes = fs::read(repo_root().join("examples/pricing/index.ts")).unwrap();
    let ts_sha = sha256_hex(&ts_bytes);
    let mut big_targets = Vec::new();
    // Enough to need more room than the database has now.
    for i in 0..100 {
        let sub = big_dir.join(format!("r{i}"));
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("index.scip"), &scip_bytes).unwrap();
        fs::write(sub.join("index.ts"), &ts_bytes).unwrap();
        big_targets.push(json!({
            "repo": format!("demo/big{i}"),
            "target": "ts",
            "commit": format!("{:040x}", i + 500),
            "indexer": "scip-typescript",
            "status": "indexed",
            "verified": true,
            "scip": format!("r{i}/index.scip"),
            "sha256": scip_sha,
            "sources": format!("r{i}"),
            "checksums": {"index.ts": ts_sha}
        }));
    }
    let big_manifest = big_dir.join("big.json");
    fs::write(
        &big_manifest,
        json!({"view": "overflow", "targets": big_targets}).to_string(),
    )
    .unwrap();
    let out = Command::new("sh")
        .args([
            "-c",
            &format!("trap '' XFSZ; ulimit -f {block_limit}; exec \"$@\""),
            "--",
            BIN,
            "ingest",
            big_manifest.to_str().unwrap(),
        ])
        .env("LINCHPIN_DB", &fsize_existing)
        .env("LLVM_PROFILE_FILE", "/dev/null")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "RLIMIT_FSIZE ingest onto populated DB must fail"
    );
    assert!(
        out.status.code().is_some(),
        "expected clean exit code, not signal termination: {:?}",
        out.status
    );
    assert!(
        sqlite_integrity_ok(&fsize_existing),
        "populated DB corrupted after RLIMIT_FSIZE"
    );
    let (code, _, err) = run_json(cli_cmd(fsize_existing.to_str().unwrap()).args(["view", "demo"]));
    assert_eq!(
        code, 0,
        "existing demo view unreadable after RLIMIT_FSIZE: {err}"
    );
}

#[test]
fn sys_check_timeout_kills_whole_process_group_including_grandchildren() {
    let dir = TempDir::new().unwrap();
    let runs = dir.path().join("runs");
    let pidfile = dir.path().join("grandchild.pid");
    let plan = dir.path().join("quality.toml");
    let script = format!(
        "import subprocess, time, pathlib; p = subprocess.Popen(['sleep', '30']); pathlib.Path({pid:?}).write_text(str(p.pid)); time.sleep(30)",
        pid = pidfile.to_str().unwrap(),
    );
    fs::write(
        &plan,
        format!("[checks.slow_tree]\nargv = [\"python3\", \"-c\", {script:?}]\ntimeout = 1\n"),
    )
    .unwrap();

    let t0 = Instant::now();
    let (code, rec, err) = run_json(Command::new(BIN).env("LINCHPIN_RUNS", &runs).args([
        "check",
        "slow_tree",
        "--plan",
        plan.to_str().unwrap(),
    ]));
    let elapsed = t0.elapsed();
    // Exit 1 is required when a check fails or times out (src/main.rs:790-793).
    assert_eq!(code, 1, "expected exit 1 on timed-out check: {err}");
    assert!(elapsed < Duration::from_secs(5), "timeout took {elapsed:?}");
    assert_eq!(rec["status"], "fail");
    assert_eq!(rec["checks"][0]["status"], "timeout");
    let gpid: String = fs::read_to_string(&pidfile).unwrap().trim().to_string();
    thread::sleep(Duration::from_millis(300));
    let alive = is_running(&gpid);
    assert!(
        !alive,
        "grandchild PID {gpid} survived process-group timeout"
    );
}

#[test]
fn sys_large_check_output_no_deadlock_and_bounded_memory() {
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
        bin = BIN,
        plan = plan.to_str().unwrap(),
    );
    let out = Command::new("python3")
        .args(["-c", &measure])
        .output()
        .unwrap();
    assert!(out.status.success());
    let m: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(m["rc"], json!(0), "stderr={}", m["stderr"]);
    let rss_kb = m["rss_kb"].as_u64().unwrap();
    assert!(
        rss_kb < 48 * 1024,
        "peak RSS {rss_kb} KiB ({:.1} MiB) exceeded 48 MiB",
        rss_kb as f64 / 1024.0
    );
    let rec: Value = serde_json::from_str(m["stdout"].as_str().unwrap()).unwrap();
    let run_id = rec["run_id"].as_str().unwrap();
    assert_eq!(rec["checks"][0]["truncated"], true);
    assert_eq!(rec["checks"][1]["truncated"], true);
    assert!(fs::read(runs.join(run_id).join("flood.log")).unwrap().len() <= 256 * 1024);
    let pem = fs::read_to_string(runs.join(run_id).join("big_pem.log")).unwrap();
    assert!(pem.len() <= 256 * 1024);
    assert!(pem.contains("[REDACTED]") && !pem.contains("SSSSSS"));
}

#[tokio::test]
async fn sys_http_serve_malformed_auth_rate_limits_and_oversized_bodies() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("http.sqlite");
    let db = db_path.to_str().unwrap();
    let (code, _, err) = run_json(cli_cmd(db).args([
        "ingest",
        repo_root().join("examples/demo.json").to_str().unwrap(),
    ]));
    assert_eq!(code, 0, "ingest failed: {err}");

    let policy_path = dir.path().join("policy.json");
    fs::write(
        &policy_path,
        json!({
            "epoch": "ep-1",
            "hmac_secret": "sys-http-secret",
            "users": {"alice": ["demo/pricing"]},
            "workloads": {"bot": ["demo/pricing"]},
            "lanes": {"human": 60, "agent": 2}
        })
        .to_string(),
    )
    .unwrap();

    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let server = cli_cmd(db)
        .env("LINCHPIN_AUTH_POLICY", &policy_path)
        .args(["serve", "--port", &port.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = KillChildOnDrop(Some(server));
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if client
            .get(format!("{base}/healthz"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            break;
        }
        assert!(Instant::now() < deadline, "server did not become healthy");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let valid_body = json!({
        "view": "demo",
        "op": "reverse",
        "node": "service:demo/store/pricing"
    });

    // Missing headers -> 403.
    let r = client
        .post(format!("{base}/v1/query"))
        .json(&valid_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // Unknown user -> zero-oracle 200 with empty edges and no leaked demo/pricing nodes.
    let r = client
        .post(format!("{base}/v1/query"))
        .header("x-linchpin-user", "mallory")
        .header("x-linchpin-workload", "bot")
        .json(&valid_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let mallory_txt = r.text().await.unwrap();
    let mallory_val: Value = serde_json::from_str(&mallory_txt).unwrap();
    assert_eq!(mallory_val["edges"], json!([]), "mallory={mallory_val}");
    assert!(
        !mallory_txt.contains("demo/pricing"),
        "mallory response leaked demo/pricing: {mallory_txt}"
    );

    // Whitespace user -> 403.
    let r = client
        .post(format!("{base}/v1/query"))
        .header("x-linchpin-user", "   ")
        .header("x-linchpin-workload", "bot")
        .json(&valid_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // Duplicate x-linchpin-user -> 400.
    let r = client
        .post(format!("{base}/v1/query"))
        .header("x-linchpin-user", "alice")
        .header("x-linchpin-user", "bob")
        .header("x-linchpin-workload", "bot")
        .json(&valid_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    // Unknown lane -> 400.
    let r = client
        .post(format!("{base}/v1/query"))
        .header("x-linchpin-user", "alice")
        .header("x-linchpin-workload", "bot")
        .header("x-linchpin-lane", "bogus")
        .json(&valid_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    // Bad Host header via raw TcpStream -> 400.
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: evil.com\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut raw_resp = String::new();
    stream.read_to_string(&mut raw_resp).unwrap();
    assert!(
        raw_resp.starts_with("HTTP/1.1 400"),
        "expected 400 for evil Host, got: {raw_resp:?}"
    );

    // Tampered cursor -> 403.
    let mut cur_body = valid_body.clone();
    cur_body["cursor"] = json!("abc.0000");
    let r = client
        .post(format!("{base}/v1/query"))
        .header("x-linchpin-user", "alice")
        .header("x-linchpin-workload", "bot")
        .json(&cur_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // Rate limit agent lane (cap=2) without blocking human lane.
    let mut saw_429 = false;
    for _ in 0..5 {
        let r = client
            .post(format!("{base}/v1/query"))
            .header("x-linchpin-user", "alice")
            .header("x-linchpin-workload", "bot")
            .header("x-linchpin-lane", "agent")
            .json(&valid_body)
            .send()
            .await
            .unwrap();
        if r.status() == 429 {
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "expected 429 on agent lane");
    let human_r = client
        .post(format!("{base}/v1/query"))
        .header("x-linchpin-user", "alice")
        .header("x-linchpin-workload", "bot")
        .header("x-linchpin-lane", "human")
        .json(&valid_body)
        .send()
        .await
        .unwrap();
    assert_eq!(human_r.status(), 200);

    let metrics = client
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("linchpin_"), "metrics={metrics}");

    // Oversized body (> 2 MiB) via Content-Length -> 413.
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        s,
        "POST /v1/query HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Content-Type: application/json\r\n\
         x-linchpin-user: alice\r\n\
         x-linchpin-workload: bot\r\n\
         Content-Length: 2098176\r\n\
         Connection: close\r\n\r\n"
    )
    .unwrap();
    s.flush().unwrap();
    let mut resp_buf = [0u8; 256];
    let n = s.read(&mut resp_buf).unwrap();
    let resp_head = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(
        resp_head.starts_with("HTTP/1.1 413"),
        "expected 413 for oversized Content-Length, got: {resp_head:?}"
    );

    // Oversized chunked body (> 2 MiB without Content-Length) -> 413.
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut reader = s.try_clone().unwrap();
    let reader_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = reader.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });
    let chunk_data = vec![b' '; 64 * 1024];
    let chunk_hdr = format!("{:x}\r\n", chunk_data.len());
    if write!(
        s,
        "POST /v1/query HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Content-Type: application/json\r\n\
         x-linchpin-user: alice\r\n\
         x-linchpin-workload: bot\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n"
    )
    .is_ok()
    {
        for _ in 0..40 {
            if s.write_all(chunk_hdr.as_bytes()).is_err()
                || s.write_all(&chunk_data).is_err()
                || s.write_all(b"\r\n").is_err()
            {
                break;
            }
        }
        let _ = s.write_all(b"0\r\n\r\n");
    }
    let chunk_resp = reader_handle.join().unwrap();
    assert!(
        chunk_resp.starts_with("HTTP/1.1 413"),
        "expected 413 for oversized chunked body, got: {chunk_resp:?}"
    );
}

#[test]
fn sys_release_tampering_and_old_receipt_replay() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("rel.sqlite");
    let db = db_path.to_str().unwrap();
    let runs = dir.path().join("runs");
    let rcpts = dir.path().join("rcpts");
    write_configs(dir.path());

    let head_complete = stage_complete_head(dir.path());
    let (code, _, err) = run_json(cli_cmd(db).args([
        "ingest",
        repo_root().join("examples/demo.json").to_str().unwrap(),
    ]));
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = run_json(cli_cmd(db).args([
        "ingest",
        repo_root().join("examples/head.json").to_str().unwrap(),
        "--base",
        "demo",
    ]));
    assert_eq!(code, 0, "{err}");
    let (code, _, err) =
        run_json(cli_cmd(db).args(["ingest", head_complete.to_str().unwrap(), "--base", "demo"]));
    assert_eq!(code, 0, "{err}");

    let (code, env_val, err) = run_json(
        cli_cmd(db)
            .current_dir(dir.path())
            .env("LINCHPIN_RUNS", &runs)
            .env("LINCHPIN_HMAC_KEY", HMAC_KEY)
            .args([
                "verify-pr",
                "demo",
                "head_complete",
                "demo/pricing",
                "--policy",
                "presubmit.toml",
                "--plan",
                "quality.toml",
                "--run",
                "--receipts-dir",
                rcpts.to_str().unwrap(),
            ]),
    );
    assert_eq!(
        code, 0,
        "expected exit 0 (COMPLETE) from verify-pr on head_complete: env={env_val} err={err}"
    );
    assert_eq!(
        env_val["axes"]["epistemic_coverage"]["status"], "COMPLETE",
        "env={env_val}"
    );
    let rcpt_id = env_val["receipt_id"].as_str().unwrap();
    let rcpt_path = rcpts.join(format!("{rcpt_id}.json"));
    let head_commit = env_val["head_commit"].as_str().unwrap();
    let cand_digest = env_val["candidate_digest"].as_str().unwrap();
    let image = format!("ghcr.io/demo/pricing@{cand_digest}");
    let app_file = dir.path().join("argo.json");
    let write_app = |project: &str, rev: &str, img: &str| {
        fs::write(
            &app_file,
            json!({
                "kind": "Application",
                "metadata": {"name": "pricing-app"},
                "spec": {
                    "project": project,
                    "source": {"repoURL": "https://example.com/gitops.git"}
                },
                "status": {
                    "sync": {"revision": rev, "status": "Synced"},
                    "health": {"status": "Healthy"},
                    "summary": {"images": [img]}
                }
            })
            .to_string(),
        )
        .unwrap();
    };
    let check_rollout = |project: &str, rev: &str, img: &str, env_p: &Path, key: Option<&str>| {
        let mut c = cli_cmd(db);
        if let Some(k) = key {
            c.env("LINCHPIN_HMAC_KEY", k);
        }
        run_json(c.args([
            "verify-rollout",
            "--project",
            project,
            "--name",
            "pricing-app",
            "--revision",
            rev,
            "--image",
            img,
            "--envelope",
            env_p.to_str().unwrap(),
            "--app-file",
            app_file.to_str().unwrap(),
            "--allow-unverified-mutation",
        ]))
    };

    // Untampered baseline must be admitted.
    write_app("default", head_commit, &image);
    let (code, ok_ro, err) =
        check_rollout("default", head_commit, &image, &rcpt_path, Some(HMAC_KEY));
    assert_eq!(code, 0, "baseline verify-rollout failed: {err}");
    assert_eq!(ok_ro["promotion"]["admitted"], true, "ro={ok_ro}");

    // Wrong digest.
    let bad_img = format!("ghcr.io/demo/pricing@sha256:{}", "0".repeat(64));
    write_app("default", head_commit, &bad_img);
    let (code, _, err) =
        check_rollout("default", head_commit, &bad_img, &rcpt_path, Some(HMAC_KEY));
    assert_eq!(code, 2, "wrong digest expected exit 2, err={err}");
    assert!(
        err.contains("candidate_digest mismatch"),
        "unexpected wrong-digest stderr: {err}"
    );

    // Wrong revision (and replay against newer commit).
    let rev_v2 = "2".repeat(40);
    write_app("default", &rev_v2, &image);
    let (code, _, err) = check_rollout("default", &rev_v2, &image, &rcpt_path, Some(HMAC_KEY));
    assert_eq!(code, 2, "wrong revision expected exit 2, err={err}");
    assert!(
        err.contains("stale receipt") || err.contains("head_commit"),
        "unexpected wrong-revision stderr: {err}"
    );

    // Wrong project.
    write_app("other", head_commit, &image);
    let (code, _, err) = check_rollout("default", head_commit, &image, &rcpt_path, Some(HMAC_KEY));
    assert_eq!(code, 2, "wrong project expected exit 2, err={err}");
    assert!(
        err.contains("unexpected application or project"),
        "unexpected wrong-project stderr: {err}"
    );

    // Missing HMAC key.
    write_app("default", head_commit, &image);
    let (code, _, err) = check_rollout("default", head_commit, &image, &rcpt_path, None);
    assert_eq!(code, 2, "missing HMAC key expected exit 2, err={err}");
    assert!(
        err.contains("HMAC") || err.contains("key"),
        "unexpected missing-key stderr: {err}"
    );

    // Flipped signature nibble.
    let mut bad_sig = env_val.clone();
    let orig_sig = env_val["signature_sha256"].as_str().unwrap();
    let flipped = if let Some(rest) = orig_sig.strip_prefix('0') {
        format!("1{rest}")
    } else {
        format!("0{}", &orig_sig[1..])
    };
    bad_sig["signature_sha256"] = json!(flipped);
    let bad_sig_path = dir.path().join("bad_sig.json");
    fs::write(&bad_sig_path, bad_sig.to_string()).unwrap();
    let (code, _, err) = check_rollout(
        "default",
        head_commit,
        &image,
        &bad_sig_path,
        Some(HMAC_KEY),
    );
    assert_eq!(code, 2, "flipped sig expected exit 2, err={err}");
    assert!(
        err.contains("invalid VerdictEnvelope signature"),
        "unexpected flipped-sig stderr: {err}"
    );

    // Uppercase hex signature malleability.
    let mut chars: Vec<char> = orig_sig.chars().collect();
    let idx = chars.iter().position(|c| c.is_ascii_lowercase()).unwrap();
    chars[idx] = chars[idx].to_ascii_uppercase();
    let mut upper = env_val.clone();
    upper["signature_sha256"] = json!(chars.into_iter().collect::<String>());
    let upper_path = dir.path().join("upper.json");
    fs::write(&upper_path, upper.to_string()).unwrap();
    let (code, _, err) = check_rollout("default", head_commit, &image, &upper_path, Some(HMAC_KEY));
    assert_eq!(code, 2, "uppercase sig expected exit 2, err={err}");
    assert!(
        err.contains("invalid VerdictEnvelope signature"),
        "unexpected uppercase-sig stderr: {err}"
    );

    // PARTIAL_FALLBACK receipt (consumer pins unindexed commit) must also be rejected.
    {
        use linchpin::store::Store;
        let s = linchpin::store::SQLiteStore::open(db).unwrap();
        let mut unidx = s.view("head").unwrap();
        unidx["view"] = json!("head_unindexed_pin");
        for t in unidx["targets"].as_array_mut().unwrap() {
            if t["repo"] == json!(s.repos().unwrap().key("demo/shop")) {
                t["pins"] = json!({"demo/pricing": "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"});
            }
        }
        s.publish(
            "head_unindexed_pin",
            &unidx,
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
    }
    let (code, partial_env, err) = run_json(
        cli_cmd(db)
            .current_dir(dir.path())
            .env("LINCHPIN_RUNS", &runs)
            .env("LINCHPIN_HMAC_KEY", HMAC_KEY)
            .args([
                "verify-pr",
                "demo",
                "head_unindexed_pin",
                "demo/pricing",
                "--policy",
                "presubmit.toml",
                "--plan",
                "quality.toml",
                "--run",
                "--receipts-dir",
                rcpts.to_str().unwrap(),
            ]),
    );
    assert_eq!(
        code, 3,
        "expected exit 3 (PARTIAL_FALLBACK) for head_unindexed_pin: env={partial_env} err={err}"
    );
    let partial_rcpt_id = partial_env["receipt_id"].as_str().unwrap();
    let partial_rcpt_path = rcpts.join(format!("{partial_rcpt_id}.json"));
    let partial_img = format!(
        "ghcr.io/demo/pricing@{}",
        partial_env["candidate_digest"].as_str().unwrap()
    );
    write_app("default", head_commit, &partial_img);
    let (code, _, err) = check_rollout(
        "default",
        head_commit,
        &partial_img,
        &partial_rcpt_path,
        Some(HMAC_KEY),
    );
    assert_eq!(
        code, 2,
        "PARTIAL_FALLBACK receipt expected exit 2, err={err}"
    );
    assert!(
        err.contains("epistemic_coverage is not COMPLETE"),
        "unexpected partial-receipt stderr: {err}"
    );

    // Replay of old receipt against modified presubmit.toml detects drift.
    fs::write(
        dir.path().join("presubmit.toml"),
        "mandatory = [\"unit\", \"fb\"]\nfallback = [\"fb\"]\n\n[repos]\n\"demo/pricing\" = [\"unit\"]\n\"demo/shop\" = [\"unit\"]\n",
    )
    .unwrap();
    let (code, rep, err) = run_json(
        cli_cmd(db)
            .current_dir(dir.path())
            .env("LINCHPIN_RUNS", &runs)
            .env("LINCHPIN_HMAC_KEY", HMAC_KEY)
            .args(["replay", rcpt_id, "--receipts-dir", rcpts.to_str().unwrap()]),
    );
    assert_eq!(
        code, 1,
        "expected exit 1 on drifted replay: rep={rep} err={err}"
    );
    assert_eq!(rep["signature_valid"], true);
    assert_eq!(rep["isomorphic"], false);
    assert_eq!(rep["drift_reason"], "policy_or_plan_digest_changed");
}

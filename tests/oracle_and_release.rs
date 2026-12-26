use linchpin::auth::AuthorizedScope;
use linchpin::ingestion::ingest;
use linchpin::oracle::{run_oracle, OracleOptions};
use linchpin::release::{
    replay, sign_envelope, verify_argo_rollout, verify_pr, verify_promotion, ArgoRolloutOptions,
    PromotionOptions, ReplayOptions, VerifyPrOptions,
};
use linchpin::store::SQLiteStore;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tempfile::TempDir;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn setup_store() -> (TempDir, PathBuf, Arc<SQLiteStore>) {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("rel.sqlite");
    let store = Arc::new(SQLiteStore::open(db.to_str().unwrap()).unwrap());
    ingest(store.as_ref(), &root().join("examples/demo.json"), None).unwrap();
    ingest(
        store.as_ref(),
        &root().join("examples/head.json"),
        Some("demo"),
    )
    .unwrap();
    // Create a complete head view where shop's pin matches pricing@962cc0b.
    let mut complete: Value =
        serde_json::from_slice(&fs::read(root().join("examples/demo.json")).unwrap()).unwrap();
    let head_doc: Value =
        serde_json::from_slice(&fs::read(root().join("examples/head.json")).unwrap()).unwrap();
    complete["view"] = json!("demo_complete");
    let targets = complete["targets"].as_array_mut().unwrap();
    targets[0]["commit"] = head_doc["targets"][0]["commit"].clone();
    targets[0]["scip"] = head_doc["targets"][0]["scip"].clone();
    targets[0]["sha256"] = head_doc["targets"][0]["sha256"].clone();
    targets[0]["sources"] = head_doc["targets"][0]["sources"].clone();
    targets[0]["checksums"] = head_doc["targets"][0]["checksums"].clone();
    targets[1]["pins"]["demo/pricing"] = head_doc["targets"][0]["commit"].clone();
    complete["runtime"] = Value::Null;
    complete["supply"] = Value::Null;
    let ex_link = dir.path().join("ex_complete");
    for sub in ["pricing-next", "shop"] {
        let dst = ex_link.join(sub);
        fs::create_dir_all(&dst).unwrap();
        for entry in fs::read_dir(root().join("examples").join(sub)).unwrap() {
            let e = entry.unwrap();
            if e.file_type().unwrap().is_file() {
                fs::copy(e.path(), dst.join(e.file_name())).unwrap();
            }
        }
    }
    let complete_path = ex_link.join("demo_complete.json");
    fs::write(&complete_path, serde_json::to_vec(&complete).unwrap()).unwrap();
    ingest(store.as_ref(), &complete_path, None).unwrap();
    (dir, db, store)
}

fn stage_ts_workspace() -> TempDir {
    let dir = TempDir::new().unwrap();
    let pricing = dir.path().join("pricing");
    let shop = dir.path().join("shop");
    fs::create_dir_all(&pricing).unwrap();
    fs::create_dir_all(shop.join("node_modules/@demo")).unwrap();
    for name in ["index.ts", "package.json", "tsconfig.json"] {
        fs::copy(
            root().join("examples/pricing-next").join(name),
            pricing.join(name),
        )
        .unwrap();
    }
    for name in [
        "checkout.ts",
        "preview.ts",
        "decoy.ts",
        "package.json",
        "tsconfig.json",
    ] {
        fs::copy(root().join("examples/shop").join(name), shop.join(name)).unwrap();
    }
    symlink("../../../pricing", shop.join("node_modules/@demo/pricing")).unwrap();
    fs::copy(
        root().join("quality/checkout.mjs"),
        shop.join("checkout.mjs"),
    )
    .unwrap();
    fs::write(
        shop.join("weak.mjs"),
        r#"import assert from 'node:assert/strict'
import { total } from './checkout.ts'
import { preview } from './preview.ts'
import { quote } from '@demo/pricing'

assert.equal(total(100), 450)
assert.equal(preview, 100)
quote(100, -1)
"#,
    )
    .unwrap();
    dir
}

#[test]
fn oracle_node22_strict_vs_weakened_on_pricing_next() {
    let ws = stage_ts_workspace();
    let orig_bytes = fs::read(ws.path().join("pricing/index.ts")).unwrap();
    let base_file = root().join("examples/pricing/index.ts");

    // Strict assertions kill 3/3 non-equivalent mutants and classify <= -> < as equivalent.
    let strict_res = run_oracle(&OracleOptions {
        work_dir: ws.path(),
        target_rel: "pricing/index.ts",
        cmd: &["node".to_string(), "shop/checkout.mjs".to_string()],
        base_file: Some(&base_file),
        explicit_lines: None,
        max_mutants: 16,
        timeout_secs: 30,
    })
    .unwrap();
    assert_eq!(
        strict_res["status"], "pass",
        "unexpected strict oracle result: {strict_res}"
    );
    assert_eq!(strict_res["total_non_equivalent"], 3);
    assert_eq!(strict_res["killed"], 3);
    assert_eq!(strict_res["survived"], 0);
    assert_eq!(strict_res["equivalent"], 1);
    assert_eq!(
        strict_res["equivalent_mutants"][0]["operator"],
        "rel_lte_to_lt"
    );
    assert_eq!(
        fs::read(ws.path().join("pricing/index.ts")).unwrap(),
        orig_bytes
    );

    // Weakened test omits the negative-quantity assertion -> guard mutants survive with counterexample.
    let weak_res = run_oracle(&OracleOptions {
        work_dir: ws.path(),
        target_rel: "pricing/index.ts",
        cmd: &["node".to_string(), "shop/weak.mjs".to_string()],
        base_file: Some(&base_file),
        explicit_lines: None,
        max_mutants: 16,
        timeout_secs: 30,
    })
    .unwrap();
    assert_eq!(weak_res["status"], "fail");
    assert!(weak_res["survived"].as_u64().unwrap() >= 1);
    assert!(weak_res["surviving_mutants"][0]["counterexample"]
        .as_str()
        .unwrap()
        .contains("survived with exit 0"));
    assert!(!weak_res["fix_hint"].as_str().unwrap().is_empty());
    assert_eq!(
        fs::read(ws.path().join("pricing/index.ts")).unwrap(),
        orig_bytes
    );
}

#[test]
fn oracle_python_baseline_fail_and_symlink_traversal_guard() {
    let dir = TempDir::new().unwrap();
    let src = "def add_flag(x):\n    if x == 0:\n        return True\n    return False\n";
    fs::write(dir.path().join("calc.py"), src).unwrap();
    fs::write(
        dir.path().join("test_calc.py"),
        "from calc import add_flag\nassert add_flag(0) is True\nassert add_flag(1) is False\n",
    )
    .unwrap();
    let py_ok = run_oracle(&OracleOptions {
        work_dir: dir.path(),
        target_rel: "calc.py",
        cmd: &["python3".to_string(), "test_calc.py".to_string()],
        base_file: None,
        explicit_lines: None,
        max_mutants: 16,
        timeout_secs: 15,
    })
    .unwrap();
    assert_eq!(py_ok["status"], "pass");
    assert!(py_ok["killed"].as_u64().unwrap() >= 2);
    assert_eq!(fs::read_to_string(dir.path().join("calc.py")).unwrap(), src);

    // Baseline failure short-circuits before mutating
    let bfail = run_oracle(&OracleOptions {
        work_dir: dir.path(),
        target_rel: "calc.py",
        cmd: &[
            "python3".to_string(),
            "-c".to_string(),
            "raise SystemExit(1)".to_string(),
        ],
        base_file: None,
        explicit_lines: None,
        max_mutants: 16,
        timeout_secs: 15,
    })
    .unwrap();
    assert_eq!(bfail["status"], "baseline_fail");

    // Traversal and symlinked parent directory escape are rejected
    assert!(run_oracle(&OracleOptions {
        work_dir: dir.path(),
        target_rel: "../escape.py",
        cmd: &["python3".to_string(), "test_calc.py".to_string()],
        base_file: None,
        explicit_lines: None,
        max_mutants: 16,
        timeout_secs: 15,
    })
    .is_err());

    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("secret.py"), "x = 1\n").unwrap();
    symlink(outside.path(), dir.path().join("escape_dir")).unwrap();
    assert!(run_oracle(&OracleOptions {
        work_dir: dir.path(),
        target_rel: "escape_dir/secret.py",
        cmd: &["python3".to_string(), "test_calc.py".to_string()],
        base_file: None,
        explicit_lines: None,
        max_mutants: 16,
        timeout_secs: 15,
    })
    .is_err());
    assert!(run_oracle(&OracleOptions {
        work_dir: dir.path(),
        target_rel: "escape_dir/nonexistent.py",
        cmd: &["python3".to_string(), "test_calc.py".to_string()],
        base_file: None,
        explicit_lines: None,
        max_mutants: 16,
        timeout_secs: 15,
    })
    .is_err());
}

#[test]
fn verify_pr_replay_promotion_b8_and_argo_rollout() {
    let (dir, _db, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();
    let receipts = dir.path().join("receipts");
    let plan = dir.path().join("quality.toml");
    let policy = dir.path().join("presubmit.toml");
    fs::write(
        &plan,
        "[checks.ok]\nargv = [\"python3\", \"-c\", \"print('ok')\"]\ntimeout = 10\n",
    )
    .unwrap();
    fs::write(
        &policy,
        "mandatory = [\"ok\"]\nfallback = [\"ok\"]\n\n[repos]\n\"demo/pricing\" = [\"ok\"]\n\"demo/shop\" = [\"ok\"]\n",
    )
    .unwrap();
    let secret = b"release-hmac-secret";
    let oracle_pass = json!({"status": "pass", "discriminating_score": "3 / 3"});

    // Dry-run receipt must NEVER satisfy B8 promotion.
    let dry_env = verify_pr(
        store.as_ref(),
        &VerifyPrOptions {
            base: "demo",
            head: "demo_complete",
            repo: "demo/pricing",
            policy_path: &policy,
            plan_path: &plan,
            execute: false,
            oracle_result: Some(&oracle_pass),
            fresh_reviewers: None,
            receipts_dir: Some(&receipts),
            secret: Some(secret),
            allow_unsigned: false,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(dry_env["axes"]["execution"]["status"], "DRY_RUN");
    assert!(verify_promotion(
        &dry_env,
        &PromotionOptions {
            rollout_digest: dry_env["candidate_digest"].as_str().unwrap(),
            pr_head: dry_env["head_commit"].as_str().unwrap(),
            allow_partial_with_approval: false,
            approved_gaps: &[],
            allow_unverified_mutation: false,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_err());

    // Executed complete receipt passes B8 and replays isomorphically.
    let env = verify_pr(
        store.as_ref(),
        &VerifyPrOptions {
            base: "demo",
            head: "demo_complete",
            repo: "demo/pricing",
            policy_path: &policy,
            plan_path: &plan,
            execute: true,
            oracle_result: Some(&oracle_pass),
            fresh_reviewers: None,
            receipts_dir: Some(&receipts),
            secret: Some(secret),
            allow_unsigned: false,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(env["axes"]["execution"]["status"], "PASS");
    assert_eq!(env["axes"]["epistemic_coverage"]["status"], "COMPLETE");
    assert_eq!(
        env["axes"]["behavioral_strength"]["status"],
        "MUTATION_VERIFIED"
    );
    let rcpt = env["receipt_id"].as_str().unwrap();
    let dig = env["candidate_digest"].as_str().unwrap();
    let sha = env["head_commit"].as_str().unwrap();

    let rep = replay(
        store.as_ref(),
        &ReplayOptions {
            receipt_id: rcpt,
            receipts_dir: Some(&receipts),
            workspace_root: Some(dir.path()),
            policy_override: Some(&policy),
            plan_override: Some(&plan),
            execute: true,
            allow_unsigned: false,
            secret: Some(secret),
        },
        &scope,
    )
    .unwrap();
    assert_eq!(rep["signature_valid"], true);
    assert_eq!(rep["isomorphic"], true);

    // Wrong HMAC key or tampered file rejected.
    assert!(replay(
        store.as_ref(),
        &ReplayOptions {
            receipt_id: rcpt,
            receipts_dir: Some(&receipts),
            workspace_root: Some(dir.path()),
            policy_override: Some(&policy),
            plan_override: Some(&plan),
            execute: false,
            allow_unsigned: false,
            secret: Some(b"wrong-key"),
        },
        &scope,
    )
    .is_err());
    assert!(replay(
        store.as_ref(),
        &ReplayOptions {
            receipt_id: "../evil",
            receipts_dir: Some(&receipts),
            workspace_root: Some(dir.path()),
            policy_override: Some(&policy),
            plan_override: Some(&plan),
            execute: false,
            allow_unsigned: false,
            secret: Some(secret),
        },
        &scope,
    )
    .is_err());
    let mut tampered = env.clone();
    tampered["axes"]["execution"]["status"] = json!("FAIL");
    assert!(verify_promotion(
        &tampered,
        &PromotionOptions {
            rollout_digest: dig,
            pr_head: sha,
            allow_partial_with_approval: false,
            approved_gaps: &[],
            allow_unverified_mutation: false,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_err());

    // Executed replay detects plan digest drift without running tampered commands.
    let rcpt_path = receipts.join(format!("{rcpt}.json"));
    let orig_rcpt = fs::read_to_string(&rcpt_path).unwrap();
    fs::write(
        &plan,
        "[checks.ok]\nargv = [\"python3\", \"-c\", \"raise SystemExit(1)\"]\ntimeout = 10\n",
    )
    .unwrap();
    let drifted = replay(
        store.as_ref(),
        &ReplayOptions {
            receipt_id: rcpt,
            receipts_dir: Some(&receipts),
            workspace_root: Some(dir.path()),
            policy_override: Some(&policy),
            plan_override: Some(&plan),
            execute: true,
            allow_unsigned: false,
            secret: Some(secret),
        },
        &scope,
    )
    .unwrap();
    assert_eq!(drifted["isomorphic"], false);
    assert_eq!(drifted["drift_reason"], "policy_or_plan_digest_changed");
    fs::write(
        &plan,
        "[checks.ok]\nargv = [\"python3\", \"-c\", \"print('ok')\"]\ntimeout = 10\n",
    )
    .unwrap();
    // Tamper on disk rejected
    let mut disk_tamper: Value = serde_json::from_str(&orig_rcpt).unwrap();
    disk_tamper["repo"] = json!("demo/shop");
    fs::write(&rcpt_path, serde_json::to_vec(&disk_tamper).unwrap()).unwrap();
    assert!(replay(
        store.as_ref(),
        &ReplayOptions {
            receipt_id: rcpt,
            receipts_dir: Some(&receipts),
            workspace_root: Some(dir.path()),
            policy_override: Some(&policy),
            plan_override: Some(&plan),
            execute: false,
            allow_unsigned: false,
            secret: Some(secret),
        },
        &scope,
    )
    .is_err());

    // B8 admission checks: exact match, bad digest, stale SHA, MUTATION_FAILED.
    assert!(verify_promotion(
        &env,
        &PromotionOptions {
            rollout_digest: dig,
            pr_head: sha,
            allow_partial_with_approval: false,
            approved_gaps: &[],
            allow_unverified_mutation: false,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_ok());
    let wrong_dig = format!("sha256:{}", "0".repeat(64));
    assert!(verify_promotion(
        &env,
        &PromotionOptions {
            rollout_digest: &wrong_dig,
            pr_head: sha,
            allow_partial_with_approval: false,
            approved_gaps: &[],
            allow_unverified_mutation: false,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_err());
    assert!(verify_promotion(
        &env,
        &PromotionOptions {
            rollout_digest: dig,
            pr_head: &"f".repeat(40),
            allow_partial_with_approval: false,
            approved_gaps: &[],
            allow_unverified_mutation: false,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_err());
    let mut mut_fail = env.clone();
    mut_fail["axes"]["behavioral_strength"]["status"] = json!("MUTATION_FAILED");
    mut_fail["signature_sha256"] = json!(sign_envelope(&mut_fail, Some(secret)));
    assert!(verify_promotion(
        &mut_fail,
        &PromotionOptions {
            rollout_digest: dig,
            pr_head: sha,
            allow_partial_with_approval: false,
            approved_gaps: &[],
            allow_unverified_mutation: false,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_err());

    // Partial receipt requires explicit gap approval.
    let partial_env = verify_pr(
        store.as_ref(),
        &VerifyPrOptions {
            base: "demo",
            head: "head",
            repo: "demo/pricing",
            policy_path: &policy,
            plan_path: &plan,
            execute: true,
            oracle_result: None,
            fresh_reviewers: None,
            receipts_dir: Some(&receipts),
            secret: Some(secret),
            allow_unsigned: false,
        },
        &scope,
    )
    .unwrap();
    let pdig = partial_env["candidate_digest"].as_str().unwrap();
    let psha = partial_env["head_commit"].as_str().unwrap();
    assert_eq!(
        partial_env["axes"]["epistemic_coverage"]["status"],
        "PARTIAL_FALLBACK"
    );
    assert!(verify_promotion(
        &partial_env,
        &PromotionOptions {
            rollout_digest: pdig,
            pr_head: psha,
            allow_partial_with_approval: false,
            approved_gaps: &[],
            allow_unverified_mutation: true,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_err());
    assert!(verify_promotion(
        &partial_env,
        &PromotionOptions {
            rollout_digest: pdig,
            pr_head: psha,
            allow_partial_with_approval: true,
            approved_gaps: &[],
            allow_unverified_mutation: true,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_err());
    let approved_codes: Vec<String> = partial_env["axes"]["epistemic_coverage"]["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| {
            format!(
                "{}:{}",
                g["code"].as_str().unwrap(),
                g["target"].as_str().unwrap()
            )
        })
        .collect();
    assert!(verify_promotion(
        &partial_env,
        &PromotionOptions {
            rollout_digest: pdig,
            pr_head: psha,
            allow_partial_with_approval: true,
            approved_gaps: &approved_codes,
            allow_unverified_mutation: true,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_ok());

    // Argo CD rollout verification + B8 digest binding.
    let image = format!("ghcr.io/demo/pricing@{dig}");
    let argo_app = json!({
        "kind": "Application",
        "metadata": {"name": "pricing-prod"},
        "spec": {"project": "core", "source": {"repoURL": "https://example.invalid/gitops"}},
        "status": {
            "sync": {"status": "Synced", "revision": sha},
            "health": {"status": "Healthy"},
            "summary": {"images": [image]}
        }
    });
    assert!(verify_argo_rollout(
        &argo_app,
        &ArgoRolloutOptions {
            project: "core",
            name: "pricing-prod",
            revision: sha,
            image: &image,
            envelope: Some(&env),
            allow_unverified_mutation: false,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_ok());

    // Multi-source, mutable tag, wrong digest, unhealthy rejected.
    let mut multi = argo_app.clone();
    multi["spec"]["sources"] = json!([{}]);
    assert!(verify_argo_rollout(
        &multi,
        &ArgoRolloutOptions {
            project: "core",
            name: "pricing-prod",
            revision: sha,
            image: &image,
            envelope: None,
            allow_unverified_mutation: false,
            allow_unsigned: false,
            secret: None,
        }
    )
    .is_err());
    assert!(verify_argo_rollout(
        &argo_app,
        &ArgoRolloutOptions {
            project: "core",
            name: "pricing-prod",
            revision: sha,
            image: "ghcr.io/demo/pricing:latest",
            envelope: None,
            allow_unverified_mutation: false,
            allow_unsigned: false,
            secret: None,
        }
    )
    .is_err());
    let mut unhealthy = argo_app.clone();
    unhealthy["status"]["health"]["status"] = json!("Degraded");
    assert!(verify_argo_rollout(
        &unhealthy,
        &ArgoRolloutOptions {
            project: "core",
            name: "pricing-prod",
            revision: sha,
            image: &image,
            envelope: None,
            allow_unverified_mutation: false,
            allow_unsigned: false,
            secret: None,
        }
    )
    .is_err());
    assert!(verify_argo_rollout(
        &argo_app,
        &ArgoRolloutOptions {
            project: "core",
            name: "pricing-prod",
            revision: sha,
            image: &image,
            envelope: Some(&partial_env),
            allow_unverified_mutation: true,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_err());
}

#[test]
fn cli_exit_codes_for_oracle_verify_pr_replay_and_rollout() {
    let (dir, db, _store) = setup_store();
    let ws = stage_ts_workspace();
    let bin = env!("CARGO_BIN_EXE_linchpin");
    let base_file = root().join("examples/pricing/index.ts");

    // oracle exit 0 on strict, exit 1 on weakened
    let ok = Command::new(bin)
        .args([
            "oracle",
            "--work-dir",
            ws.path().to_str().unwrap(),
            "--target",
            "pricing/index.ts",
            "--base-file",
            base_file.to_str().unwrap(),
            "--",
            "node",
            "shop/checkout.mjs",
        ])
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));

    let bad = Command::new(bin)
        .args([
            "oracle",
            "--work-dir",
            ws.path().to_str().unwrap(),
            "--target",
            "pricing/index.ts",
            "--base-file",
            base_file.to_str().unwrap(),
            "--",
            "node",
            "shop/weak.mjs",
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));

    // verify-pr & replay (fail closed without HMAC key)
    let plan = dir.path().join("quality.toml");
    let policy = dir.path().join("presubmit.toml");
    let receipts = dir.path().join("receipts");
    fs::write(
        &plan,
        "[checks.ok]\nargv = [\"python3\", \"-c\", \"print('ok')\"]\ntimeout = 10\n",
    )
    .unwrap();
    fs::write(
        &policy,
        "mandatory = [\"ok\"]\nfallback = [\"ok\"]\n\n[repos]\n\"demo/pricing\" = [\"ok\"]\n\"demo/shop\" = [\"ok\"]\n",
    )
    .unwrap();
    let no_hmac = Command::new(bin)
        .env_remove("LINCHPIN_HMAC_KEY")
        .env("LINCHPIN_DB", &db)
        .env("LINCHPIN_RUNS", dir.path().join("runs"))
        .args([
            "verify-pr",
            "demo",
            "demo_complete",
            "demo/pricing",
            "--policy",
            policy.to_str().unwrap(),
            "--plan",
            plan.to_str().unwrap(),
            "--receipts-dir",
            receipts.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(no_hmac.status.code(), Some(2));

    let vp_ok = Command::new(bin)
        .env("LINCHPIN_HMAC_KEY", "cli-test-secret")
        .env("LINCHPIN_DB", &db)
        .env("LINCHPIN_RUNS", dir.path().join("runs"))
        .args([
            "verify-pr",
            "demo",
            "demo_complete",
            "demo/pricing",
            "--policy",
            policy.to_str().unwrap(),
            "--plan",
            plan.to_str().unwrap(),
            "--run",
            "--receipts-dir",
            receipts.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(vp_ok.status.code(), Some(0));
    let env_val: Value = serde_json::from_slice(&vp_ok.stdout).unwrap();
    let rcpt = env_val["receipt_id"].as_str().unwrap();

    let rep_ok = Command::new(bin)
        .env("LINCHPIN_HMAC_KEY", "cli-test-secret")
        .env("LINCHPIN_DB", &db)
        .env("LINCHPIN_RUNS", dir.path().join("runs"))
        .args([
            "replay",
            rcpt,
            "--receipts-dir",
            receipts.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--plan",
            plan.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(rep_ok.status.code(), Some(0));

    let vp_partial = Command::new(bin)
        .env("LINCHPIN_HMAC_KEY", "cli-test-secret")
        .env("LINCHPIN_DB", &db)
        .env("LINCHPIN_RUNS", dir.path().join("runs"))
        .args([
            "verify-pr",
            "demo",
            "head",
            "demo/pricing",
            "--policy",
            policy.to_str().unwrap(),
            "--plan",
            plan.to_str().unwrap(),
            "--run",
            "--receipts-dir",
            receipts.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(vp_partial.status.code(), Some(3));

    // verify-rollout exit 0 valid / exit 2 mismatch
    let dig = env_val["candidate_digest"].as_str().unwrap();
    let sha = env_val["head_commit"].as_str().unwrap();
    let img = format!("ghcr.io/demo/pricing@{dig}");
    let app_path = dir.path().join("argo.json");
    let env_path = receipts.join(format!("{rcpt}.json"));
    fs::write(
        &app_path,
        json!({
            "kind": "Application",
            "metadata": {"name": "pricing-prod"},
            "spec": {"project": "core", "source": {"repoURL": "https://example.invalid/gitops"}},
            "status": {
                "sync": {"status": "Synced", "revision": sha},
                "health": {"status": "Healthy"},
                "summary": {"images": [img]}
            }
        })
        .to_string(),
    )
    .unwrap();
    let ro_ok = Command::new(bin)
        .env("LINCHPIN_HMAC_KEY", "cli-test-secret")
        .args([
            "verify-rollout",
            "--project",
            "core",
            "--name",
            "pricing-prod",
            "--revision",
            sha,
            "--image",
            &img,
            "--envelope",
            env_path.to_str().unwrap(),
            "--app-file",
            app_path.to_str().unwrap(),
            "--allow-unverified-mutation",
        ])
        .output()
        .unwrap();
    assert_eq!(ro_ok.status.code(), Some(0));

    let ro_bad = Command::new(bin)
        .args([
            "verify-rollout",
            "--project",
            "core",
            "--name",
            "pricing-prod",
            "--revision",
            sha,
            "--image",
            "ghcr.io/demo/pricing:mutable",
            "--app-file",
            app_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ro_bad.status.code(), Some(2));
}

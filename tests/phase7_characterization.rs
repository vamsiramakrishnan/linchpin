//! Phase 7 characterization tests locking exact JSON schemas, keys, and CLI exit codes
//! before complexity refactoring and public-boundary typing.

use linchpin::artifact_store::ArtifactStore;
use linchpin::auth::AuthorizedScope;
use linchpin::checks::{load_plan_bytes, run_selected_in};
use linchpin::ingestion::ingest;
use linchpin::model::{Batch, Edge};
use linchpin::primitives::{bisect, overlay, wave, OverlayOptions, WaveOptions};
use linchpin::release::{
    sign_envelope, verify_argo_rollout, verify_promotion, ArgoRolloutOptions, PromotionOptions,
};
use linchpin::store::{SQLiteStore, Store};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_linchpin");
const QUOTE: &str = "scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().";
const SECRET: &[u8] = b"phase7-char-hmac-secret";
const HEAD_SHA: &str = "962cc0b5de5c143233f63fa3efd04479c61aba5f";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn sorted_keys(val: &Value) -> Vec<String> {
    let mut keys: Vec<String> = val
        .as_object()
        .expect("expected JSON object")
        .keys()
        .cloned()
        .collect();
    keys.sort();
    keys
}

fn setup_demo_store() -> (TempDir, PathBuf, SQLiteStore) {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("char.sqlite");
    let store = SQLiteStore::open(db.to_str().unwrap()).unwrap();
    ingest(&store, &root().join("examples/demo.json"), None).unwrap();
    ingest(&store, &root().join("examples/head.json"), Some("demo")).unwrap();
    (dir, db, store)
}

fn signed_complete_envelope() -> (Value, String) {
    let cand = format!("sha256:{}", "a".repeat(64));
    let mut env = json!({
        "receipt_id": "rcpt_20261226_962cc0b_deadbeef",
        "candidate_digest": cand,
        "base": "demo",
        "head": "head",
        "repo": "demo/pricing",
        "head_commit": HEAD_SHA,
        "policy_sha256": "b".repeat(64),
        "plan_sha256": "c".repeat(64),
        "policy_path": "presubmit.toml",
        "plan_path": "quality.toml",
        "signature_alg": "hmac-sha256",
        "signature_sha256": "",
        "axes": {
            "execution": {"status": "PASS", "run_status": "pass"},
            "epistemic_coverage": {
                "status": "COMPLETE",
                "coverage": "indexed_scope",
                "fallback_reasons": [],
                "gaps": []
            },
            "behavioral_strength": {"status": "MUTATION_VERIFIED", "score": 1.0}
        },
        "fresh_reviewers": {},
        "presubmit": {
            "coverage": "indexed_scope",
            "fallback_reasons": [],
            "run": {"status": "pass"}
        },
        "reproduce_locally": "linchpin replay rcpt_20261226_962cc0b_deadbeef"
    });
    let sig = sign_envelope(&env, Some(SECRET));
    env["signature_sha256"] = json!(sig);
    (env, cand)
}

fn setup_dirty_workspace(parent: &Path) -> PathBuf {
    let ws = parent.join("ws");
    fs::create_dir_all(&ws).unwrap();
    let orig = fs::read_to_string(root().join("examples/pricing/index.ts")).unwrap();
    fs::write(ws.join("index.ts"), &orig).unwrap();
    let git = |args: &[&str]| {
        let st = Command::new("git")
            .args(args)
            .current_dir(&ws)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    git(&["init", "-q"]);
    git(&["add", "index.ts"]);
    git(&["commit", "-q", "-m", "base"]);
    let dirty = orig.replace(
        "export function quote(",
        "export function quote( // guard\n",
    );
    let dirty = format!("{dirty}\nif (quantity <= 0) throw new Error('bad');\n");
    fs::write(ws.join("index.ts"), dirty).unwrap();
    ws
}

#[test]
fn char_artifact_store_execution_stats_schema() {
    let store = ArtifactStore::open(&root().join("examples/demo.json")).unwrap();
    let stats = serde_json::to_value(store.execution_stats().unwrap()).unwrap();
    assert_eq!(
        sorted_keys(&stats),
        vec!["decoded_targets", "durable_graph"]
    );
    assert_eq!(stats["durable_graph"], json!(false));
    assert!(stats["decoded_targets"].is_array());
}

#[test]
fn char_verify_promotion_and_argo_rollout_schemas() {
    let (env, cand) = signed_complete_envelope();
    let promo = serde_json::to_value(
        verify_promotion(
            &env,
            &PromotionOptions {
                rollout_digest: &cand,
                pr_head: HEAD_SHA,
                allow_partial_with_approval: false,
                approved_gaps: &[],
                allow_unverified_mutation: false,
                allow_unsigned: false,
                secret: Some(SECRET),
            },
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        sorted_keys(&promo),
        vec!["admitted", "candidate_digest", "head_commit", "receipt_id"]
    );
    assert_eq!(promo["admitted"], json!(true));
    assert_eq!(promo["candidate_digest"], json!(cand));
    assert_eq!(promo["head_commit"], json!(HEAD_SHA));
    assert_eq!(promo["receipt_id"], env["receipt_id"]);

    let image = format!("ghcr.io/demo/pricing@{cand}");
    let app = json!({
        "kind": "Application",
        "metadata": {"name": "pricing-app"},
        "spec": {
            "project": "default",
            "source": {"repoURL": "https://example.com/gitops.git"}
        },
        "status": {
            "sync": {"revision": HEAD_SHA, "status": "Synced"},
            "health": {"status": "Healthy"},
            "summary": {"images": [image]}
        }
    });

    let without_env = serde_json::to_value(
        verify_argo_rollout(
            &app,
            &ArgoRolloutOptions {
                project: "default",
                name: "pricing-app",
                revision: HEAD_SHA,
                image: &image,
                envelope: None,
                allow_unverified_mutation: false,
                allow_unsigned: false,
                secret: Some(SECRET),
            },
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        sorted_keys(&without_env),
        vec!["app", "evidence", "image", "project", "revision"]
    );
    assert!(without_env.get("promotion").is_none());

    let with_env = serde_json::to_value(
        verify_argo_rollout(
            &app,
            &ArgoRolloutOptions {
                project: "default",
                name: "pricing-app",
                revision: HEAD_SHA,
                image: &image,
                envelope: Some(&env),
                allow_unverified_mutation: false,
                allow_unsigned: false,
                secret: Some(SECRET),
            },
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        sorted_keys(&with_env),
        vec![
            "app",
            "evidence",
            "image",
            "project",
            "promotion",
            "revision"
        ]
    );
    assert_eq!(
        sorted_keys(&with_env["promotion"]),
        vec!["admitted", "candidate_digest", "head_commit", "receipt_id"]
    );
    assert_eq!(with_env["promotion"]["admitted"], json!(true));
}

#[test]
fn char_checks_run_selected_in_dry_run_and_executed_schemas() {
    let dir = TempDir::new().unwrap();
    let plan = b"[checks.ok]\nargv = [\"python3\", \"-c\", \"print('ok')\"]\ntimeout = 10\n";
    let names = vec!["ok".to_string()];
    let (sha, specs) = load_plan_bytes(plan, &names).unwrap();

    let dry =
        serde_json::to_value(run_selected_in(&names, &sha, &specs, true, dir.path()).unwrap())
            .unwrap();
    assert_eq!(
        sorted_keys(&dry),
        vec!["checks", "dry_run", "plan_sha256", "status"]
    );
    assert_eq!(dry["dry_run"], json!(true));
    assert_eq!(dry["status"], json!("dry_run"));
    assert_eq!(
        sorted_keys(&dry["checks"][0]),
        vec!["argv", "name", "timeout"]
    );

    let exec =
        serde_json::to_value(run_selected_in(&names, &sha, &specs, false, dir.path()).unwrap())
            .unwrap();
    assert_eq!(
        sorted_keys(&exec),
        vec![
            "checks",
            "commit",
            "dirty",
            "plan_sha256",
            "run_id",
            "status"
        ]
    );
    assert_eq!(exec["status"], json!("pass"));
    assert_eq!(
        sorted_keys(&exec["checks"][0]),
        vec![
            "duration_ms",
            "exit_code",
            "log",
            "name",
            "status",
            "truncated"
        ]
    );
    assert_eq!(exec["checks"][0]["exit_code"], json!(0));
    assert_eq!(exec["checks"][0]["truncated"], json!(false));
    assert_eq!(exec["checks"][0]["log"], json!("ok.log"));
}

#[test]
fn char_primitives_overlay_wave_and_bisect_schemas() {
    let (dir, _db, store) = setup_demo_store();
    let scope = AuthorizedScope::unrestricted_local();

    // Overlay schema and behavioral guard detection against git HEAD.
    let ws = setup_dirty_workspace(dir.path());
    let ov = overlay(
        &store,
        &OverlayOptions {
            base_view: "demo",
            workspace_root: &ws,
            dirty_paths: &["index.ts".to_string()],
            repo: None,
            check_contracts: true,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(
        sorted_keys(&ov),
        vec![
            "base_view",
            "behavioral_deltas",
            "boundary_ratchet",
            "coverage",
            "dirty_files",
            "exposed_external_pins",
            "gaps",
            "overlay_id",
            "recommended_next_call",
            "repo",
            "symbol_signature_delta",
        ]
    );
    assert!(ov["behavioral_deltas"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d.as_str().unwrap().contains("quantity <= 0")));

    // Wave schema with transitive consumer cycle.
    let cyc_store = SQLiteStore::open_memory().unwrap();
    let sym = "scip:scip-typescript npm @demo/prov 1.0.0 `index.ts`/api().";
    let pkg_a = "pkg:npm/%40demo/a@1.0.0";
    let pkg_b = "pkg:npm/%40demo/b@1.0.0";
    let def_proof = json!({"path": "index.ts", "range": [0, 0, 0, 3]});
    let batches = BTreeMap::from([
        (
            "b_prov".to_string(),
            Batch {
                edges: vec![Edge::new(
                    sym,
                    "defined_in",
                    "file:demo/prov//index.ts",
                    def_proof.clone(),
                )],
                gaps: vec![],
                ..Default::default()
            },
        ),
        (
            "b_a".to_string(),
            Batch {
                edges: vec![
                    Edge::new(
                        "file:demo/a//use.ts",
                        "references",
                        sym,
                        json!({"path": "use.ts", "range": [0, 0, 0, 3]}),
                    ),
                    Edge::new(pkg_a, "built_from", "repo:demo/a", json!({})),
                    Edge::new(pkg_a, "depends_on", pkg_b, json!({})),
                ],
                gaps: vec![],
                ..Default::default()
            },
        ),
        (
            "b_b".to_string(),
            Batch {
                edges: vec![
                    Edge::new(pkg_b, "built_from", "repo:demo/b", json!({})),
                    Edge::new(pkg_b, "depends_on", pkg_a, json!({})),
                ],
                gaps: vec![],
                ..Default::default()
            },
        ),
    ]);
    let commit = "a".repeat(40);
    let fsha = "b".repeat(64);
    let manifest = json!({
        "version": 1,
        "view": "cyc",
        "targets": [
            {"repo": "demo/prov", "target": "ts", "status": "indexed", "commit": commit, "pins": {}, "gaps": [], "batch": "b_prov", "files": {"file:demo/prov//index.ts": fsha}},
            {"repo": "demo/a", "target": "ts", "status": "indexed", "commit": commit, "pins": {"demo/prov": commit}, "gaps": [], "purl": pkg_a, "batch": "b_a", "files": {"file:demo/a//use.ts": fsha}},
            {"repo": "demo/b", "target": "ts", "status": "indexed", "commit": commit, "pins": {}, "gaps": [], "purl": pkg_b, "batch": "b_b", "files": {"file:demo/b//index.ts": fsha}}
        ]
    });
    cyc_store.publish("cyc", &manifest, &batches).unwrap();
    let w = wave(
        &cyc_store,
        &WaveOptions {
            view: "cyc",
            target_symbol: sym,
            intent: "deprecate",
            max_lines_per_pr: 200,
            design_doc_threshold: 2,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(
        sorted_keys(&w),
        vec![
            "coverage",
            "gaps",
            "intent",
            "max_lines_per_pr",
            "provider_repo",
            "reach_repos",
            "requires_design_doc",
            "symbol",
            "view",
            "waves",
        ]
    );
    assert!(w["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["code"] == "CYCLE_DETECTED"));
    let retire = w["waves"].as_array().unwrap().last().unwrap();
    assert_eq!(retire["kind"], json!("retire_deprecated"));
    assert_eq!(retire["blocked_by_gaps"], json!(true));

    // Bisect schema on demo -> head.
    let bs = bisect(
        &store,
        "demo",
        "head",
        "service:demo/store/shop",
        None,
        3,
        &scope,
    )
    .unwrap();
    assert_eq!(
        sorted_keys(&bs),
        vec![
            "base_view",
            "coverage",
            "fault_span",
            "gaps",
            "head_view",
            "implicated_repos",
            "matched_spans",
            "rollback_target",
            "service",
            "suspect_changes",
        ]
    );
}

#[test]
fn char_cli_dispatch_exits_zero_with_json_stdout() {
    let (dir, db, _store) = setup_demo_store();
    let plan = dir.path().join("quality.toml");
    fs::write(
        &plan,
        "[checks.unit]\nargv = [\"python3\", \"-c\", \"print('ok')\"]\ntimeout = 10\n",
    )
    .unwrap();
    let cases: Vec<Vec<String>> = vec![
        vec!["view", "demo"],
        vec!["query", "reverse", QUOTE, "--view", "demo"],
        vec!["diff", "demo", "head", "demo/pricing"],
        vec!["capsule", "--view", "demo", "--focus", QUOTE],
        vec!["wave", "--view", "demo", "--symbol", QUOTE],
        vec!["bisect", "demo", "head", "service:demo/store/shop"],
        vec![
            "check",
            "unit",
            "--plan",
            plan.to_str().unwrap(),
            "--dry-run",
        ],
    ]
    .into_iter()
    .map(|v| v.into_iter().map(String::from).collect())
    .collect();

    for args in cases {
        let out = Command::new(BIN)
            .env("LINCHPIN_DB", &db)
            .env_remove("LINCHPIN_AUTH_POLICY")
            .env_remove("DEPWALK_AUTH_POLICY")
            .env_remove("LINCHPIN_MANIFEST")
            .env_remove("DEPWALK_MANIFEST")
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(parsed.is_object(), "args={args:?} stdout={parsed}");
    }
}

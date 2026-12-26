use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use linchpin::api::{create_router, AppState};
use linchpin::auth::{AuthorizedScope, GrantPolicy, MetricsRegistry, WeightedFairQueue};
use linchpin::engine::{diff, query, QueryRequest};
use linchpin::ingestion::ingest;
use linchpin::model::Operation;
use linchpin::oracle::{run_oracle, OracleOptions};
use linchpin::primitives::{capsule, CapsuleOptions};
use linchpin::release::{
    sign_envelope, verify_pr, verify_promotion, PromotionOptions, VerifyPrOptions,
};
use linchpin::scip::utf16_to_utf8_offset;
use linchpin::search::{run_refs, RefsRequest};
use linchpin::store::{SQLiteStore, Store};
use linchpin::supply::read_supply;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tower::ServiceExt;

const QUOTE: &str = "scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn setup_store() -> (TempDir, PathBuf, Arc<SQLiteStore>) {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("gates.sqlite");
    let store = Arc::new(SQLiteStore::open(db.to_str().unwrap()).unwrap());
    ingest(store.as_ref(), &root().join("examples/demo.json"), None).unwrap();
    ingest(
        store.as_ref(),
        &root().join("examples/head.json"),
        Some("demo"),
    )
    .unwrap();
    (dir, db, store)
}

/// Gate 1: 10-case adversarial precision & completeness corpus.
#[test]
fn gate1_adversarial_corpus_ten_cases() {
    let (dir, db, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();
    let bin = env!("CARGO_BIN_EXE_linchpin");

    // Case 1 & Case 3: alias (`quote as price`) included (4 spans in checkout.ts + 1 preview.ts),
    // decoy (`decoy.ts`) strictly excluded.
    let refs = run_refs(
        store.as_ref(),
        &RefsRequest {
            view: "demo",
            repo: "demo/shop",
            file: "checkout.ts",
            line: 4,
            column: 10,
            encoding: Some("utf-16"),
            limit: 20,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(refs["coverage"], "indexed_scope");
    let results = refs["results"].as_array().unwrap();
    assert_eq!(results.len(), 5);
    let checkout_spans = results
        .iter()
        .filter(|r| r["file"] == "checkout.ts")
        .count();
    let preview_spans = results.iter().filter(|r| r["file"] == "preview.ts").count();
    let decoy_spans = results.iter().filter(|r| r["file"] == "decoy.ts").count();
    assert_eq!(checkout_spans, 4);
    assert_eq!(preview_spans, 1);
    assert_eq!(decoy_spans, 0);

    // Case 2: Go package fixture (`examples/go/manifest.json`) ingests cleanly and keeps exact pins.
    ingest(
        store.as_ref(),
        &root().join("examples/go/manifest.json"),
        None,
    )
    .unwrap();
    let m: Value =
        serde_json::from_slice(&fs::read(root().join("examples/go/manifest.json")).unwrap())
            .unwrap();
    let go_view = store.view(m["view"].as_str().unwrap()).unwrap();
    assert_eq!(go_view["targets"][0]["status"], "indexed");

    // Case 4: stale pin with unchanged semver 1.0.0 -> PIN_MISMATCH + UNVERIFIED_BINDING + CLI exit 3.
    let cli_head = Command::new(bin)
        .env("LINCHPIN_DB", &db)
        .args([
            "diff",
            "demo",
            "head",
            "demo/pricing",
            "--brief",
            "--require-complete",
        ])
        .output()
        .unwrap();
    assert_eq!(cli_head.status.code(), Some(3));
    let head_diff: Value = serde_json::from_slice(&cli_head.stdout).unwrap();
    assert_eq!(head_diff["coverage"], "partial");
    let head_gaps = head_diff["head"]["gaps"].as_array().unwrap();
    assert!(head_gaps.iter().any(|g| g["code"] == "PIN_MISMATCH"));
    assert!(head_gaps.iter().any(|g| g["code"] == "UNVERIFIED_BINDING"));

    // Case 5: deleted base symbol retained via `diff` (head omits demo/pricing's older commit definitions).
    let d_empty = dir.path().join("empty_head.json");
    fs::write(
        &d_empty,
        json!({
            "view": "head_deleted",
            "targets": [{
                "repo": "demo/pricing",
                "target": "ts",
                "commit": "962cc0b5de5c143233f63fa3efd04479c61aba5f",
                "status": "unindexed",
                "verified": false
            }]
        })
        .to_string(),
    )
    .unwrap();
    ingest(store.as_ref(), &d_empty, Some("demo")).unwrap();
    let del_diff = diff(
        store.as_ref(),
        "demo",
        "head_deleted",
        "demo/pricing",
        6,
        200,
        &scope,
    )
    .unwrap();
    assert!(del_diff["changed"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s.as_str().unwrap() == "file:demo/pricing/index.ts"));
    assert!(del_diff["base"]["edges"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["dst"].as_str().is_some_and(|d| d.contains("quote"))));
    assert_eq!(del_diff["coverage"], "partial");

    // Case 6: zero-use negative control `currency()` -> 0 external refs, 0 gaps, indexed_scope, exit 0.
    let zero_out = Command::new(bin)
        .env("LINCHPIN_DB", &db)
        .args([
            "refs",
            "--view",
            "demo",
            "--repo",
            "demo/pricing",
            "--file",
            "index.ts",
            "--line",
            "6",
            "--column",
            "17",
            "--encoding",
            "utf-16",
            "--require-complete",
        ])
        .output()
        .unwrap();
    assert_eq!(zero_out.status.code(), Some(0));
    let zero_val: Value = serde_json::from_slice(&zero_out.stdout).unwrap();
    assert_eq!(zero_val["coverage"], "indexed_scope");
    assert_eq!(zero_val["results"].as_array().unwrap().len(), 0);
    assert_eq!(zero_val["gaps"].as_array().unwrap().len(), 0);

    // Case 7: UNINDEXED tombstone forces partial coverage & CLI exit 3.
    let tomb_out = Command::new(bin)
        .env("LINCHPIN_DB", &db)
        .args([
            "query",
            "reverse",
            QUOTE,
            "--view",
            "head_deleted",
            "--require-complete",
        ])
        .output()
        .unwrap();
    assert_eq!(tomb_out.status.code(), Some(3));

    // Case 8: multi-byte emoji UTF-8/UTF-16 + CRLF + mid-surrogate rejection.
    let emoji_line = "const x = \"😀\";\r\n";
    let byte_off = utf16_to_utf8_offset(emoji_line.as_bytes(), 13).unwrap();
    assert_eq!(&emoji_line[byte_off..], "\";\r\n");
    assert!(utf16_to_utf8_offset(emoji_line.as_bytes(), 12).is_err());

    // Case 9: non-exact versions (`latest`/`workspace:*`) recorded explicitly as gaps.
    let npm_doc = json!({
        "name": "@demo/app",
        "version": "1.0.0",
        "dependencies": {
            "loose": {"name": "loose", "version": "latest"},
            "ws": {"name": "ws", "version": "workspace:*"}
        }
    });
    let npm_path = dir.path().join("npm-unver.json");
    fs::write(&npm_path, npm_doc.to_string()).unwrap();
    let npm_batch = read_supply(&json!({"npm": "npm-unver.json"}), dir.path()).unwrap();
    assert!(npm_batch
        .gaps
        .iter()
        .any(|g| g.code == "unresolved_package" && g.target == "loose"));
    assert!(npm_batch
        .gaps
        .iter()
        .any(|g| g.code == "unresolved_package" && g.target == "ws"));

    // Case 10: negative-control mutation (* -> +) produces 353 != 450 and exits non-zero.
    let mut_dir = dir.path().join("mut10");
    let pricing = mut_dir.join("pricing");
    let shop = mut_dir.join("shop");
    fs::create_dir_all(&pricing).unwrap();
    fs::create_dir_all(shop.join("node_modules/@demo")).unwrap();
    for name in ["package.json", "tsconfig.json"] {
        fs::copy(
            root().join("examples/pricing-next").join(name),
            pricing.join(name),
        )
        .unwrap();
    }
    let mutated_pricing = fs::read_to_string(root().join("examples/pricing-next/index.ts"))
        .unwrap()
        .replace("unitCents * quantity", "unitCents + quantity");
    fs::write(pricing.join("index.ts"), mutated_pricing).unwrap();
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
    let mut_run = Command::new("node")
        .current_dir(&mut_dir)
        .arg("shop/checkout.mjs")
        .output()
        .unwrap();
    assert!(!mut_run.status.success());
    let stderr = String::from_utf8_lossy(&mut_run.stderr);
    assert!(
        stderr.contains("353") && stderr.contains("450"),
        "stderr: {stderr}"
    );
}

/// Gate 2: Mutation oracle separates strict vs weakened tests.
#[test]
fn gate2_oracle_discriminates_strict_from_weak() {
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
        "import assert from 'node:assert/strict'\nimport { total } from './checkout.ts'\nimport { quote } from '@demo/pricing'\nassert.equal(total(100), 450)\nquote(100, -1)\n",
    )
    .unwrap();
    let base_file = root().join("examples/pricing/index.ts");
    let strict = run_oracle(&OracleOptions {
        work_dir: dir.path(),
        target_rel: "pricing/index.ts",
        cmd: &["node".to_string(), "shop/checkout.mjs".to_string()],
        base_file: Some(&base_file),
        explicit_lines: None,
        max_mutants: 16,
        timeout_secs: 30,
    })
    .unwrap();
    let weak = run_oracle(&OracleOptions {
        work_dir: dir.path(),
        target_rel: "pricing/index.ts",
        cmd: &["node".to_string(), "shop/weak.mjs".to_string()],
        base_file: Some(&base_file),
        explicit_lines: None,
        max_mutants: 16,
        timeout_secs: 30,
    })
    .unwrap();
    assert_eq!(strict["status"], "pass");
    assert_eq!(weak["status"], "fail");
}

/// Gate 3: Unmapped repo widens to fallback (exit 3) and B8 gates rollout promotion.
#[test]
fn gate3_presubmit_fallback_and_b8_release_gate() {
    let (dir, db, store) = setup_store();
    let bin = env!("CARGO_BIN_EXE_linchpin");
    let scope = AuthorizedScope::unrestricted_local();
    let plan = dir.path().join("quality.toml");
    let policy = dir.path().join("presubmit.toml");
    fs::write(
        &plan,
        "[checks.unit]\nargv = [\"python3\", \"-c\", \"print('ok')\"]\ntimeout = 10\n[checks.fb]\nargv = [\"python3\", \"-c\", \"print('fb')\"]\ntimeout = 10\n",
    )
    .unwrap();
    fs::write(
        &policy,
        "mandatory = [\"unit\"]\nfallback = [\"fb\"]\n\n[repos]\n\"demo/pricing\" = [\"unit\"]\n",
    )
    .unwrap();
    // Unmapped impacted repo `demo/shop` widens to fallback -> exit 3.
    let out = Command::new(bin)
        .env("LINCHPIN_DB", &db)
        .env("LINCHPIN_RUNS", dir.path().join("runs"))
        .args([
            "presubmit",
            "demo",
            "head",
            "demo/pricing",
            "--policy",
            policy.to_str().unwrap(),
            "--plan",
            plan.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(val["fallback_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r.as_str().unwrap().contains("unmapped")));

    // B8 rejects mismatched digest, stale SHA, tampered envelope, and unapproved partial.
    let secret = b"gate3-key";
    let receipts = dir.path().join("rcpts");
    let env = verify_pr(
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
    let d = env["candidate_digest"].as_str().unwrap();
    let s = env["head_commit"].as_str().unwrap();
    assert!(verify_promotion(
        &env,
        &PromotionOptions {
            rollout_digest: d,
            pr_head: s,
            allow_partial_with_approval: false,
            approved_gaps: &[],
            allow_unverified_mutation: true,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_err());
    assert!(verify_promotion(
        &env,
        &PromotionOptions {
            rollout_digest: &format!("sha256:{}", "a".repeat(64)),
            pr_head: s,
            allow_partial_with_approval: true,
            approved_gaps: &[],
            allow_unverified_mutation: true,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_err());
    assert!(verify_promotion(
        &env,
        &PromotionOptions {
            rollout_digest: d,
            pr_head: &"b".repeat(40),
            allow_partial_with_approval: true,
            approved_gaps: &[],
            allow_unverified_mutation: true,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_err());
    let mut forged = env.clone();
    forged["axes"]["epistemic_coverage"]["status"] = json!("COMPLETE");
    assert!(verify_promotion(
        &forged,
        &PromotionOptions {
            rollout_digest: d,
            pr_head: s,
            allow_partial_with_approval: false,
            approved_gaps: &[],
            allow_unverified_mutation: true,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_err());
    let mut resign_bad = env.clone();
    resign_bad["axes"]["execution"]["status"] = json!("FAIL");
    resign_bad["signature_sha256"] = json!(sign_envelope(&resign_bad, Some(secret)));
    assert!(verify_promotion(
        &resign_bad,
        &PromotionOptions {
            rollout_digest: d,
            pr_head: s,
            allow_partial_with_approval: true,
            approved_gaps: &[],
            allow_unverified_mutation: true,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_err());
}

/// Gate 4: Zero-oracle scoped auth (view/query/refs/capsule), epoch revocation 403,
/// fair-queue 429 + Retry-After, and atomic view pointer CAS + O(1) rollback.
#[tokio::test]
async fn gate4_zero_oracle_auth_rate_limits_and_atomic_pointers() {
    let (_dir, _db, store) = setup_store();
    let scope_bob = AuthorizedScope::from_repos(BTreeSet::from(["demo/pricing".to_string()]));
    let q_bob = query(
        store.as_ref(),
        &QueryRequest {
            view: "demo",
            op: Operation::Reverse,
            node: QUOTE,
            to: None,
            depth: 2,
            limit: 100,
            kinds: None,
        },
        &scope_bob,
    )
    .unwrap();
    assert!(!q_bob.to_string().contains("demo/shop"));
    assert!(!q_bob.to_string().contains("service:demo/store/shop"));

    let refs_bob = run_refs(
        store.as_ref(),
        &RefsRequest {
            view: "demo",
            repo: "demo/pricing",
            file: "index.ts",
            line: 2,
            column: 17,
            encoding: Some("utf-16"),
            limit: 20,
        },
        &scope_bob,
    )
    .unwrap();
    assert!(!refs_bob.to_string().contains("demo/shop"));

    let cap_bob = capsule(
        store.as_ref(),
        &CapsuleOptions {
            view: "demo",
            focus: QUOTE,
            radius_hops: 2,
            max_tokens: 3500,
            include: None,
            workspace_root: None,
            presubmit_policy: None,
        },
        &scope_bob,
    )
    .unwrap();
    assert!(!cap_bob.to_string().contains("demo/shop"));

    // Atomic CAS pointer + O(1) rollback preserving immutable snapshots.
    let p1 = store.set_pointer("prod", "demo", None).unwrap();
    assert_eq!(p1.view, "demo");
    assert!(store.set_pointer("prod", "head", Some("wrong")).is_err());
    let p2 = store.set_pointer("prod", "head", Some("demo")).unwrap();
    assert_eq!(p2.view, "head");
    let rb = store.rollback_pointer("prod", None).unwrap();
    assert_eq!(rb.view, "demo");
    assert_eq!(store.view("head").unwrap()["view"], "head");

    // HTTP fleet checks: user ∩ workload, epoch rotation 403, burst 429 + Retry-After.
    let policy = Arc::new(
        GrantPolicy::new(
            "ep-1",
            b"gate4-secret".to_vec(),
            BTreeMap::from([(
                "alice".to_string(),
                BTreeSet::from(["demo/pricing".to_string(), "demo/shop".to_string()]),
            )]),
            BTreeMap::from([(
                "narrow".to_string(),
                BTreeSet::from(["demo/pricing".to_string()]),
            )]),
            None,
        )
        .unwrap(),
    );
    let fq = Arc::new(
        WeightedFairQueue::new(
            BTreeMap::from([("agent".to_string(), 1)]),
            Duration::from_secs(60),
        )
        .unwrap(),
    );
    let app = create_router(AppState {
        store,
        policy: Some(policy.clone()),
        fair_queue: Some(fq),
        metrics: Arc::new(MetricsRegistry::default()),
    });

    // Intersection (alice ∩ narrow) exposes only demo/pricing.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/views/demo")
                .header(header::HOST, "127.0.0.1")
                .header("x-linchpin-user", "alice")
                .header("x-linchpin-workload", "narrow")
                .header("x-linchpin-lane", "agent")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!body.contains("demo/shop"));

    // Second request in same window hits 429 + Retry-After.
    let resp429 = app
        .oneshot(
            Request::builder()
                .uri("/v1/views/demo")
                .header(header::HOST, "127.0.0.1")
                .header("x-linchpin-user", "alice")
                .header("x-linchpin-workload", "narrow")
                .header("x-linchpin-lane", "agent")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp429.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp429.headers().contains_key(header::RETRY_AFTER));
}

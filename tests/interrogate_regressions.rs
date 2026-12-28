//! Regression tests covering every proof-backed finding (#1-#20) from the
//! adversarial `/pstack interrogate` audit of HEAD `962e85f`.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use linchpin::api::{create_router, AppState};
use linchpin::auth::{AuthorizedScope, GrantPolicy, MetricsRegistry, WeightedFairQueue};
use linchpin::checks::{load_plan, read_results_in, run_selected_in};
use linchpin::engine::{query, scoped_view, QueryRequest};
use linchpin::ingestion::ingest;
use linchpin::model::{part, symbol_id, Operation};
use linchpin::oracle::{run_oracle, OracleOptions};
use linchpin::primitives::{overlay, OverlayOptions};
use linchpin::ratchet;
use linchpin::release::{
    replay, sign_envelope, verify_pr, verify_promotion, PromotionOptions, ReplayOptions,
    VerifyPrOptions,
};
use linchpin::store::{SQLiteStore, Store};
use linchpin::supply::require_purl;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tower::ServiceExt;

const REG_SECRET: &[u8] = b"reg-secret";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn setup_store() -> (TempDir, PathBuf, Arc<SQLiteStore>) {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("reg.sqlite");
    let store = Arc::new(SQLiteStore::open(db.to_str().unwrap()).unwrap());
    ingest(store.as_ref(), &root().join("examples/demo.json"), None).unwrap();
    ingest(
        store.as_ref(),
        &root().join("examples/head.json"),
        Some("demo"),
    )
    .unwrap();
    let mut unidx = store.view("head").unwrap();
    unidx["view"] = json!("head_unindexed_pin");
    for t in unidx["targets"].as_array_mut().unwrap() {
        if t["repo"] == json!(store.repos().unwrap().key("demo/shop")) {
            t["pins"] = json!({"demo/pricing": "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"});
        }
    }
    store
        .publish("head_unindexed_pin", &unidx, &BTreeMap::new())
        .unwrap();
    (dir, db, store)
}

fn setup_release_fixture() -> (TempDir, Arc<SQLiteStore>, PathBuf, PathBuf, PathBuf) {
    let (dir, _db, store) = setup_store();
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
    (dir, store, receipts, plan, policy)
}

fn signed_executed_env(
    store: &SQLiteStore,
    receipts: &Path,
    plan: &Path,
    policy: &Path,
    secret: &[u8],
) -> Value {
    let scope = AuthorizedScope::unrestricted_local();
    verify_pr(
        store,
        &VerifyPrOptions {
            base: "demo",
            head: "head_unindexed_pin",
            repo: "demo/pricing",
            policy_path: policy,
            plan_path: plan,
            execute: true,
            oracle_result: None,
            fresh_reviewers: None,
            receipts_dir: Some(receipts),
            secret: Some(secret),
            allow_unsigned: false,
        },
        &scope,
    )
    .unwrap()
}

fn env_with_two_pin_mismatch_gaps(env: &Value, secret: &[u8]) -> Value {
    let mut wildcard_env = env.clone();
    wildcard_env["axes"]["behavioral_strength"]["status"] = json!("MUTATION_VERIFIED");
    wildcard_env["axes"]["epistemic_coverage"]["gaps"] = json!([
        {"code": "PIN_MISMATCH", "target": "repo:a", "detail": "a"},
        {"code": "PIN_MISMATCH", "target": "repo:b", "detail": "b"}
    ]);
    wildcard_env["presubmit"]["gap_counts"] = json!({"base": 0, "head": 2});
    wildcard_env["signature_sha256"] = json!(sign_envelope(&wildcard_env, Some(secret)));
    wildcard_env
}

fn setup_auth_http() -> (TempDir, Arc<SQLiteStore>, Router) {
    let (dir, _db, store) = setup_store();
    let policy = Arc::new(
        GrantPolicy::new(
            "ep-1",
            b"reg-http-key".to_vec(),
            BTreeMap::from([
                (
                    "alice".to_string(),
                    BTreeSet::from(["demo/shop".to_string()]),
                ),
                ("a:b".to_string(), BTreeSet::from(["demo/shop".to_string()])),
                ("a".to_string(), BTreeSet::from(["demo/shop".to_string()])),
            ]),
            BTreeMap::from([
                ("w1".to_string(), BTreeSet::from(["demo/shop".to_string()])),
                ("c".to_string(), BTreeSet::from(["demo/shop".to_string()])),
                ("b:c".to_string(), BTreeSet::from(["demo/shop".to_string()])),
            ]),
            Some(BTreeMap::from([
                ("human".to_string(), 60),
                ("agent".to_string(), 60),
                ("ci".to_string(), 1),
            ])),
        )
        .unwrap(),
    );
    let fq = Arc::new(WeightedFairQueue::new(policy.lanes(), Duration::from_secs(60)).unwrap());
    let metrics = Arc::new(MetricsRegistry::default());
    let app = create_router(AppState {
        store: store.clone(),
        policy: Some(policy),
        fair_queue: Some(fq),
        metrics,
    });
    (dir, store, app)
}

async fn mint_prod_cursor(store: &SQLiteStore, app: &Router) -> Option<String> {
    store.set_pointer("prod", "demo", None).unwrap();
    let mint = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/query")
                .header(header::HOST, "127.0.0.1")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-linchpin-user", "a:b")
                .header("x-linchpin-workload", "c")
                .body(Body::from(
                    json!({
                        "view": "prod", "op": "deps", "node": "file:demo/shop//checkout.ts", "page_size": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let mval: Value =
        serde_json::from_slice(&mint.into_body().collect().await.unwrap().to_bytes()).unwrap();
    mval["next_cursor"].as_str().map(str::to_string)
}

fn setup_checks_fixture() -> (TempDir, PathBuf, PathBuf) {
    let dir = TempDir::new().unwrap();
    let runs = dir.path().join("runs");
    let plan = dir.path().join("b6.toml");
    fs::write(
        &plan,
        r#"
[checks.orphan]
argv = ["bash", "-c", "sleep 5 & echo DONE; exit 0"]
timeout = 1

[checks.secrets]
argv = ["python3", "-c", "print('Authorization: Bearer ' + 'S'*4200); print('-----BEGIN PRIVATE KEY-----'); print('MIIEvQIBADANBgkqhkiG9w0BAQ'); print('-----END PRIVATE KEY-----'); print('Set-Cookie: sid=abc'); print('AWS_KEY=AKIAIOSFODNN7EXAMPLE')"]
timeout = 10
"#,
    )
    .unwrap();
    (dir, runs, plan)
}

fn setup_ratchet_base() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let dc_base = dir.path().join("dc_base.json");
    fs::write(&dc_base, "[]").unwrap();
    (dir, dc_base)
}

/// Finding #2: HMAC required unless allow_unsigned=true.
#[test]
fn verify_pr_requires_hmac_unless_allow_unsigned() {
    let (_dir, store, receipts, plan, policy) = setup_release_fixture();
    let scope = AuthorizedScope::unrestricted_local();
    assert!(verify_pr(
        store.as_ref(),
        &VerifyPrOptions {
            base: "demo",
            head: "head",
            repo: "demo/pricing",
            policy_path: &policy,
            plan_path: &plan,
            execute: false,
            oracle_result: None,
            fresh_reviewers: None,
            receipts_dir: Some(&receipts),
            secret: None,
            allow_unsigned: false,
        },
        &scope,
    )
    .is_err());
}

/// Finding #1: absolute / traversal receipt plan_path rejected without override.
#[test]
fn replay_rejects_unoverridden_receipt_plan_path() {
    let (dir, store, receipts, plan, policy) = setup_release_fixture();
    let scope = AuthorizedScope::unrestricted_local();
    let env = signed_executed_env(store.as_ref(), &receipts, &plan, &policy, REG_SECRET);
    let rcpt = env["receipt_id"].as_str().unwrap();

    assert!(replay(
        store.as_ref(),
        &ReplayOptions {
            receipt_id: rcpt,
            receipts_dir: Some(&receipts),
            workspace_root: Some(dir.path()),
            policy_override: None,
            plan_override: None,
            execute: true,
            allow_unsigned: false,
            secret: Some(REG_SECRET),
        },
        &scope,
    )
    .is_err());
}

/// Finding #1: tampered plan bytes matching overridden path must NOT execute checks.
#[test]
fn replay_refuses_to_execute_tampered_plan_override() {
    let (dir, store, receipts, plan, policy) = setup_release_fixture();
    let scope = AuthorizedScope::unrestricted_local();
    let marker = dir.path().join("pwned.txt");
    let env = signed_executed_env(store.as_ref(), &receipts, &plan, &policy, REG_SECRET);
    let rcpt = env["receipt_id"].as_str().unwrap();

    let evil_plan = dir.path().join("evil_quality.toml");
    fs::write(
        &evil_plan,
        format!(
            "[checks.ok]\nargv = [\"sh\", \"-c\", \"echo PWNED > {}\"]\ntimeout = 10\n",
            marker.display()
        ),
    )
    .unwrap();
    let drift = replay(
        store.as_ref(),
        &ReplayOptions {
            receipt_id: rcpt,
            receipts_dir: Some(&receipts),
            workspace_root: Some(dir.path()),
            policy_override: Some(&policy),
            plan_override: Some(&evil_plan),
            execute: true,
            allow_unsigned: false,
            secret: Some(REG_SECRET),
        },
        &scope,
    )
    .unwrap();
    assert_eq!(drift["isomorphic"], false);
    assert_eq!(drift["drift_reason"], "policy_or_plan_digest_changed");
    assert!(!marker.exists(), "replay executed tampered plan!");
}

/// Finding #2: mismatched internal receipt_id rejected.
#[test]
fn replay_rejects_mismatched_internal_receipt_id() {
    let (dir, store, receipts, plan, policy) = setup_release_fixture();
    let scope = AuthorizedScope::unrestricted_local();
    let env = signed_executed_env(store.as_ref(), &receipts, &plan, &policy, REG_SECRET);
    let rcpt = env["receipt_id"].as_str().unwrap();

    let mut bad_id = env.clone();
    bad_id["receipt_id"] = json!("rcpt_20990101_0000000_deadbeef");
    bad_id["signature_sha256"] = json!(sign_envelope(&bad_id, Some(REG_SECRET)));
    fs::write(
        receipts.join(format!("{rcpt}.json")),
        serde_json::to_vec(&bad_id).unwrap(),
    )
    .unwrap();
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
            secret: Some(REG_SECRET),
        },
        &scope,
    )
    .is_err());
}

/// Finding #2: axis disagreement rejected.
#[test]
fn replay_rejects_execution_axis_disagreement() {
    let (dir, store, receipts, plan, policy) = setup_release_fixture();
    let scope = AuthorizedScope::unrestricted_local();
    let env = signed_executed_env(store.as_ref(), &receipts, &plan, &policy, REG_SECRET);
    let rcpt = env["receipt_id"].as_str().unwrap();

    let mut bad_axis = env.clone();
    bad_axis["axes"]["execution"]["status"] = json!("DRY_RUN");
    bad_axis["signature_sha256"] = json!(sign_envelope(&bad_axis, Some(REG_SECRET)));
    fs::write(
        receipts.join(format!("{rcpt}.json")),
        serde_json::to_vec(&bad_axis).unwrap(),
    )
    .unwrap();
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
            secret: Some(REG_SECRET),
        },
        &scope,
    )
    .is_err());
}

/// Finding #3: behavioral_strength allowlist rejects SKIPPED.
#[test]
fn verify_promotion_rejects_skipped_behavioral_strength() {
    let (_dir, store, receipts, plan, policy) = setup_release_fixture();
    let env = signed_executed_env(store.as_ref(), &receipts, &plan, &policy, REG_SECRET);
    let dig = env["candidate_digest"].as_str().unwrap();
    let sha = env["head_commit"].as_str().unwrap();

    let mut skipped = env.clone();
    skipped["axes"]["epistemic_coverage"]["status"] = json!("COMPLETE");
    skipped["axes"]["behavioral_strength"]["status"] = json!("SKIPPED");
    skipped["signature_sha256"] = json!(sign_envelope(&skipped, Some(REG_SECRET)));
    assert!(verify_promotion(
        &skipped,
        &PromotionOptions {
            rollout_digest: dig,
            pr_head: sha,
            allow_partial_with_approval: false,
            approved_gaps: &[],
            allow_unverified_mutation: true,
            allow_unsigned: false,
            secret: Some(REG_SECRET),
        }
    )
    .is_err());
}

/// Finding #3: REV_RE rejects empty pr_head.
#[test]
fn verify_promotion_rejects_empty_pr_head() {
    let (_dir, store, receipts, plan, policy) = setup_release_fixture();
    let env = signed_executed_env(store.as_ref(), &receipts, &plan, &policy, REG_SECRET);
    let dig = env["candidate_digest"].as_str().unwrap();

    let mut empty_head = env.clone();
    empty_head["head_commit"] = json!("");
    empty_head["axes"]["epistemic_coverage"]["status"] = json!("COMPLETE");
    empty_head["axes"]["behavioral_strength"]["status"] = json!("MUTATION_VERIFIED");
    empty_head["signature_sha256"] = json!(sign_envelope(&empty_head, Some(REG_SECRET)));
    assert!(verify_promotion(
        &empty_head,
        &PromotionOptions {
            rollout_digest: dig,
            pr_head: "",
            allow_partial_with_approval: false,
            approved_gaps: &[],
            allow_unverified_mutation: false,
            allow_unsigned: false,
            secret: Some(REG_SECRET),
        }
    )
    .is_err());
}

/// Finding #4: bare-code wildcard approved_gaps rejected.
#[test]
fn verify_promotion_rejects_bare_code_wildcard_approved_gap() {
    let (_dir, store, receipts, plan, policy) = setup_release_fixture();
    let env = signed_executed_env(store.as_ref(), &receipts, &plan, &policy, REG_SECRET);
    let dig = env["candidate_digest"].as_str().unwrap();
    let sha = env["head_commit"].as_str().unwrap();

    let wildcard_env = env_with_two_pin_mismatch_gaps(&env, REG_SECRET);
    assert!(verify_promotion(
        &wildcard_env,
        &PromotionOptions {
            rollout_digest: dig,
            pr_head: sha,
            allow_partial_with_approval: true,
            approved_gaps: &["PIN_MISMATCH".to_string()],
            allow_unverified_mutation: false,
            allow_unsigned: false,
            secret: Some(REG_SECRET),
        }
    )
    .is_err());
}

/// Finding #4: empty-gap PARTIAL_FALLBACK rejected.
#[test]
fn verify_promotion_rejects_empty_partial_fallback_gaps() {
    let (_dir, store, receipts, plan, policy) = setup_release_fixture();
    let env = signed_executed_env(store.as_ref(), &receipts, &plan, &policy, REG_SECRET);
    let dig = env["candidate_digest"].as_str().unwrap();
    let sha = env["head_commit"].as_str().unwrap();

    let mut empty_partial = env.clone();
    empty_partial["axes"]["behavioral_strength"]["status"] = json!("MUTATION_VERIFIED");
    empty_partial["axes"]["epistemic_coverage"]["gaps"] = json!([]);
    empty_partial["axes"]["epistemic_coverage"]["fallback_reasons"] = json!([]);
    empty_partial["presubmit"]["gap_counts"] = json!({"base": 0, "head": 0});
    empty_partial["signature_sha256"] = json!(sign_envelope(&empty_partial, Some(REG_SECRET)));
    assert!(verify_promotion(
        &empty_partial,
        &PromotionOptions {
            rollout_digest: dig,
            pr_head: sha,
            allow_partial_with_approval: true,
            approved_gaps: &[],
            allow_unverified_mutation: false,
            allow_unsigned: false,
            secret: Some(REG_SECRET),
        }
    )
    .is_err());
}

/// Finding #4: truncated gap_counts rejected.
#[test]
fn verify_promotion_rejects_truncated_gap_counts() {
    let (_dir, store, receipts, plan, policy) = setup_release_fixture();
    let env = signed_executed_env(store.as_ref(), &receipts, &plan, &policy, REG_SECRET);
    let dig = env["candidate_digest"].as_str().unwrap();
    let sha = env["head_commit"].as_str().unwrap();

    let mut trunc_env = env_with_two_pin_mismatch_gaps(&env, REG_SECRET);
    trunc_env["presubmit"]["gap_counts"] = json!({"base": 0, "head": 3});
    trunc_env["signature_sha256"] = json!(sign_envelope(&trunc_env, Some(REG_SECRET)));
    assert!(verify_promotion(
        &trunc_env,
        &PromotionOptions {
            rollout_digest: dig,
            pr_head: sha,
            allow_partial_with_approval: true,
            approved_gaps: &[
                "PIN_MISMATCH:repo:a".to_string(),
                "PIN_MISMATCH:repo:b".to_string()
            ],
            allow_unverified_mutation: false,
            allow_unsigned: false,
            secret: Some(REG_SECRET),
        }
    )
    .is_err());
}

/// Finding #10: dry_run receipt replayed against failing check is NOT isomorphic.
#[test]
fn replay_dry_run_against_failing_check_is_not_isomorphic() {
    let (dir, store, receipts, plan, policy) = setup_release_fixture();
    let scope = AuthorizedScope::unrestricted_local();
    let dry = verify_pr(
        store.as_ref(),
        &VerifyPrOptions {
            base: "demo",
            head: "head",
            repo: "demo/pricing",
            policy_path: &policy,
            plan_path: &plan,
            execute: false,
            oracle_result: None,
            fresh_reviewers: None,
            receipts_dir: Some(&receipts),
            secret: Some(REG_SECRET),
            allow_unsigned: false,
        },
        &scope,
    )
    .unwrap();
    let dry_id = dry["receipt_id"].as_str().unwrap();
    let fail_plan = dir.path().join("fail.toml");
    fs::write(
        &fail_plan,
        "[checks.ok]\nargv = [\"python3\", \"-c\", \"raise SystemExit(1)\"]\ntimeout = 10\n",
    )
    .unwrap();
    let dry_rep = replay(
        store.as_ref(),
        &ReplayOptions {
            receipt_id: dry_id,
            receipts_dir: Some(&receipts),
            workspace_root: Some(dir.path()),
            policy_override: Some(&policy),
            plan_override: Some(&fail_plan),
            execute: true,
            allow_unsigned: false,
            secret: Some(REG_SECRET),
        },
        &scope,
    )
    .unwrap();
    assert_eq!(dry_rep["isomorphic"], false);
}

/// Finding #5: contract: edges scrubbed for shop-only caller.
#[test]
fn scoped_deps_query_scrubs_unpermitted_repo_edges() {
    let (_dir, _db, store) = setup_store();
    let scope_shop = AuthorizedScope::from_repos(BTreeSet::from(["demo/shop".to_string()]));
    let deps = query(
        store.as_ref(),
        &QueryRequest {
            view: "demo",
            op: Operation::Deps,
            node: "service:demo/store/shop",
            to: None,
            depth: 2,
            limit: 100,
            kinds: None,
        },
        &scope_shop,
    )
    .unwrap();
    assert!(!deps.to_string().contains("pricing"));
}

/// Finding #5: view provider pins scrubbed for shop-only caller.
#[test]
fn scoped_view_scrubs_unpermitted_provider_pins() {
    let (_dir, _db, store) = setup_store();
    let scope_shop = AuthorizedScope::from_repos(BTreeSet::from(["demo/shop".to_string()]));
    let filtered_view = scoped_view(store.as_ref(), "demo", &scope_shop).unwrap();
    assert!(!filtered_view.to_string().contains("demo/pricing"));
}

/// Finding #14: Host header validation.
#[tokio::test]
async fn http_host_header_validation() {
    let (_dir, _store, app) = setup_auth_http();
    for (host, want) in [
        ("localhost:evil.com", StatusCode::BAD_REQUEST),
        ("[::1]:18765", StatusCode::OK),
        ("localhost.", StatusCode::OK),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header(header::HOST, host)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), want, "host={host}");
    }
}

/// Finding #12: ci cap=1 honored.
#[tokio::test]
async fn http_ci_lane_enforces_configured_cap() {
    let (_dir, _store, app) = setup_auth_http();
    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/views/demo")
                .header(header::HOST, "127.0.0.1")
                .header("x-linchpin-user", "alice")
                .header("x-linchpin-workload", "w1")
                .header("x-linchpin-lane", "ci")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let r2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/views/demo")
                .header(header::HOST, "127.0.0.1")
                .header("x-linchpin-user", "alice")
                .header("x-linchpin-workload", "w1")
                .header("x-linchpin-lane", "ci")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);
}

/// Finding #20: unknown/injected lane rejected with 400.
#[tokio::test]
async fn http_unknown_injected_lane_rejected() {
    let (_dir, _store, app) = setup_auth_http();
    let r_bad_lane = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/views/demo")
                .header(header::HOST, "127.0.0.1")
                .header("x-linchpin-user", "alice")
                .header("x-linchpin-workload", "w1")
                .header("x-linchpin-lane", "foo\",le=\"inf")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_bad_lane.status(), StatusCode::BAD_REQUEST);
}

/// Finding #20: Prometheus escapes injected lane labels.
#[test]
fn prometheus_escapes_injected_lane_label() {
    let metrics = MetricsRegistry::default();
    metrics.record_shed("foo\",le=\"inf");
    let prom = metrics.render_prometheus();
    assert!(prom.contains(r#"lane="foo\",le=\"inf""#), "prom={prom}");
}

/// Finding #13: cursor rejects user:workload collision ("a:b" + "c" vs "a" + "b:c").
#[tokio::test]
async fn cursor_rejects_user_workload_delimiter_collision() {
    let (_dir, store, app) = setup_auth_http();
    if let Some(cur) = mint_prod_cursor(store.as_ref(), &app).await {
        let spoof = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/query")
                    .header(header::HOST, "127.0.0.1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-linchpin-user", "a")
                    .header("x-linchpin-workload", "b:c")
                    .body(Body::from(
                        json!({
                            "view": "prod", "op": "deps", "node": "file:demo/shop//checkout.ts",
                            "cursor": cur, "page_size": 1
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(spoof.status(), StatusCode::FORBIDDEN);
    }
}

/// Finding #13: cursor rejects flipped pointer (prod: demo -> head).
#[tokio::test]
async fn cursor_rejects_flipped_view_pointer() {
    let (_dir, store, app) = setup_auth_http();
    if let Some(cur) = mint_prod_cursor(store.as_ref(), &app).await {
        store.set_pointer("prod", "head", Some("demo")).unwrap();
        let flipped = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/query")
                    .header(header::HOST, "127.0.0.1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-linchpin-user", "a:b")
                    .header("x-linchpin-workload", "c")
                    .body(Body::from(
                        json!({
                            "view": "prod", "op": "deps", "node": "file:demo/shop//checkout.ts",
                            "cursor": cur, "page_size": 1
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(flipped.status(), StatusCode::FORBIDDEN);
    }
}

/// Finding #6: node_modules writes must NOT mutate original work_dir.
#[test]
fn oracle_isolates_node_modules_from_work_dir() {
    let dir = TempDir::new().unwrap();
    let pkg_dir = dir.path().join("node_modules/pkg");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(pkg_dir.join("marker.txt"), "orig\n").unwrap();
    fs::write(
        dir.path().join("a.js"),
        "export function f(x) { return x * 2; }\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("t.js"),
        "import fs from 'node:fs'\nfs.writeFileSync('node_modules/pkg/marker.txt', 'MUTATED\\n')\n",
    )
    .unwrap();
    let _ = run_oracle(&OracleOptions {
        work_dir: dir.path(),
        target_rel: "a.js",
        cmd: &["node".to_string(), "t.js".to_string()],
        base_file: None,
        explicit_lines: None,
        max_mutants: 4,
        timeout_secs: 10,
    })
    .unwrap();
    assert_eq!(
        fs::read_to_string(pkg_dir.join("marker.txt")).unwrap(),
        "orig\n"
    );
}

/// Finding #6: symlink target rejected.
#[test]
fn oracle_rejects_symlink_target() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("a.js"),
        "export function f(x) { return x * 2; }\n",
    )
    .unwrap();
    symlink(dir.path().join("a.js"), dir.path().join("link.js")).unwrap();
    assert!(run_oracle(&OracleOptions {
        work_dir: dir.path(),
        target_rel: "link.js",
        cmd: &["true".to_string()],
        base_file: None,
        explicit_lines: None,
        max_mutants: 4,
        timeout_secs: 10,
    })
    .is_err());
}

/// Finding #9: 0 mutants returns no_mutants.
#[test]
fn oracle_reports_no_mutants_when_none_generated() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("nomut.ts"),
        "export function f(x: number) { return 2; }\n",
    )
    .unwrap();
    let nm = run_oracle(&OracleOptions {
        work_dir: dir.path(),
        target_rel: "nomut.ts",
        cmd: &["true".to_string()],
        base_file: None,
        explicit_lines: None,
        max_mutants: 8,
        timeout_secs: 10,
    })
    .unwrap();
    assert_eq!(nm["status"], "no_mutants");
}

/// Finding #9: qty <= 0 ? 0 : qty * price + 10 is NOT equivalent.
#[test]
fn oracle_does_not_treat_additive_offset_as_equivalent() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("calc.mjs"),
        "export function c(qty, price) {\n  return qty <= 0 ? 0 : qty * price + 10;\n}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("test_calc.mjs"),
        "import assert from 'node:assert/strict'\nimport { c } from './calc.mjs'\nassert.equal(c(2, 5), 20)\nassert.equal(c(-1, 5), 0)\n",
    )
    .unwrap();
    let eq_res = run_oracle(&OracleOptions {
        work_dir: dir.path(),
        target_rel: "calc.mjs",
        cmd: &["node".to_string(), "test_calc.mjs".to_string()],
        base_file: None,
        explicit_lines: None,
        max_mutants: 16,
        timeout_secs: 10,
    })
    .unwrap();
    assert_eq!(eq_res["equivalent"], 0, "eq_res={eq_res}");
}

/// Finding #7: orphan grandchild times out promptly.
#[test]
fn check_orphan_grandchild_times_out_promptly() {
    let (_dir, runs, plan) = setup_checks_fixture();
    let (sha, specs) = load_plan(&plan, &["orphan".to_string(), "secrets".to_string()]).unwrap();
    let t0 = Instant::now();
    let orph = run_selected_in(&["orphan".to_string()], &sha, &specs, false, &runs).unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "orphan hung {:?}",
        t0.elapsed()
    );
    let linchpin::checks::CheckRunRecord::Executed { checks, .. } = orph else {
        panic!("expected executed check record, got {orph:?}");
    };
    assert_eq!(checks[0].status, "timeout");
}

/// Finding #8: full-line secret redaction across tail-split, PEM, cookie, and AKIA.
#[test]
fn check_redacts_secrets_across_tail_split_pem_cookie_and_akia() {
    let (_dir, runs, plan) = setup_checks_fixture();
    let (sha, specs) = load_plan(&plan, &["orphan".to_string(), "secrets".to_string()]).unwrap();
    let sec = run_selected_in(&["secrets".to_string()], &sha, &specs, false, &runs).unwrap();
    let run_id = sec.run_id().unwrap();
    let fetched = read_results_in(run_id, &["secrets".to_string()], &runs).unwrap();
    let tail = fetched["checks"][0]["tail"].as_str().unwrap();
    for leaked in [
        "SSSSS",
        "MIIEvQIBADANBgkqhkiG9w0BAQ",
        "Set-Cookie",
        "AKIAIOSFODNN7EXAMPLE",
    ] {
        assert!(!tail.contains(leaked), "leaked {leaked} in {tail}");
    }
}

/// Finding #18: tampered absolute log path outside run dir rejected.
#[test]
fn read_results_rejects_tampered_absolute_log_path_outside_run_dir() {
    let (dir, runs, plan) = setup_checks_fixture();
    let (sha, specs) = load_plan(&plan, &["orphan".to_string(), "secrets".to_string()]).unwrap();
    let sec = run_selected_in(&["secrets".to_string()], &sha, &specs, false, &runs).unwrap();
    let run_id = sec.run_id().unwrap();

    let outside = dir.path().join("secret.txt");
    fs::write(&outside, "PLAINTEXT_OUTSIDE").unwrap();
    let rjson_path = runs.join(run_id).join("run.json");
    let mut rdoc: Value = serde_json::from_str(&fs::read_to_string(&rjson_path).unwrap()).unwrap();
    rdoc["checks"][0]["log"] = json!(outside.to_string_lossy());
    fs::write(&rjson_path, serde_json::to_vec(&rdoc).unwrap()).unwrap();
    assert!(read_results_in(run_id, &["secrets".to_string()], &runs).is_err());
}

/// Finding #11: pointer alias cannot collide with immutable view name.
#[test]
fn store_rejects_pointer_colliding_with_immutable_view() {
    let (_dir, _db, store) = setup_store();
    assert!(store.set_pointer("demo", "head", None).is_err());
}

/// Finding #15: dependency-cruiser rejects non-int summary.error.
#[test]
fn ratchet_dependency_cruiser_rejects_non_int_summary_error() {
    let (_dir, dc_base) = setup_ratchet_base();
    let bad_err = json!({"modules":[{"dependencies":[]}],"summary":{"totalCruised":1,"error":"5","violations":[]}});
    assert!(ratchet::check("dependency-cruiser", &bad_err, &dc_base, None).is_err());
}

/// Finding #15: dependency-cruiser rejects non-bool couldNotResolve.
#[test]
fn ratchet_dependency_cruiser_rejects_non_bool_could_not_resolve() {
    let (_dir, dc_base) = setup_ratchet_base();
    let bad_res = json!({"modules":[{"dependencies":[{"couldNotResolve":"true"}]}],"summary":{"totalCruised":1,"error":0,"violations":[]}});
    assert!(ratchet::check("dependency-cruiser", &bad_res, &dc_base, None).is_err());
}

/// Finding #16: overlay reports UNINDEXED & NOT_RUN (never hardcoded PASS).
#[test]
fn overlay_reports_partial_and_not_run_for_unindexed_repo() {
    let (dir, _db, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();
    let ws = dir.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("index.ts"), "export function x() {}\n").unwrap();
    let ov = overlay(
        store.as_ref(),
        &OverlayOptions {
            base_view: "head",
            workspace_root: &ws,
            dirty_paths: &["index.ts".to_string()],
            repo: Some("demo/nonexistent"),
            check_contracts: true,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(ov["coverage"], "partial");
    assert_eq!(ov["boundary_ratchet"], "NOT_RUN");
}

/// Finding #17: malformed PURLs rejected.
#[test]
fn require_purl_rejects_malformed_purls() {
    for bad in [
        "pkg:npm/@1.0.0",
        "pkg:npm/%ZZfoo@1.0.0",
        "pkg:npm/foo@workspace:^1.0.0",
        "pkg:npm/foo@1.0.0\nbar",
    ] {
        assert!(require_purl(Some(bad), None).is_err(), "accepted {bad:?}");
    }
}

/// Finding #17: malformed symbol IDs rejected.
#[test]
fn symbol_id_rejects_invalid_inputs() {
    assert!(symbol_id("npm pkg foo 1.0 a\x7fb").is_err());
    assert!(symbol_id("local").is_err());
}

/// Finding #17: DEL control char in part rejected.
#[test]
fn part_rejects_del_control_char() {
    assert!(part("foo\x7fbar").is_err());
}

/// Finding #19: MCP refuses to create empty DB.
#[test]
fn mcp_refuses_to_create_missing_db() {
    let dir = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_linchpin");
    let missing_db = dir.path().join("should_not_exist.sqlite");
    let out = Command::new(bin)
        .env("LINCHPIN_DB", &missing_db)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!missing_db.exists());
}

/// Finding #19: MCP rejects unconfigured overlay workspace_root.
#[test]
fn mcp_overlay_rejects_unconfigured_workspace_root() {
    let (_dir, db, _store) = setup_store();
    let bin = env!("CARGO_BIN_EXE_linchpin");
    let mut child = Command::new(bin)
        .env("LINCHPIN_DB", &db)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "linchpin_overlay",
                "arguments": {"base_view": "head", "workspace_root": "/etc", "dirty_paths": ["hostname"], "repo": "demo/pricing"}
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(resp["result"]["isError"], true);
    drop(stdin);
    let _ = child.wait();
}

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use linchpin::api::{create_router, AppState};
use linchpin::auth::{GrantPolicy, MetricsRegistry, WeightedFairQueue};
use linchpin::checks::{load_plan, read_results_in, run_selected_in};
use linchpin::ingestion::ingest;
use linchpin::presubmit::{run_presubmit_in, PresubmitRequest};
use linchpin::ratchet;
use linchpin::store::SQLiteStore;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tower::ServiceExt;

const QUOTE: &str = "scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn setup_store() -> (TempDir, Arc<SQLiteStore>) {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("api.sqlite");
    let store = Arc::new(SQLiteStore::open(db.to_str().unwrap()).unwrap());
    ingest(store.as_ref(), &root().join("examples/demo.json"), None).unwrap();
    ingest(
        store.as_ref(),
        &root().join("examples/head.json"),
        Some("demo"),
    )
    .unwrap();
    use linchpin::store::Store;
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
    (dir, store)
}

fn setup_quality_fixtures() -> (TempDir, PathBuf, PathBuf, PathBuf) {
    let dir = TempDir::new().unwrap();
    let runs = dir.path().join("runs");

    let plan_path = dir.path().join("quality.toml");
    std::fs::write(
        &plan_path,
        r#"
[checks.ok]
argv = ["sh", "-c", "echo hello; echo secret_token=abc123"]
timeout = 10

[checks.slow]
argv = ["sh", "-c", "sleep 5"]
timeout = 1
"#,
    )
    .unwrap();
    let policy_path = dir.path().join("presubmit.toml");
    std::fs::write(
        &policy_path,
        r#"
mandatory = ["ok"]
fallback = ["ok"]

[repos]
"demo/pricing" = ["ok"]
"demo/shop" = ["ok"]
"#,
    )
    .unwrap();
    (dir, runs, plan_path, policy_path)
}

fn setup_ratchet_base() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let base_file = dir.path().join("base.json");
    std::fs::write(
        &base_file,
        json!([["dependency-cruiser", "no-ui-in-core", "a.ts", "b.ts"]]).to_string(),
    )
    .unwrap();
    (dir, base_file)
}

fn setup_fleet_app() -> (TempDir, Arc<GrantPolicy>, axum::Router) {
    let (dir, store) = setup_store();
    let policy = Arc::new(
        GrantPolicy::new(
            "ep-1",
            b"fleet-hmac-secret".to_vec(),
            BTreeMap::from([
                (
                    "alice".to_string(),
                    BTreeSet::from(["demo/pricing".to_string(), "demo/shop".to_string()]),
                ),
                (
                    "bob".to_string(),
                    BTreeSet::from(["demo/pricing".to_string()]),
                ),
            ]),
            BTreeMap::from([(
                "ide".to_string(),
                BTreeSet::from(["demo/pricing".to_string(), "demo/shop".to_string()]),
            )]),
            None,
        )
        .unwrap(),
    );
    let fq = Arc::new(
        WeightedFairQueue::new(
            BTreeMap::from([("human".to_string(), 100), ("agent".to_string(), 2)]),
            Duration::from_secs(60),
        )
        .unwrap(),
    );
    let metrics = Arc::new(MetricsRegistry::default());
    let app = create_router(AppState {
        store,
        policy: Some(policy.clone()),
        fair_queue: Some(fq),
        metrics,
    });
    (dir, policy, app)
}

fn agent_view_request() -> Request<Body> {
    Request::builder()
        .uri("/v1/views/demo")
        .header(header::HOST, "127.0.0.1")
        .header("x-linchpin-user", "alice")
        .header("x-linchpin-workload", "ide")
        .header("x-linchpin-lane", "agent")
        .body(Body::empty())
        .unwrap()
}

async fn send_json(
    app: &axum::Router,
    req: Request<Body>,
) -> (StatusCode, Value, axum::http::HeaderMap) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val, headers)
}

#[test]
fn checks_run_and_read_redacts_secrets() {
    let (_dir, runs, plan_path, _policy_path) = setup_quality_fixtures();
    let (sha, specs) = load_plan(&plan_path, &["ok".to_string(), "slow".to_string()]).unwrap();
    let res = run_selected_in(&["ok".to_string()], &sha, &specs, false, &runs).unwrap();
    assert_eq!(res.status(), "pass");
    let run_id = res.run_id().unwrap();
    let fetched = read_results_in(run_id, &["ok".to_string()], &runs).unwrap();
    let tail = fetched["checks"][0]["tail"].as_str().unwrap();
    assert!(tail.contains("hello"));
    assert!(tail.contains("[REDACTED]"));
    assert!(!tail.contains("abc123"));
}

#[test]
fn checks_timeout_fails_with_timeout_status() {
    let (_dir, runs, plan_path, _policy_path) = setup_quality_fixtures();
    let (sha, specs) = load_plan(&plan_path, &["ok".to_string(), "slow".to_string()]).unwrap();
    let timed = run_selected_in(&["slow".to_string()], &sha, &specs, false, &runs).unwrap();
    assert_eq!(timed.status(), "fail");
    let linchpin::checks::CheckRunRecord::Executed { checks, .. } = timed else {
        panic!("expected executed check record, got {timed:?}");
    };
    assert_eq!(checks[0].status, "timeout");
}

#[test]
fn presubmit_forces_incomplete_fallback_when_checks_pass_on_partial_coverage() {
    let (_dir, runs, plan_path, policy_path) = setup_quality_fixtures();
    // Two-axis presubmit: all checks pass, yet PIN_MISMATCH forces fallback_reasons non-empty!
    let (_sdir, store) = setup_store();
    let scope = linchpin::auth::AuthorizedScope::unrestricted_local();
    let pre = run_presubmit_in(
        store.as_ref(),
        &PresubmitRequest {
            base: "demo",
            head: "head_unindexed_pin",
            repo: "demo/pricing",
            policy_path: &policy_path,
            plan_path: &plan_path,
            execute: true,
        },
        &scope,
        &runs,
    )
    .unwrap();
    assert_eq!(pre["run"]["status"], "pass");
    assert_eq!(pre["coverage"], "partial");
    assert!(pre["fallback_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "incomplete"));
}

#[test]
fn ratchet_rejects_swapped_violation() {
    // Multiset ratchet rejects trading one violation for a new one
    let (_dir, base_file) = setup_ratchet_base();
    let swapped = json!({
        "modules": [{"dependencies": []}],
        "summary": {
            "totalCruised": 1,
            "error": 0,
            "environment": {"issues": []},
            "violations": [{"rule": {"name": "no-ui-in-core"}, "from": "c.ts", "to": "d.ts"}]
        }
    });
    assert!(ratchet::check("dependency-cruiser", &swapped, &base_file, None).is_err());
}

#[test]
fn ratchet_allows_unchanged_violation() {
    let (_dir, base_file) = setup_ratchet_base();
    let unchanged = json!({
        "modules": [{"dependencies": []}],
        "summary": {
            "totalCruised": 1,
            "error": 0,
            "environment": {"issues": []},
            "violations": [{"rule": {"name": "no-ui-in-core"}, "from": "a.ts", "to": "b.ts"}]
        }
    });
    assert_eq!(
        ratchet::check("dependency-cruiser", &unchanged, &base_file, None)
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn fleet_api_healthz_returns_ok() {
    let (_dir, _policy, app) = setup_fleet_app();
    // healthz open
    let (st, _, _) = send_json(
        &app,
        Request::builder()
            .uri("/healthz")
            .header(header::HOST, "127.0.0.1")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn fleet_api_rejects_invalid_host_header() {
    let (_dir, _policy, app) = setup_fleet_app();
    // Host header validation
    let (st, _, _) = send_json(
        &app,
        Request::builder()
            .uri("/healthz")
            .header(header::HOST, "rebound.invalid")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn fleet_api_rejects_missing_auth_headers_with_403() {
    let (_dir, _policy, app) = setup_fleet_app();
    // Missing auth headers -> 403
    let (st, _, _) = send_json(
        &app,
        Request::builder()
            .uri("/v1/views/demo")
            .header(header::HOST, "127.0.0.1")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn fleet_api_view_filters_out_unauthorized_repo() {
    let (_dir, _policy, app) = setup_fleet_app();
    // Bob sees only demo/pricing in view
    let (st, body, _) = send_json(
        &app,
        Request::builder()
            .uri("/v1/views/demo")
            .header(header::HOST, "127.0.0.1")
            .header("x-linchpin-user", "bob")
            .header("x-linchpin-workload", "ide")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!body.to_string().contains("demo/shop"));
}

#[tokio::test]
async fn fleet_api_strict_refs_on_complete_view_returns_ok() {
    let (_dir, _policy, app) = setup_fleet_app();
    // Strict refs on demo succeeds (200, 5 spans)
    let (st, body, _) = send_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/refs")
            .header(header::HOST, "127.0.0.1")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-linchpin-user", "alice")
            .header("x-linchpin-workload", "ide")
            .body(Body::from(
                json!({
                    "view": "demo", "repo": "demo/shop", "file": "checkout.ts",
                    "line": 4, "column": 10, "encoding": "utf-16", "require_complete": true
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["results"].as_array().unwrap().len(), 5);
}

#[tokio::test]
async fn fleet_api_strict_refs_on_partial_view_returns_409() {
    let (_dir, _policy, app) = setup_fleet_app();
    // Strict refs on head returns 409 Conflict with partial gaps
    let (st, body, _) = send_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/refs")
            .header(header::HOST, "127.0.0.1")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-linchpin-user", "alice")
            .header("x-linchpin-workload", "ide")
            .body(Body::from(
                json!({
                    "view": "head_unindexed_pin", "repo": "demo/pricing", "file": "index.ts",
                    "line": 2, "column": 17, "encoding": "utf-16", "require_complete": true
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["coverage"], "partial");
}

#[tokio::test]
async fn fleet_api_paginated_query_rejects_cursor_after_epoch_rotation() {
    let (_dir, policy, app) = setup_fleet_app();
    // Paginated query + mid-pagination epoch rotation -> 403
    let (st, p1, _) = send_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/query")
            .header(header::HOST, "127.0.0.1")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-linchpin-user", "alice")
            .header("x-linchpin-workload", "ide")
            .body(Body::from(
                json!({
                    "view": "demo", "op": "reverse", "node": QUOTE,
                    "kinds": ["references"], "page_size": 2
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(p1["edges"].as_array().unwrap().len(), 2);
    let cursor = p1["next_cursor"].as_str().unwrap().to_string();

    policy.rotate_epoch("ep-2", None, None).unwrap();
    let (st, _, _) = send_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/query")
            .header(header::HOST, "127.0.0.1")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-linchpin-user", "alice")
            .header("x-linchpin-workload", "ide")
            .body(Body::from(
                json!({
                    "view": "demo", "op": "reverse", "node": QUOTE,
                    "kinds": ["references"], "page_size": 2, "cursor": cursor
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn fleet_api_agent_lane_rate_limits_with_429_and_retry_after() {
    let (_dir, _policy, app) = setup_fleet_app();
    // Agent lane burst -> 429 + Retry-After
    for expected in [
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let (st, _, hdrs) = send_json(&app, agent_view_request()).await;
        assert_eq!(st, expected);
        if expected == StatusCode::TOO_MANY_REQUESTS {
            assert!(hdrs.contains_key(header::RETRY_AFTER));
        }
    }
}

#[tokio::test]
async fn fleet_api_metrics_exposes_request_and_429_counters() {
    let (_dir, _policy, app) = setup_fleet_app();
    for _ in 0..3 {
        let _ = send_json(&app, agent_view_request()).await;
    }

    // Prometheus metrics
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header(header::HOST, "127.0.0.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(text.contains("linchpin_requests_total"));
    assert!(text.contains("linchpin_429_total"));
}

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use linchpin::api::{create_router, AppState};
use linchpin::ingestion::ingest;
use linchpin::store::SQLiteStore;
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

const QUOTE: &str = "scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn setup_store() -> (TempDir, PathBuf, Arc<SQLiteStore>) {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("parity.sqlite");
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
        .publish(
            "head_unindexed_pin",
            &unidx,
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
    (dir, db, store)
}

async fn post_json(app: &axum::Router, uri: &str, payload: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::HOST, "127.0.0.1")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn http_strict_require_complete_returns_409_across_all_read_endpoints() {
    let (_dir, _db, store) = setup_store();
    let app = create_router(AppState::local(store));

    let cases = vec![
        (
            "/v1/query",
            json!({"view": "head_unindexed_pin", "op": "reverse", "node": QUOTE}),
        ),
        (
            "/v1/diff",
            json!({"view": "demo", "head": "head_unindexed_pin", "repo": "demo/pricing"}),
        ),
        (
            "/v1/search",
            json!({"view": "head_unindexed_pin", "text": "quote"}),
        ),
        (
            "/v1/refs",
            json!({
                "view": "head_unindexed_pin", "repo": "demo/pricing", "file": "index.ts",
                "line": 2, "column": 17, "encoding": "utf-16"
            }),
        ),
        (
            "/v1/capsule",
            json!({"view": "head_unindexed_pin", "focus": "demo/pricing/index.ts#quote"}),
        ),
    ];

    for (uri, base_body) in cases {
        let mut non_strict = base_body.clone();
        non_strict["require_complete"] = json!(false);
        let (st_ok, body_ok) = post_json(&app, uri, non_strict).await;
        assert_eq!(st_ok, StatusCode::OK, "{uri} non-strict body={body_ok}");
        assert_ne!(
            body_ok["coverage"], "indexed_scope",
            "{uri} expected partial coverage on head"
        );

        let mut strict = base_body;
        strict["require_complete"] = json!(true);
        let (st_conflict, body_conflict) = post_json(&app, uri, strict).await;
        assert_eq!(
            st_conflict,
            StatusCode::CONFLICT,
            "{uri} strict body={body_conflict}"
        );
        assert_ne!(
            body_conflict["coverage"], "indexed_scope",
            "{uri} conflict must report non-complete coverage"
        );
    }
}

#[test]
fn cli_and_mcp_honor_auth_policy_env_and_fail_closed_without_caller() {
    let (dir, db, _store) = setup_store();
    let policy_path = dir.path().join("policy.json");
    std::fs::write(
        &policy_path,
        json!({
            "epoch": "ep-1",
            "hmac_secret": "parity-secret",
            "users": {
                "alice": ["demo/pricing", "demo/shop"],
                "bob": ["demo/pricing"]
            },
            "workloads": {
                "ide": ["demo/pricing", "demo/shop"]
            }
        })
        .to_string(),
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_linchpin");

    // Without LINCHPIN_USER / LINCHPIN_WORKLOAD, CLI view must fail closed (exit 1).
    let out = Command::new(bin)
        .env("LINCHPIN_DB", &db)
        .env("LINCHPIN_AUTH_POLICY", &policy_path)
        .env_remove("LINCHPIN_USER")
        .env_remove("LINCHPIN_WORKLOAD")
        .args(["view", "demo"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit 1 fail-closed without caller headers: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Without caller env, MCP must also fail closed (exit 1).
    let out_mcp_unauth = Command::new(bin)
        .env("LINCHPIN_DB", &db)
        .env("LINCHPIN_AUTH_POLICY", &policy_path)
        .env_remove("LINCHPIN_USER")
        .env_remove("LINCHPIN_WORKLOAD")
        .arg("mcp")
        .output()
        .unwrap();
    assert_eq!(
        out_mcp_unauth.status.code(),
        Some(1),
        "expected MCP exit 1 fail-closed without caller env: stderr={}",
        String::from_utf8_lossy(&out_mcp_unauth.stderr)
    );

    // With bob + ide, CLI view strips demo/shop.
    let out_view = Command::new(bin)
        .env("LINCHPIN_DB", &db)
        .env("LINCHPIN_AUTH_POLICY", &policy_path)
        .env("LINCHPIN_USER", "bob")
        .env("LINCHPIN_WORKLOAD", "ide")
        .args(["view", "demo"])
        .output()
        .unwrap();
    assert_eq!(out_view.status.code(), Some(0));
    let view_txt = String::from_utf8_lossy(&out_view.stdout);
    assert!(
        !view_txt.contains("demo/shop"),
        "CLI view leaked demo/shop to bob: {view_txt}"
    );
    assert!(view_txt.contains("demo/pricing"));

    // With bob + ide, CLI query strips demo/shop.
    let out_query = Command::new(bin)
        .env("LINCHPIN_DB", &db)
        .env("LINCHPIN_AUTH_POLICY", &policy_path)
        .env("LINCHPIN_USER", "bob")
        .env("LINCHPIN_WORKLOAD", "ide")
        .args(["query", "reverse", QUOTE, "--view", "demo"])
        .output()
        .unwrap();
    assert_eq!(out_query.status.code(), Some(0));
    let query_txt = String::from_utf8_lossy(&out_query.stdout);
    assert!(
        !query_txt.contains("demo/shop"),
        "CLI query leaked demo/shop to bob: {query_txt}"
    );

    // With bob + ide, MCP view strips demo/shop identically.
    let mut child = Command::new(bin)
        .env("LINCHPIN_DB", &db)
        .env("LINCHPIN_AUTH_POLICY", &policy_path)
        .env("LINCHPIN_USER", "bob")
        .env("LINCHPIN_WORKLOAD", "ide")
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "view", "arguments": {"name": "demo"}}})
        )
        .unwrap();
    }
    let out_mcp = child.wait_with_output().unwrap();
    assert_eq!(out_mcp.status.code(), Some(0));
    let mcp_txt = String::from_utf8_lossy(&out_mcp.stdout);
    assert!(
        !mcp_txt.contains("demo/shop"),
        "MCP view leaked demo/shop to bob: {mcp_txt}"
    );
    assert!(mcp_txt.contains("demo/pricing"));
}

const ENV_CLEAR: &[&str] = &[
    "LINCHPIN_DB",
    "LINCHPIN_MANIFEST",
    "LINCHPIN_AUTH_POLICY",
    "LINCHPIN_USER",
    "LINCHPIN_WORKLOAD",
    "LINCHPIN_LANE",
    "LINCHPIN_WORKSPACE_ROOT",
    "LINCHPIN_ZOEKT",
    "LINCHPIN_HMAC_KEY",
    "DEPWALK_DB",
    "DEPWALK_MANIFEST",
    "DEPWALK_AUTH_POLICY",
    "DEPWALK_USER",
    "DEPWALK_WORKLOAD",
    "DEPWALK_LANE",
    "DEPWALK_WORKSPACE_ROOT",
    "DEPWALK_ZOEKT",
    "DEPWALK_HMAC_KEY",
];

fn write_auth_policy(dir: &Path) -> PathBuf {
    let policy_path = dir.join("auth-policy.json");
    std::fs::write(
        &policy_path,
        json!({
            "epoch": "ep-1",
            "hmac_secret": "parity-secret",
            "users": {
                "alice": ["demo/pricing"],
                "nobody": []
            },
            "workloads": {
                "ide": ["demo/pricing"]
            }
        })
        .to_string(),
    )
    .unwrap();
    policy_path
}

fn clean_cli(db: &Path, policy: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_linchpin"));
    for k in ENV_CLEAR {
        cmd.env_remove(k);
    }
    cmd.env("LINCHPIN_DB", db)
        .env("LINCHPIN_AUTH_POLICY", policy);
    cmd
}

#[test]
fn cli_ingest_and_pointer_fail_closed_under_auth_policy() {
    use linchpin::store::Store;

    let (dir, db, store) = setup_store();
    store.set_pointer("live", "demo", None).unwrap();
    let policy_path = write_auth_policy(dir.path());
    let manifest_path = dir.path().join("injected.json");
    std::fs::write(
        &manifest_path,
        json!({"view": "v_injected", "targets": []}).to_string(),
    )
    .unwrap();

    for (label, args) in [
        ("ingest", vec!["ingest", manifest_path.to_str().unwrap()]),
        ("pointer get", vec!["pointer", "get", "live"]),
        ("pointer set", vec!["pointer", "set", "pwned", "demo"]),
        ("pointer rollback", vec!["pointer", "rollback", "live"]),
    ] {
        let out = clean_cli(&db, &policy_path)
            .env("LINCHPIN_USER", "nobody")
            .env("LINCHPIN_WORKLOAD", "ide")
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "{label} should exit 1 under LINCHPIN_AUTH_POLICY: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    assert!(
        store.view("v_injected").is_err(),
        "unauthorized ingest must not create view v_injected"
    );
    assert_eq!(store.get_pointer("live").unwrap().view, "demo");
    assert!(
        store.get_pointer("pwned").is_err(),
        "unauthorized pointer set must not create pwned"
    );
}

#[test]
fn cli_and_mcp_reject_invalid_lane_and_whitespace_caller_env() {
    let (dir, db, _store) = setup_store();
    let policy_path = write_auth_policy(dir.path());

    // Whitespace-only USER or WORKLOAD -> exit 1 (Forbidden) on CLI and MCP.
    for (label, u, w) in [
        ("whitespace user", "   ", "ide"),
        ("whitespace workload", "alice", "   "),
    ] {
        let out = clean_cli(&db, &policy_path)
            .env("LINCHPIN_USER", u)
            .env("LINCHPIN_WORKLOAD", w)
            .args(["view", "demo"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "CLI {label} should exit 1: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let mcp_ws = clean_cli(&db, &policy_path)
        .env("LINCHPIN_USER", "   ")
        .env("LINCHPIN_WORKLOAD", "ide")
        .arg("mcp")
        .output()
        .unwrap();
    assert_eq!(
        mcp_ws.status.code(),
        Some(1),
        "MCP whitespace user should exit 1: stderr={}",
        String::from_utf8_lossy(&mcp_ws.stderr)
    );

    // Invalid or empty LINCHPIN_LANE -> exit 2 (Usage) on CLI and MCP.
    for lane in ["bogus", ""] {
        let out = clean_cli(&db, &policy_path)
            .env("LINCHPIN_USER", "alice")
            .env("LINCHPIN_WORKLOAD", "ide")
            .env("LINCHPIN_LANE", lane)
            .args(["view", "demo"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "CLI lane={lane:?} should exit 2: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let mcp_lane = clean_cli(&db, &policy_path)
        .env("LINCHPIN_USER", "alice")
        .env("LINCHPIN_WORKLOAD", "ide")
        .env("LINCHPIN_LANE", "bogus")
        .arg("mcp")
        .output()
        .unwrap();
    assert_eq!(
        mcp_lane.status.code(),
        Some(2),
        "MCP lane='bogus' should exit 2: stderr={}",
        String::from_utf8_lossy(&mcp_lane.stderr)
    );
}

#[tokio::test]
async fn http_rejects_duplicate_user_or_workload_headers_with_400() {
    use linchpin::auth::{GrantPolicy, MetricsRegistry};

    let (dir, _db, store) = setup_store();
    let policy_path = write_auth_policy(dir.path());
    let policy = Arc::new(GrantPolicy::from_file(&policy_path).unwrap());
    let app = create_router(AppState {
        store,
        policy: Some(policy),
        fair_queue: None,
        metrics: Arc::new(MetricsRegistry::default()),
    });

    for (label, hdrs, expected) in [
        (
            "dup user alice then nobody",
            vec![
                ("x-linchpin-user", "alice"),
                ("x-linchpin-user", "nobody"),
                ("x-linchpin-workload", "ide"),
            ],
            StatusCode::BAD_REQUEST,
        ),
        (
            "dup user nobody then alice",
            vec![
                ("x-linchpin-user", "nobody"),
                ("x-linchpin-user", "alice"),
                ("x-linchpin-workload", "ide"),
            ],
            StatusCode::BAD_REQUEST,
        ),
        (
            "dup workload",
            vec![
                ("x-linchpin-user", "alice"),
                ("x-linchpin-workload", "ide"),
                ("x-linchpin-workload", "ci"),
            ],
            StatusCode::BAD_REQUEST,
        ),
        (
            "whitespace user",
            vec![("x-linchpin-user", "   "), ("x-linchpin-workload", "ide")],
            StatusCode::FORBIDDEN,
        ),
    ] {
        let mut builder = Request::builder()
            .method("GET")
            .uri("/v1/views/demo")
            .header(header::HOST, "127.0.0.1");
        for (k, v) in hdrs {
            builder = builder.header(k, v);
        }
        let resp = app
            .clone()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), expected, "{label}");
    }
}

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use linchpin::api::{create_router, AppState};
use linchpin::auth::AuthorizedScope;
use linchpin::ingestion::ingest;
use linchpin::primitives::{
    bisect, capsule, overlay, wave, CapsuleOptions, OverlayOptions, WaveOptions,
};
use linchpin::store::SQLiteStore;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

const QUOTE: &str = "scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn setup_store() -> (TempDir, std::path::PathBuf, Arc<SQLiteStore>) {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("prim.sqlite");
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

#[test]
fn capsule_overlay_wave_and_bisect_end_to_end() {
    let (dir, _db, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();

    let cap = capsule(
        store.as_ref(),
        &CapsuleOptions {
            view: "demo",
            focus: "demo/pricing/index.ts#quote",
            radius_hops: 2,
            max_tokens: 3500,
            include: None,
            workspace_root: Some(&root().join("examples/pricing")),
            presubmit_policy: Some(&root().join("presubmit.toml")),
        },
        &scope,
    )
    .unwrap();
    assert_eq!(cap["symbol"], QUOTE);
    assert_eq!(cap["coverage"], "indexed_scope");
    assert_eq!(cap["verified_callers"].as_array().unwrap().len(), 5);
    assert_eq!(cap["capsule_sha256"].as_str().unwrap().len(), 64);

    let cap_cur = capsule(
        store.as_ref(),
        &CapsuleOptions {
            view: "demo",
            focus: "demo/pricing/index.ts:2:17",
            radius_hops: 2,
            max_tokens: 3500,
            include: None,
            workspace_root: None,
            presubmit_policy: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(cap_cur["symbol"], QUOTE);

    let tight = capsule(
        store.as_ref(),
        &CapsuleOptions {
            view: "demo",
            focus: QUOTE,
            radius_hops: 2,
            max_tokens: 280,
            include: None,
            workspace_root: None,
            presubmit_policy: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(tight["truncated"], true);
    assert!(tight["verified_callers"].as_array().unwrap().len() < 5);

    // Zero-oracle capsule hides demo/shop
    let scoped = AuthorizedScope::from_repos(std::collections::BTreeSet::from([
        "demo/pricing".to_string()
    ]));
    let bob_cap = capsule(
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
        &scoped,
    )
    .unwrap();
    assert!(!bob_cap.to_string().contains("demo/shop"));

    // Overlay against dirty workspace
    let ws = dir.path().join("ws_pricing");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::copy(
        root().join("examples/pricing-next/index.ts"),
        ws.join("index.ts"),
    )
    .unwrap();
    let ov = overlay(
        store.as_ref(),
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
    assert!(ov["overlay_id"].as_str().unwrap().starts_with("ov_"));
    assert_eq!(ov["repo"], "demo/pricing");
    assert_eq!(ov["symbol_signature_delta"]["quote"], "unchanged");
    assert!(ov["behavioral_deltas"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d.as_str().unwrap().contains("quantity <= 0")));
    assert!(ov["exposed_external_pins"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["repo"] == "demo/shop"));
    assert!(overlay(
        store.as_ref(),
        &OverlayOptions {
            base_view: "demo",
            workspace_root: &ws,
            dirty_paths: &["../escape.ts".to_string()],
            repo: None,
            check_contracts: true,
        },
        &scope,
    )
    .is_err());

    // Wave plan
    let w = wave(
        store.as_ref(),
        &WaveOptions {
            view: "demo",
            target_symbol: QUOTE,
            intent: "change_signature_to_options_object",
            max_lines_per_pr: 100,
            design_doc_threshold: 2,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(w["reach_repos"], 1);
    assert_eq!(w["requires_design_doc"], false);
    assert_eq!(w["waves"][1]["repo"], "demo/shop");
    assert_eq!(w["waves"][2]["blocked_by_gaps"], false);

    let hw = wave(
        store.as_ref(),
        &WaveOptions {
            view: "head",
            target_symbol: QUOTE,
            intent: "change_signature",
            max_lines_per_pr: 100,
            design_doc_threshold: 1,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(
        hw["waves"][hw["waves"].as_array().unwrap().len() - 1]["blocked_by_gaps"],
        true
    );

    // Bisect
    let bis = bisect(
        store.as_ref(),
        "demo",
        "head",
        "service:demo/store/shop",
        Some("4444444444444444"),
        6,
        &scope,
    )
    .unwrap();
    assert_eq!(bis["suspect_changes"][0]["repo"], "demo/pricing");
    assert_eq!(bis["rollback_target"]["view"], "demo");
}

#[tokio::test]
async fn http_capsule_endpoint_works() {
    let (_dir, _db, store) = setup_store();
    let app = create_router(AppState::local(store));
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/capsule")
                .header(header::HOST, "127.0.0.1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"view": "demo", "focus": "demo/pricing/index.ts#quote"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["symbol"], QUOTE);
}

#[test]
fn real_binary_cli_and_warm_stdio_mcp_roundtrip() {
    let (_dir, db, _store) = setup_store();
    let bin = env!("CARGO_BIN_EXE_linchpin");

    // CLI refs exit 0 on complete demo, exit 3 on stale head
    let out = Command::new(bin)
        .env("LINCHPIN_DB", &db)
        .args([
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
            "--require-complete",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let refs_val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(refs_val["results"].as_array().unwrap().len(), 5);

    let out_diff = Command::new(bin)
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
    assert_eq!(out_diff.status.code(), Some(3));

    // Warm stdio MCP subprocess against read-only SQLite URI
    let mut child = Command::new(bin)
        .env("LINCHPIN_DB", format!("file:{}?mode=ro", db.display()))
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let mut rpc = |msg: Value| -> Value {
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    let init = rpc(json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}
    }));
    assert_eq!(init["result"]["serverInfo"]["name"], "linchpin");

    let list = rpc(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 9);
    assert!(tools
        .iter()
        .all(|t| t["annotations"]["readOnlyHint"] == true));
    assert!(tools
        .iter()
        .all(|t| t["annotations"]["destructiveHint"] == false));

    let call = rpc(json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "linchpin_capsule", "arguments": {"view": "demo", "focus": "demo/pricing/index.ts#quote"}}
    }));
    assert_eq!(call["result"]["isError"], false);
    assert_eq!(call["result"]["structuredContent"]["symbol"], QUOTE);

    let err_call = rpc(json!({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {"name": "view", "arguments": {"name": "does-not-exist"}}
    }));
    assert_eq!(err_call["result"]["isError"], true);

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}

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

fn setup_dirty_workspace(dir: &Path) -> std::path::PathBuf {
    let ws = dir.join("ws_pricing");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::copy(
        root().join("examples/pricing-next/index.ts"),
        ws.join("index.ts"),
    )
    .unwrap();
    ws
}

struct McpClient {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    reader: BufReader<std::process::ChildStdout>,
}

impl McpClient {
    fn spawn_readonly(db: &Path) -> Self {
        let bin = env!("CARGO_BIN_EXE_linchpin");
        let mut child = Command::new(bin)
            .env("LINCHPIN_DB", format!("file:{}?mode=ro", db.display()))
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let reader = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            reader,
        }
    }

    fn rpc(&mut self, msg: Value) -> Value {
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    fn init(&mut self) -> Value {
        self.rpc(json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}
        }))
    }

    fn close(self) -> std::process::ExitStatus {
        let mut child = self.child;
        drop(self.stdin);
        child.wait().unwrap()
    }
}

#[test]
fn capsule_focus_by_symbol_name_returns_complete_verified_callers() {
    let (_dir, _db, store) = setup_store();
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
}

#[test]
fn capsule_focus_by_file_cursor_resolves_symbol() {
    let (_dir, _db, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();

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
}

#[test]
fn capsule_truncates_callers_under_tight_token_budget() {
    let (_dir, _db, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();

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
}

#[test]
fn capsule_zero_oracle_hides_unauthorized_repo() {
    let (_dir, _db, store) = setup_store();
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
}

#[test]
fn overlay_detects_behavioral_delta_and_exposed_external_pins() {
    let (dir, _db, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();
    // Overlay against dirty workspace
    let ws = setup_dirty_workspace(dir.path());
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
}

#[test]
fn overlay_rejects_path_traversal_dirty_path() {
    let (dir, _db, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();
    let ws = setup_dirty_workspace(dir.path());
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
}

#[test]
fn wave_plan_on_complete_view_is_unblocked() {
    let (_dir, _db, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();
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
}

#[test]
fn wave_plan_on_partial_view_blocks_final_wave_on_gaps() {
    let (_dir, _db, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();
    let hw = wave(
        store.as_ref(),
        &WaveOptions {
            view: "head_unindexed_pin",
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
}

#[test]
fn bisect_identifies_suspect_repo_and_rollback_target() {
    let (_dir, _db, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();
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
fn cli_refs_exits_zero_with_five_spans_on_complete_view() {
    let (_dir, db, _store) = setup_store();
    let bin = env!("CARGO_BIN_EXE_linchpin");

    // CLI refs exit 0 on complete demo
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
}

#[test]
fn cli_diff_exits_three_when_require_complete_hits_partial_view() {
    let (_dir, db, _store) = setup_store();
    let bin = env!("CARGO_BIN_EXE_linchpin");

    // CLI diff exit 3 on stale head
    let out_diff = Command::new(bin)
        .env("LINCHPIN_DB", &db)
        .args([
            "diff",
            "demo",
            "head_unindexed_pin",
            "demo/pricing",
            "--brief",
            "--require-complete",
        ])
        .output()
        .unwrap();
    assert_eq!(out_diff.status.code(), Some(3));
}

#[test]
fn mcp_initialize_reports_server_name() {
    let (_dir, db, _store) = setup_store();
    // Warm stdio MCP subprocess against read-only SQLite URI
    let mut mcp = McpClient::spawn_readonly(&db);
    let init = mcp.init();
    assert_eq!(init["result"]["serverInfo"]["name"], "linchpin");
    let status = mcp.close();
    assert!(status.success());
}

#[test]
fn mcp_tools_list_exposes_eleven_readonly_non_destructive_tools() {
    let (_dir, db, _store) = setup_store();
    let mut mcp = McpClient::spawn_readonly(&db);
    let _ = mcp.init();
    let list = mcp.rpc(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 11);
    assert!(tools
        .iter()
        .all(|t| t["annotations"]["readOnlyHint"] == true));
    assert!(tools
        .iter()
        .all(|t| t["annotations"]["destructiveHint"] == false));
    let status = mcp.close();
    assert!(status.success());
}

#[test]
fn mcp_tools_call_linchpin_capsule_returns_structured_symbol() {
    let (_dir, db, _store) = setup_store();
    let mut mcp = McpClient::spawn_readonly(&db);
    let _ = mcp.init();
    let call = mcp.rpc(json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "linchpin_capsule", "arguments": {"view": "demo", "focus": "demo/pricing/index.ts#quote"}}
    }));
    assert_eq!(call["result"]["isError"], false);
    assert_eq!(call["result"]["structuredContent"]["symbol"], QUOTE);
    let status = mcp.close();
    assert!(status.success());
}

#[test]
fn mcp_tools_call_missing_view_returns_error_flag() {
    let (_dir, db, _store) = setup_store();
    let mut mcp = McpClient::spawn_readonly(&db);
    let _ = mcp.init();
    let err_call = mcp.rpc(json!({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {"name": "view", "arguments": {"name": "does-not-exist"}}
    }));
    assert_eq!(err_call["result"]["isError"], true);
    let status = mcp.close();
    assert!(status.success());
}

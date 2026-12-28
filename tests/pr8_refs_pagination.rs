//! PR 8 contract tests: deterministic numeric `[i32; 4]` keyset pagination for `refs`
//! across CLI, HTTP (`/v1/refs` with HMAC-signed cursors and B5 isolation), and MCP,
//! plus lifting the 10,000 single-file `POSITION_BUDGET` wall.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http_body_util::BodyExt;
use linchpin::api::{create_router, AppState};
use linchpin::auth::{AuthorizedScope, GrantPolicy, MetricsRegistry, WeightedFairQueue};
use linchpin::model::{Batch, Edge, LinchpinError};
use linchpin::search::{run_refs, RefsRequest};
use linchpin::store::{SQLiteStore, Store};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

const SHA_A: &str = "1111111111111111111111111111111111111111";
const SHA_DENIED: &str = "2222222222222222222222222222222222222222";
const FILE_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SYM: &str = "scip:scip-typescript npm @acme/lib 1.0.0 `lib.ts`/DataSource#";
const SYM_OTHER: &str = "scip:scip-typescript npm @acme/lib 1.0.0 `lib.ts`/other().";
const FILE_NODE: &str = "file:acme/lib//lib.ts";

fn setup_255_refs_db() -> (TempDir, String, Arc<SQLiteStore>) {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("pr8.sqlite");
    let db = db_path.to_str().unwrap().to_string();
    let store = Arc::new(SQLiteStore::open(&db).unwrap());
    let mut edges = vec![
        Edge::new(
            "repo:acme/lib",
            "includes",
            FILE_NODE,
            json!({"path": "lib.ts"}),
        ),
        Edge::new(
            SYM,
            "defined_in",
            FILE_NODE,
            json!({
                "path": "lib.ts",
                "range": [0, 0, 0, 10],
                "position_encoding": 2,
                "roles": 1,
            }),
        ),
    ];
    // 255 references spanning lines 2..=256 (0-based 1..=255), testing line 2 < line 10 numeric order.
    for i in 1..=255i32 {
        edges.push(Edge::new(
            FILE_NODE,
            "references",
            SYM,
            json!({
                "path": "lib.ts",
                "range": [i, 0, i, 10],
                "position_encoding": 2,
                "roles": 0,
            }),
        ));
    }
    let denied_edges = vec![Edge::new(
        "repo:secret/hidden",
        "includes",
        "file:secret/hidden//secret.ts",
        json!({"path": "secret.ts"}),
    )];
    let manifest = json!({
        "version": 1,
        "view": "v255",
        "targets": [
            {
                "repo": "acme/lib",
                "target": "ts",
                "commit": SHA_A,
                "status": "indexed",
                "verified": true,
                "batch": "b_lib",
                "files": { FILE_NODE: FILE_SHA },
                "gaps": [],
            },
            {
                "repo": "secret/hidden",
                "target": "ts",
                "commit": SHA_DENIED,
                "status": "indexed",
                "verified": true,
                "batch": "b_secret",
                "files": { "file:secret/hidden//secret.ts": FILE_SHA },
                "gaps": [],
            }
        ]
    });
    store
        .publish(
            "v255",
            &manifest,
            &BTreeMap::from([
                (
                    "b_lib".to_string(),
                    Batch {
                        edges,
                        ..Default::default()
                    },
                ),
                (
                    "b_secret".to_string(),
                    Batch {
                        edges: denied_edges,
                        ..Default::default()
                    },
                ),
            ]),
        )
        .unwrap();
    (dir, db, store)
}

fn setup_grant_policy() -> Arc<GrantPolicy> {
    Arc::new(
        GrantPolicy::new(
            "ep-1",
            b"pr8-cursor-hmac-secret".to_vec(),
            BTreeMap::from([(
                "alice".to_string(),
                BTreeSet::from(["acme/lib".to_string()]),
            )]),
            BTreeMap::from([("ide".to_string(), BTreeSet::from(["acme/lib".to_string()]))]),
            None,
        )
        .unwrap(),
    )
}

#[tokio::test]
async fn pr8_refs_pagination_cli_http_mcp_and_numeric_order() {
    let (_dir, db, store) = setup_255_refs_db();
    let bin = env!("CARGO_BIN_EXE_linchpin");

    // 1. CLI pagination: 6 pages (50,50,50,50,50,5), exit 0 on every page, truncated=false.
    let mut cli_rows = Vec::new();
    let mut page_sizes = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut cmd = Command::new(bin);
        cmd.env("LINCHPIN_DB", &db).args([
            "refs",
            "--view",
            "v255",
            "--repo",
            "acme/lib",
            "--file",
            "lib.ts",
            "--line",
            "1",
            "--column",
            "1",
            "--limit",
            "50",
            "--require-complete",
        ]);
        if let Some(ref c) = cursor {
            cmd.args(["--cursor", c]);
        }
        let out = cmd.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "CLI refs page failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let body: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(body["coverage"], "indexed_scope", "{body}");
        assert_eq!(body["truncated"], json!(false), "{body}");
        let res = body["results"].as_array().unwrap();
        page_sizes.push(res.len());
        cli_rows.extend(res.iter().cloned());
        match body.get("next_cursor").and_then(Value::as_str) {
            Some(c) => cursor = Some(c.to_string()),
            None => break,
        }
    }
    assert_eq!(page_sizes, vec![50, 50, 50, 50, 50, 5]);
    assert_eq!(cli_rows.len(), 255);
    let cli_lines: Vec<i64> = cli_rows
        .iter()
        .map(|r| r["line"].as_i64().unwrap())
        .collect();
    assert_eq!(cli_lines, (2..=256).collect::<Vec<i64>>());

    // Malformed / mismatched local cursor fails with Usage (exit 2).
    let bad_cli = Command::new(bin)
        .env("LINCHPIN_DB", &db)
        .args([
            "refs",
            "--view",
            "v255",
            "--repo",
            "acme/lib",
            "--file",
            "lib.ts",
            "--line",
            "1",
            "--column",
            "1",
            "--limit",
            "50",
            "--cursor",
            "not-a-valid-cursor",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_cli.status.code(), Some(2));

    // Direct run_refs mismatched line against valid cursor returns Usage.
    let p1 = run_refs(
        store.as_ref(),
        &RefsRequest {
            view: "v255",
            repo: "acme/lib",
            file: "lib.ts",
            line: 1,
            column: 1,
            encoding: None,
            limit: 50,
            cursor: None,
        },
        &AuthorizedScope::unrestricted_local(),
    )
    .unwrap();
    let local_cur = p1["next_cursor"].as_str().unwrap().to_string();
    assert!(matches!(
        run_refs(
            store.as_ref(),
            &RefsRequest {
                view: "v255",
                repo: "acme/lib",
                file: "lib.ts",
                line: 2,
                column: 1,
                encoding: None,
                limit: 50,
                cursor: Some(&local_cur),
            },
            &AuthorizedScope::unrestricted_local(),
        ),
        Err(LinchpinError::Usage(_))
    ));

    // 2. HTTP /v1/refs with GrantPolicy: HMAC-signed cursor, B5 isolation, tamper/epoch rejection.
    let policy = setup_grant_policy();
    let app = create_router(AppState {
        store: store.clone(),
        policy: Some(policy.clone()),
        fair_queue: Some(Arc::new(WeightedFairQueue::default_fleet())),
        metrics: Arc::new(MetricsRegistry::default()),
    });
    let mut http_rows = Vec::new();
    let mut hcur: Option<String> = None;
    let mut first_hcur: Option<String> = None;
    loop {
        let mut payload = json!({
            "view": "v255",
            "repo": "acme/lib",
            "file": "lib.ts",
            "line": 1,
            "column": 1,
            "limit": 50,
            "require_complete": true,
        });
        if let Some(ref c) = hcur {
            payload["cursor"] = json!(c);
        }
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/refs")
                    .header(header::HOST, "127.0.0.1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-linchpin-user", "alice")
                    .header("x-linchpin-workload", "ide")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body["coverage"], "indexed_scope");
        assert_eq!(body["truncated"], json!(false));
        http_rows.extend(body["results"].as_array().unwrap().iter().cloned());
        match body.get("next_cursor").and_then(Value::as_str) {
            Some(c) => {
                // Ensure signed cursor payload contains no denied repo identifiers (B5).
                let (enc, _) = c.split_once('.').unwrap();
                let decoded = String::from_utf8(URL_SAFE_NO_PAD.decode(enc).unwrap()).unwrap();
                assert!(
                    !decoded.contains("secret") && !decoded.contains("hidden"),
                    "denied repo leaked in cursor payload: {decoded}"
                );
                if first_hcur.is_none() {
                    first_hcur = Some(c.to_string());
                }
                hcur = Some(c.to_string());
            }
            None => break,
        }
    }
    assert_eq!(http_rows, cli_rows);

    let saved = first_hcur.unwrap();
    // Tampered cursor -> 403.
    let mut tampered = saved.clone();
    tampered.push('0');
    let resp_t = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/refs")
                .header(header::HOST, "127.0.0.1")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-linchpin-user", "alice")
                .header("x-linchpin-workload", "ide")
                .body(Body::from(
                    json!({
                        "view": "v255", "repo": "acme/lib", "file": "lib.ts",
                        "line": 1, "column": 1, "limit": 50, "cursor": tampered
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_t.status(), StatusCode::FORBIDDEN);

    // Altered line/file with valid cursor -> 403.
    let resp_m = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/refs")
                .header(header::HOST, "127.0.0.1")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-linchpin-user", "alice")
                .header("x-linchpin-workload", "ide")
                .body(Body::from(
                    json!({
                        "view": "v255", "repo": "acme/lib", "file": "other.ts",
                        "line": 1, "column": 1, "limit": 50, "cursor": saved
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_m.status(), StatusCode::FORBIDDEN);

    // Epoch rotation invalidates previously issued cursor -> 403.
    policy.rotate_epoch("ep-2", None, None).unwrap();
    let resp_e = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/refs")
                .header(header::HOST, "127.0.0.1")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-linchpin-user", "alice")
                .header("x-linchpin-workload", "ide")
                .body(Body::from(
                    json!({
                        "view": "v255", "repo": "acme/lib", "file": "lib.ts",
                        "line": 1, "column": 1, "limit": 50, "cursor": saved
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_e.status(), StatusCode::FORBIDDEN);

    // 3. MCP `refs` pagination matches CLI and HTTP exactly.
    let mut child = Command::new(bin)
        .env("LINCHPIN_DB", format!("file:{db}?mode=ro"))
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
    let _ = rpc(json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}
    }));
    let mut mcp_rows = Vec::new();
    let mut mcur: Option<String> = None;
    let mut id = 2;
    loop {
        let mut args = json!({
            "view": "v255", "repo": "acme/lib", "file": "lib.ts",
            "line": 1, "column": 1, "limit": 50
        });
        if let Some(ref c) = mcur {
            args["cursor"] = json!(c);
        }
        let resp = rpc(json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": "refs", "arguments": args}
        }));
        id += 1;
        assert_eq!(resp["result"]["isError"], json!(false), "{resp}");
        let body: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["coverage"], "indexed_scope");
        assert_eq!(body["truncated"], json!(false));
        mcp_rows.extend(body["results"].as_array().unwrap().iter().cloned());
        match body.get("next_cursor").and_then(Value::as_str) {
            Some(c) => mcur = Some(c.to_string()),
            None => break,
        }
    }
    drop(stdin);
    let _ = child.wait();
    assert_eq!(mcp_rows, cli_rows);
}

#[test]
fn pr8_single_file_over_10000_occurrences_succeeds_without_position_budget() {
    let store = SQLiteStore::open_memory().unwrap();
    let mut edges = vec![
        Edge::new(
            "repo:acme/lib",
            "includes",
            FILE_NODE,
            json!({"path": "lib.ts"}),
        ),
        Edge::new(
            SYM,
            "defined_in",
            FILE_NODE,
            json!({"path": "lib.ts", "range": [0, 0, 0, 10], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            FILE_NODE,
            "references",
            SYM,
            json!({"path": "lib.ts", "range": [1, 0, 1, 10], "position_encoding": 2, "roles": 0}),
        ),
    ];
    for i in 2..=12_001i32 {
        edges.push(Edge::new(
            FILE_NODE,
            "references",
            SYM_OTHER,
            json!({"path": "lib.ts", "range": [i, 0, i, 5], "position_encoding": 2, "roles": 0}),
        ));
    }
    let manifest = json!({
        "version": 1,
        "view": "v12k",
        "targets": [{
            "repo": "acme/lib",
            "target": "ts",
            "commit": SHA_A,
            "status": "indexed",
            "verified": true,
            "batch": "b12k",
            "files": { FILE_NODE: FILE_SHA },
            "gaps": [],
        }]
    });
    store
        .publish(
            "v12k",
            &manifest,
            &BTreeMap::from([(
                "b12k".to_string(),
                Batch {
                    edges,
                    ..Default::default()
                },
            )]),
        )
        .unwrap();
    let res = run_refs(
        &store,
        &RefsRequest {
            view: "v12k",
            repo: "acme/lib",
            file: "lib.ts",
            line: 1,
            column: 1,
            encoding: Some("utf-16"),
            limit: 20,
            cursor: None,
        },
        &AuthorizedScope::unrestricted_local(),
    )
    .unwrap();
    assert_eq!(res["coverage"], "indexed_scope", "{res}");
    assert!(res["gaps"].as_array().unwrap().is_empty(), "{res}");
    assert_eq!(res["results"].as_array().unwrap().len(), 1, "{res}");
}

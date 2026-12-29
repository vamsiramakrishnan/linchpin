use axum::body::Body;
use axum::http::{header, HeaderValue, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use linchpin::api::{create_router, AppState};
use linchpin::auth::{AuthorizedScope, WeightedFairQueue};
use linchpin::checks::run_isolated_command;
use linchpin::engine::{query, QueryRequest};
use linchpin::ingestion::ingest;
use linchpin::mcp::tool_definitions;
use linchpin::model::{Batch, ConfinedDir, Edge, Operation};
use linchpin::oracle::{run_oracle, OracleOptions};
use linchpin::primitives::{bisect, overlay, wave, OverlayOptions, WaveOptions};
use linchpin::release::{
    sign_envelope, verify_argo_rollout, verify_promotion, ArgoRolloutOptions, PromotionOptions,
    VerdictEnvelope,
};
use linchpin::runtime::read_runtime;
use linchpin::store::{SQLiteStore, Store};
use linchpin::supply::require_purl;
use linchpin::syntax::{extract_behavioral_guards, extract_exports, generate_ast_mutants};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tower::ServiceExt;

const TS_PRICE_SRC: &str = r#"
export function merge<T extends Record<string, unknown>>(
    left: T,
    right: T,
): T {
    return { ...left, ...right };
}
export const scale = (qty: number, unit: number) =>
    qty >= 1 && unit >= 0 ? qty * unit : 0;
export const label = (name: string) => "hi " + name;
"#;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn setup_confined_fixture() -> (TempDir, ConfinedDir) {
    let base = TempDir::new().unwrap();
    let root_dir = base.path().join("ws");
    let outside = base.path().join("outside");
    fs::create_dir_all(root_dir.join("sub")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(root_dir.join("sub/ok.txt"), b"safe").unwrap();
    fs::write(outside.join("secret.txt"), b"top-secret").unwrap();
    symlink(outside.join("secret.txt"), root_dir.join("escape_file")).unwrap();
    symlink(&outside, root_dir.join("escape_dir")).unwrap();
    symlink(outside.join("missing.txt"), root_dir.join("dangling")).unwrap();
    let confined = ConfinedDir::open(&root_dir).unwrap();
    (base, confined)
}

fn target_row(repo: &str, bid: &str, files: Vec<&str>, pins: Value) -> Value {
    let mut fobj = serde_json::Map::new();
    for f in files {
        fobj.insert(f.to_string(), json!("a".repeat(64)));
    }
    json!({
        "repo": repo,
        "target": "lib",
        "status": "indexed",
        "commit": "a".repeat(40),
        "pins": pins,
        "files": fobj,
        "gaps": [],
        "batch": bid,
    })
}

fn publish_diamond_view(store: &SQLiteStore, with_cycle: bool) {
    let sym = "scip:scip-typescript npm @org/a 1.0.0 `a.ts`/fnA().";
    let mut batches = BTreeMap::new();
    batches.insert(
        "ba".to_string(),
        Batch {
            edges: vec![
                Edge::new(sym, "defined_in", "file:org/a//a.ts", json!({"line": 1})),
                Edge::new(
                    "pkg:npm/%40org/a@1.0.0",
                    "built_from",
                    "repo:org/a",
                    json!({}),
                ),
            ],
            gaps: vec![],
            ..Default::default()
        },
    );
    let mut b_edges = vec![
        Edge::new(
            "file:org/b//b.ts",
            "references",
            sym,
            json!({"path": "b.ts"}),
        ),
        Edge::new(
            "pkg:npm/%40org/b@1.0.0",
            "built_from",
            "repo:org/b",
            json!({}),
        ),
        Edge::new(
            "pkg:npm/%40org/b@1.0.0",
            "depends_on",
            "pkg:npm/%40org/a@1.0.0",
            json!({}),
        ),
    ];
    if with_cycle {
        b_edges.push(Edge::new(
            "pkg:npm/%40org/a@1.0.0",
            "depends_on",
            "pkg:npm/%40org/b@1.0.0",
            json!({}),
        ));
    }
    let bb_id = if with_cycle { "bb_c" } else { "bb" };
    batches.insert(
        bb_id.to_string(),
        Batch {
            edges: b_edges,
            gaps: vec![],
            ..Default::default()
        },
    );
    batches.insert(
        "bc".to_string(),
        Batch {
            edges: vec![
                Edge::new(
                    "file:org/c//c.ts",
                    "references",
                    sym,
                    json!({"path": "c.ts"}),
                ),
                Edge::new(
                    "pkg:npm/%40org/c@1.0.0",
                    "built_from",
                    "repo:org/c",
                    json!({}),
                ),
                Edge::new(
                    "pkg:npm/%40org/c@1.0.0",
                    "depends_on",
                    "pkg:npm/%40org/a@1.0.0",
                    json!({}),
                ),
            ],
            gaps: vec![],
            ..Default::default()
        },
    );
    batches.insert(
        "bd".to_string(),
        Batch {
            edges: vec![
                Edge::new(
                    "pkg:npm/%40org/d@1.0.0",
                    "built_from",
                    "repo:org/d",
                    json!({}),
                ),
                Edge::new(
                    "pkg:npm/%40org/d@1.0.0",
                    "depends_on",
                    "pkg:npm/%40org/b@1.0.0",
                    json!({}),
                ),
                Edge::new(
                    "pkg:npm/%40org/d@1.0.0",
                    "depends_on",
                    "pkg:npm/%40org/c@1.0.0",
                    json!({}),
                ),
            ],
            gaps: vec![],
            ..Default::default()
        },
    );
    let view_name = if with_cycle { "cycle" } else { "diamond" };
    let pin_a = json!({"org/a": "a".repeat(40)});
    let manifest = json!({
        "version": 1,
        "view": view_name,
        "targets": [
            target_row("org/a", "ba", vec!["file:org/a//a.ts"], json!({})),
            target_row("org/b", bb_id, vec!["file:org/b//b.ts"], pin_a.clone()),
            target_row("org/c", "bc", vec!["file:org/c//c.ts"], pin_a),
            target_row("org/d", "bd", vec!["file:org/d//d.ts"], json!({})),
        ],
    });
    store.publish(view_name, &manifest, &batches).unwrap();
}

fn setup_fleet_http() -> (TempDir, Router) {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("fleet.sqlite");
    let store = Arc::new(SQLiteStore::open(db.to_str().unwrap()).unwrap());
    ingest(store.as_ref(), &root().join("examples/demo.json"), None).unwrap();

    let state = AppState {
        store,
        policy: None,
        fair_queue: Some(Arc::new(
            WeightedFairQueue::new(
                BTreeMap::from([("human".to_string(), 64), ("ci".to_string(), 0)]),
                Duration::from_secs(1),
            )
            .unwrap(),
        )),
        metrics: Arc::new(Default::default()),
    };
    (dir, create_router(state))
}

fn setup_phase_c_http() -> (TempDir, Router) {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(SQLiteStore::open(dir.path().join("h.sqlite").to_str().unwrap()).unwrap());
    ingest(store.as_ref(), &root().join("examples/demo.json"), None).unwrap();
    let app = create_router(AppState {
        store,
        policy: None,
        fair_queue: Some(Arc::new(WeightedFairQueue::default_fleet())),
        metrics: Arc::new(Default::default()),
    });
    (dir, app)
}

fn valid_verdict_envelope() -> Value {
    json!({
        "receipt_id": "rcpt_20261225_abcdef0_12345678",
        "candidate_digest": format!("sha256:{}", "a".repeat(64)),
        "signature_alg": "hmac-sha256",
        "axes": {
            "execution": {"status": "PASS", "run_status": "pass"},
            "epistemic_coverage": {"status": "COMPLETE", "coverage": "indexed_scope", "fallback_reasons": [], "gaps": []},
            "behavioral_strength": {"status": "MUTATION_VERIFIED", "score": "3 / 3"}
        }
    })
}

fn sign_val(mut v: Value, secret: &[u8]) -> Value {
    v["signature_sha256"] = json!(sign_envelope(&v, Some(secret)));
    v
}

fn promo_opts<'a>(
    dig: &'a str,
    sha: &'a str,
    secret: &'a [u8],
    partial: bool,
) -> PromotionOptions<'a> {
    PromotionOptions {
        rollout_digest: dig,
        pr_head: sha,
        allow_partial_with_approval: partial,
        approved_gaps: &[],
        allow_unverified_mutation: false,
        allow_unsigned: false,
        secret: Some(secret),
    }
}

fn promo_fixture() -> (String, String, &'static [u8], Value) {
    let secret: &'static [u8] = b"k";
    let dig = format!("sha256:{}", "a".repeat(64));
    let sha = "b".repeat(40);
    let base_complete = json!({
        "receipt_id": "rcpt_test_1",
        "candidate_digest": dig,
        "head_commit": sha,
        "signature_alg": "hmac-sha256",
        "axes": {
            "execution": {"status": "PASS", "run_status": "pass"},
            "epistemic_coverage": {"status": "COMPLETE", "coverage": "indexed_scope", "fallback_reasons": [], "gaps": []},
            "behavioral_strength": {"status": "MUTATION_VERIFIED"}
        },
        "presubmit": {"coverage": "indexed_scope", "fallback_reasons": [], "run": {"status": "fail"}}
    });
    (dig, sha, secret, base_complete)
}

fn partial_fallback_fixture() -> (String, String, &'static [u8], Value) {
    let (dig, sha, secret, mut missing_counts) = promo_fixture();
    missing_counts["presubmit"]["run"]["status"] = json!("pass");
    missing_counts["presubmit"]["coverage"] = json!("partial");
    missing_counts["axes"]["epistemic_coverage"]["status"] = json!("PARTIAL_FALLBACK");
    missing_counts["axes"]["epistemic_coverage"]["fallback_reasons"] = json!(["incomplete"]);
    missing_counts["presubmit"]["fallback_reasons"] = json!(["incomplete"]);
    (dig, sha, secret, missing_counts)
}

#[test]
fn ast_ignores_comments_and_strings_for_exports_guards_and_mutants() {
    let ts_noise = r#"
// export function fakeExport(a: number) { return a * 2; }
/* if (x <= 0) return a * b; */
export const msg = "if (x <= 0) return a * b; export function nope() {}";
"#;
    let ex_noise = extract_exports("index.ts", ts_noise);
    assert_eq!(ex_noise.keys().cloned().collect::<Vec<_>>(), vec!["msg"]);
    let guards_noise = extract_behavioral_guards("index.ts", ts_noise, None);
    assert!(guards_noise.is_empty(), "got guards: {guards_noise:?}");
    let lines_all: BTreeSet<usize> = (1..=4).collect();
    assert!(generate_ast_mutants("index.ts", ts_noise, &lines_all, 32).is_empty());
}

#[test]
fn ast_extracts_ts_exports_with_generics_and_arrows() {
    let ts_ex = extract_exports("price.ts", TS_PRICE_SRC);
    assert_eq!(ts_ex.get("merge").unwrap(), &vec!["left", "right"]);
    assert_eq!(ts_ex.get("scale").unwrap(), &vec!["qty", "unit"]);
}

#[test]
fn ast_extracts_rust_pub_async_exports() {
    let rs_src = "pub async fn compute(unit: u64, qty: u64) -> u64 { unit * qty }\nfn hidden() {}";
    let rs_ex = extract_exports("lib.rs", rs_src);
    assert_eq!(rs_ex.get("compute").unwrap(), &vec!["unit", "qty"]);
    assert!(!rs_ex.contains_key("hidden"));
}

#[test]
fn ast_extracts_python_public_exports() {
    let py_src = "def total(price: int, count: int) -> int:\n    return price * count\ndef _secret():\n    pass\n";
    let py_ex = extract_exports("price.py", py_src);
    assert_eq!(py_ex.get("total").unwrap(), &vec!["price", "count"]);
    assert!(!py_ex.contains_key("_secret"));
}

#[test]
fn ast_extracts_go_exported_funcs() {
    let go_src =
        "package p\nfunc Quote(unit, qty int) int { return unit * qty }\nfunc helper() {}\n";
    let go_ex = extract_exports("price.go", go_src);
    assert_eq!(go_ex.get("Quote").unwrap(), &vec!["unit", "qty"]);
    assert!(!go_ex.contains_key("helper"));
}

#[test]
fn ast_mutants_skip_string_concatenation() {
    let scale_lines: BTreeSet<usize> = [9usize, 10usize].into_iter().collect();
    let muts = generate_ast_mutants("price.ts", TS_PRICE_SRC, &scale_lines, 32);
    let ops: BTreeSet<&str> = muts.iter().map(|m| m.operator.as_str()).collect();
    assert!(ops.contains("logic_and_to_or"), "ops={ops:?}");
    assert!(ops.contains("rel_gte_to_gt"), "ops={ops:?}");
    assert!(ops.contains("arith_mul_to_add"), "ops={ops:?}");
    assert!(
        !ops.contains("arith_add_to_sub"),
        "string concat must be skipped: {ops:?}"
    );
}

#[test]
fn ast_equivalence_proves_pure_product_mutant() {
    let eq_src = "export function q(qty: number, unitCents: number) {\n  return qty <= 0 ? 0 : (unitCents * (qty));\n}\n";
    let eq_muts = generate_ast_mutants("q.ts", eq_src, &BTreeSet::from([2]), 32);
    let lte_eq = eq_muts
        .iter()
        .find(|m| m.operator == "rel_lte_to_lt")
        .unwrap();
    assert!(lte_eq.equivalent, "pure product must prove equivalent");
}

#[test]
fn ast_equivalence_rejects_additive_offset() {
    let neq_add = "export function q(qty: number, unitCents: number) {\n  return qty <= 0 ? 0 : unitCents * qty + 10;\n}\n";
    let muts_add = generate_ast_mutants("q.ts", neq_add, &BTreeSet::from([2]), 32);
    let lte_add = muts_add
        .iter()
        .find(|m| m.operator == "rel_lte_to_lt")
        .unwrap();
    assert!(!lte_add.equivalent, "+ 10 must not prove equivalent");
}

#[test]
fn ast_equivalence_rejects_function_call() {
    let neq_call =
        "export function q(qty: number) {\n  return qty <= 0 ? 0 : compute(qty) * qty;\n}\n";
    let muts_call = generate_ast_mutants("q.ts", neq_call, &BTreeSet::from([2]), 32);
    let lte_call = muts_call
        .iter()
        .find(|m| m.operator == "rel_lte_to_lt")
        .unwrap();
    assert!(
        !lte_call.equivalent,
        "function call must not prove equivalent"
    );
}

#[test]
fn confined_dir_reads_confined_file() {
    let (_base, confined) = setup_confined_fixture();
    assert_eq!(confined.read("sub/ok.txt").unwrap(), b"safe");
    assert!(confined.is_file("sub/ok.txt"));
}

#[test]
fn confined_dir_blocks_symlink_escapes() {
    let (_base, confined) = setup_confined_fixture();
    assert!(confined.resolve_path("escape_file").is_err());
    assert!(confined.resolve_path("escape_dir/secret.txt").is_err());
    assert!(confined.resolve_path("dangling").is_err());
    assert!(confined.read("escape_file").is_err());
    assert!(confined.read("escape_dir/secret.txt").is_err());
}

#[test]
fn confined_dir_blocks_traversal_null_and_absolute_paths() {
    let (_base, confined) = setup_confined_fixture();
    assert!(confined.resolve_path("../outside/secret.txt").is_err());
    assert!(confined.resolve_path("sub/\0ok.txt").is_err());
    assert!(confined.resolve_path("/etc/passwd").is_err());
}

#[test]
fn wave_orders_diamond_graph_with_transitive_hop_distances() {
    let store = SQLiteStore::open_memory().unwrap();
    let scope = AuthorizedScope::unrestricted_local();

    publish_diamond_view(&store, false);
    let sym = "scip:scip-typescript npm @org/a 1.0.0 `a.ts`/fnA().";
    let w = wave(
        &store,
        &WaveOptions {
            view: "diamond",
            target_symbol: sym,
            intent: "deprecate",
            max_lines_per_pr: 100,
            design_doc_threshold: 2,
        },
        &scope,
    )
    .unwrap();
    let waves = w["waves"].as_array().unwrap();
    let find = |repo: &str| {
        waves
            .iter()
            .find(|x| x["repo"] == repo && x["kind"] == "caller_migration")
            .cloned()
            .unwrap()
    };
    assert_eq!(find("org/b")["wave"], 2);
    assert_eq!(find("org/b")["hop"], 1);
    assert_eq!(find("org/c")["wave"], 2);
    assert_eq!(find("org/c")["hop"], 1);
    assert_eq!(find("org/d")["wave"], 3);
    assert_eq!(find("org/d")["hop"], 2);
    assert_eq!(find("org/d")["transitive"], true);
    assert_eq!(waves.last().unwrap()["kind"], "retire_deprecated");
    assert_eq!(waves.last().unwrap()["wave"], 4);
}

#[test]
fn wave_detects_cycle_and_blocks_retire_wave() {
    let store = SQLiteStore::open_memory().unwrap();
    let scope = AuthorizedScope::unrestricted_local();
    let sym = "scip:scip-typescript npm @org/a 1.0.0 `a.ts`/fnA().";

    publish_diamond_view(&store, true);
    let wc = wave(
        &store,
        &WaveOptions {
            view: "cycle",
            target_symbol: sym,
            intent: "deprecate",
            max_lines_per_pr: 100,
            design_doc_threshold: 2,
        },
        &scope,
    )
    .unwrap();
    assert!(
        wc["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["code"] == "CYCLE_DETECTED"),
        "expected CYCLE_DETECTED gap, got {}",
        wc["gaps"]
    );
    assert_eq!(
        wc["waves"].as_array().unwrap().last().unwrap()["blocked_by_gaps"],
        true
    );
}

#[test]
fn bisect_computes_u64_hop_distances_on_demo_fixtures() {
    let scope = AuthorizedScope::unrestricted_local();
    let dir = TempDir::new().unwrap();
    let fstore = SQLiteStore::open(dir.path().join("b.sqlite").to_str().unwrap()).unwrap();
    ingest(&fstore, &root().join("examples/demo.json"), None).unwrap();
    ingest(&fstore, &root().join("examples/head.json"), Some("demo")).unwrap();
    let b = bisect(
        &fstore,
        "demo",
        "head",
        "service:demo/store/shop",
        None,
        6,
        &scope,
    )
    .unwrap();
    let suspects = b["suspect_changes"].as_array().unwrap();
    assert!(!suspects.is_empty());
    assert!(suspects.iter().all(|s| s["hop_distance"].is_u64()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pooled_wal_serves_16_concurrent_http_queries() {
    let (_dir, app) = setup_fleet_http();
    let mut handles = Vec::new();
    for _ in 0..16 {
        let router = app.clone();
        handles.push(tokio::spawn(async move {
            let req = Request::builder()
                .method("POST")
                .uri("/v1/query")
                .header(header::HOST, "localhost:8080")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "view": "demo",
                        "op": "rdeps",
                        "node": "scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote()."
                    })
                    .to_string(),
                ))
                .unwrap();
            router.oneshot(req).await.unwrap().status()
        }));
    }
    for h in handles {
        assert_eq!(h.await.unwrap(), StatusCode::OK);
    }
}

#[tokio::test]
async fn http_zero_cap_lane_fails_closed_with_429() {
    let (_dir, app) = setup_fleet_http();
    let req_zero = Request::builder()
        .method("GET")
        .uri("/v1/views/demo")
        .header(header::HOST, "localhost:8080")
        .header("x-linchpin-lane", "ci")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req_zero).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn http_rejects_double_trailing_dot_host_with_400() {
    let (_dir, app) = setup_fleet_http();
    let req_dot = Request::builder()
        .method("GET")
        .uri("/healthz")
        .header(header::HOST, "localhost..")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req_dot).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn http_rejects_body_over_2mib_with_413() {
    let (_dir, app) = setup_fleet_http();
    let big = vec![b'a'; 2 * 1024 * 1024 + 16];
    let req_big = Request::builder()
        .method("POST")
        .uri("/v1/query")
        .header(header::HOST, "localhost:8080")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(big))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req_big).await.unwrap().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[tokio::test]
async fn http_metrics_exposes_linchpin_requests_total() {
    let (_dir, app) = setup_fleet_http();
    let req = Request::builder()
        .method("GET")
        .uri("/v1/views/demo")
        .header(header::HOST, "localhost.")
        .header("x-linchpin-user", "alice")
        .header("x-linchpin-workload", "ide")
        .header("x-linchpin-lane", "human")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::OK
    );
    let mresp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .header(header::HOST, "localhost.")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mresp.status(), StatusCode::OK);
    let mbody = mresp.into_body().collect().await.unwrap().to_bytes();
    let mtext = String::from_utf8_lossy(&mbody);
    assert!(mtext.contains("linchpin_requests_total"), "{mtext}");
}

#[test]
fn verdict_envelope_accepts_valid_payload() {
    let valid = valid_verdict_envelope();
    assert!(serde_json::from_value::<VerdictEnvelope>(valid).is_ok());
}

#[test]
fn verdict_envelope_rejects_skipped_behavioral_strength() {
    let mut skipped = valid_verdict_envelope();
    skipped["axes"]["behavioral_strength"]["status"] = json!("SKIPPED");
    assert!(serde_json::from_value::<VerdictEnvelope>(skipped).is_err());
}

#[test]
fn verdict_envelope_rejects_unknown_signature_alg() {
    let mut bogus_alg = valid_verdict_envelope();
    bogus_alg["signature_alg"] = json!("BOGUS_ALG");
    assert!(serde_json::from_value::<VerdictEnvelope>(bogus_alg).is_err());
}

#[test]
fn verdict_envelope_rejects_extra_injected_field() {
    let mut extra = valid_verdict_envelope();
    extra["injected_field"] = json!(true);
    assert!(serde_json::from_value::<VerdictEnvelope>(extra).is_err());
}

#[test]
fn mcp_tool_definitions_match_readonly_object_schema_contract() {
    let tools = tool_definitions();
    let arr = tools.as_array().unwrap();
    assert_eq!(arr.len(), 11);
    for t in arr {
        let reaches_out = t["name"] == "activity" || t["name"] == "breaks";
        assert_eq!(t["annotations"]["openWorldHint"], reaches_out);
        assert_eq!(t["annotations"]["readOnlyHint"], true);
        assert_eq!(t["annotations"]["destructiveHint"], false);
        assert_eq!(t["inputSchema"]["type"], "object");
        assert!(
            t["inputSchema"]["properties"]
                .as_object()
                .is_some_and(|p| !p.is_empty()),
            "tool missing properties: {}",
            t["name"]
        );
    }
}

#[test]
fn confined_dir_write_refuses_symlink_overwrite() {
    let base = TempDir::new().unwrap();
    let ws = base.path().join("ws");
    let outside = base.path().join("outside");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let marker = outside.join("marker.txt");
    fs::write(&marker, b"untouched").unwrap();
    symlink(&marker, ws.join("escape.txt")).unwrap();
    let confined = ConfinedDir::open(&ws).unwrap();
    assert!(confined.write("escape.txt", b"pwned").is_err());
    assert_eq!(fs::read(&marker).unwrap(), b"untouched");
}

#[test]
fn oracle_copy_node_modules_blocks_relative_symlink_escape() {
    let base = TempDir::new().unwrap();
    let ows = base.path().join("ows");
    fs::create_dir_all(ows.join("node_modules/pkg")).unwrap();
    let outside_marker = ows.join("marker.txt");
    fs::write(&outside_marker, b"safe-marker").unwrap();
    fs::write(
        ows.join("a.ts"),
        "export function f(x: number) { return x + 1; }\n",
    )
    .unwrap();
    let base_f = base.path().join("base_a.ts");
    fs::write(&base_f, "export function f(x: number) { return x; }\n").unwrap();
    symlink("../../../ows/marker.txt", ows.join("node_modules/pkg/link")).unwrap();
    let _ = run_oracle(&OracleOptions {
        work_dir: &ows,
        target_rel: "a.ts",
        cmd: &[
            "python3".to_string(),
            "-c".to_string(),
            "import os; p='node_modules/pkg/link'; os.path.exists(p) and open(p,'w').write('mutated')".to_string(),
        ],
        base_file: Some(&base_f),
        explicit_lines: None,
        max_mutants: 2,
        timeout_secs: 5,
    });
    assert_eq!(fs::read_to_string(&outside_marker).unwrap(), "safe-marker");
}

#[test]
fn isolated_command_setsid_grandchild_times_out_promptly() {
    let t0 = Instant::now();
    let to_res = run_isolated_command(
        &[
            "python3".to_string(),
            "-c".to_string(),
            "import subprocess,time; subprocess.Popen(['sleep','10'], start_new_session=True); time.sleep(10)".to_string(),
        ],
        None,
        1,
    )
    .unwrap();
    assert_eq!(to_res.status, "timeout");
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "timeout hung: {:?}",
        t0.elapsed()
    );
}

#[test]
fn isolated_command_redacts_tab_pem_and_multiline_password() {
    let short_red = run_isolated_command(
        &[
            "python3".to_string(),
            "-c".to_string(),
            "import sys; sys.stdout.write('-----BEGIN\\tPRIVATE KEY-----\\nsecret_pem_body\\npassword:\\n  s3cr3t\\n')".to_string(),
        ],
        None,
        5,
    )
    .unwrap();
    let short_txt = String::from_utf8_lossy(&short_red.output);
    assert!(
        !short_txt.contains("secret_pem_body"),
        "leaked PEM body: {short_txt}"
    );
    assert!(
        !short_txt.contains("s3cr3t"),
        "leaked password continuation: {short_txt}"
    );
    assert!(
        !short_txt.contains("BEGIN\tPRIVATE"),
        "leaked tab PEM: {short_txt}"
    );
    assert!(
        short_txt.contains("[REDACTED]"),
        "missing [REDACTED] marker"
    );
}

#[test]
fn isolated_command_redacts_oversized_pem_before_truncation() {
    let big_red = run_isolated_command(
        &[
            "python3".to_string(),
            "-c".to_string(),
            "import sys; sys.stdout.write('-----BEGIN RSA PRIVATE KEY-----\\n' + 'S'*270000 + '\\n-----END RSA PRIVATE KEY-----\\n')".to_string(),
        ],
        None,
        5,
    )
    .unwrap();
    let big_txt = String::from_utf8_lossy(&big_red.output);
    assert!(
        !big_txt.contains("SSSSSS"),
        "oversized PEM leaked past truncation"
    );
    assert!(
        big_txt.contains("[REDACTED]"),
        "oversized PEM missing [REDACTED] marker"
    );
}

#[test]
fn require_purl_rejects_encoded_whitespace_and_version_range() {
    assert!(require_purl(Some("pkg:npm/lodash%20bad@1.0.0"), None).is_err());
    assert!(require_purl(Some("pkg:npm/lodash%0abad@1.0.0"), None).is_err());
    assert!(require_purl(Some("pkg:npm/lodash@>=1.0.0"), None).is_err());
}

#[test]
fn require_purl_canonicalizes_case_and_percent_encoding() {
    assert_eq!(
        require_purl(Some("pkg:NPM/Lodash@%34.17.21"), None).unwrap(),
        "pkg:npm/lodash@4.17.21"
    );
}

#[test]
fn read_runtime_rejects_yaml_duplicate_mapping_keys() {
    let base = TempDir::new().unwrap();
    let ydir = base.path().join("yaml");
    fs::create_dir_all(&ydir).unwrap();
    let spec_bytes = b"openapi: 3.0.0\ninfo:\n  version: '1.0'\npaths:\n  /a:\n    get: {}\n  /a:\n    post: {}\n";
    fs::write(ydir.join("api.yaml"), spec_bytes).unwrap();
    let spec_sha = hex::encode(Sha256::digest(spec_bytes));
    fs::write(
        ydir.join("catalog.json"),
        serde_json::to_vec(&json!({
            "services": {"s": {"service.namespace": "n", "service.name": "s", "deployment.environment.name": "p"}},
            "contracts": [{"file": "api.yaml", "kind": "openapi", "version": "1.0", "sha256": spec_sha, "provider": "s"}]
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(read_runtime(&json!({"catalog": "catalog.json", "traces": []}), &ydir).is_err());
}

#[test]
fn mcp_readonly_open_refuses_file_uri_with_mode_rwc() {
    let base = TempDir::new().unwrap();
    let missing_db = base.path().join("must_not_exist.sqlite");
    let out = Command::new(env!("CARGO_BIN_EXE_linchpin"))
        .env(
            "LINCHPIN_DB",
            format!("file:{}?mode=rwc", missing_db.display()),
        )
        .arg("mcp")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!missing_db.exists(), "readonly open created DB file!");
}

#[test]
fn ast_python_extracts_ternary_guard_and_binary_add_mutant() {
    let py_src = "def f(a, b):\n    return 0 if a <= 0 else a + b\n";
    assert!(!extract_behavioral_guards("a.py", py_src, None).is_empty());
    let py_muts = generate_ast_mutants("a.py", py_src, &BTreeSet::from([2]), 16);
    assert!(
        py_muts.iter().any(|m| m.operator == "arith_add_to_sub"),
        "py binary_operator missing: {py_muts:?}"
    );
}

#[test]
fn ast_rust_excludes_pub_crate_and_mutates_return_zero() {
    let rs_src = "pub(crate) fn internal() {}\npub fn public(x: i32) -> i32 { return 0; }\n";
    let rs_ex = extract_exports("a.rs", rs_src);
    assert!(!rs_ex.contains_key("internal"), "pub(crate) leaked");
    assert!(rs_ex.contains_key("public"));
    let rs_muts = generate_ast_mutants("a.rs", rs_src, &BTreeSet::from([2]), 16);
    assert!(
        rs_muts.iter().any(|m| m.operator == "return_zero_to_one"),
        "rs return_expression missing: {rs_muts:?}"
    );
}

#[test]
fn ast_ts_handles_single_param_arrow_and_call_plus_expr_mutant() {
    let ts_src =
        "export const dbl = x => x * 2;\nexport const sum = (x: number) => foo(\"k\") + x;\n";
    let ts_ex = extract_exports("a.ts", ts_src);
    assert_eq!(ts_ex.get("dbl").unwrap(), &vec!["x"]);
    let ts_muts = generate_ast_mutants("a.ts", ts_src, &BTreeSet::from([2]), 16);
    assert!(
        ts_muts.iter().any(|m| m.operator == "arith_add_to_sub"),
        "foo(\"k\") + x must mutate + -> -: {ts_muts:?}"
    );
}

#[test]
fn overlay_reports_removed_for_deleted_export_vs_head() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(
        repo_dir.join("index.ts"),
        "export function keep() {}\nexport function gone() {}\n",
    )
    .unwrap();
    for args in [
        vec!["init"],
        vec!["config", "user.email", "t@example.com"],
        vec!["config", "user.name", "t"],
        vec!["add", "index.ts"],
        vec!["commit", "-m", "init"],
    ] {
        assert!(Command::new("git")
            .current_dir(&repo_dir)
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    fs::write(repo_dir.join("index.ts"), "export function keep() {}\n").unwrap();
    let store = SQLiteStore::open_memory().unwrap();
    let scope = AuthorizedScope::unrestricted_local();
    store
        .publish(
            "ov",
            &json!({"version": 1, "view": "ov", "targets": [target_row("org/r", "br", vec!["file:org/r//index.ts"], json!({}))]}),
            &BTreeMap::from([("br".to_string(), Batch::default())]),
        )
        .unwrap();
    let ov = overlay(
        &store,
        &OverlayOptions {
            base_view: "ov",
            workspace_root: &repo_dir,
            dirty_paths: &["index.ts".to_string()],
            repo: Some("org/r"),
            check_contracts: false,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(ov["symbol_signature_delta"]["gone"], "removed");
}

#[test]
fn wave_orders_downstream_node_after_cycle() {
    let store = SQLiteStore::open_memory().unwrap();
    let scope = AuthorizedScope::unrestricted_local();
    let sym = "scip:scip-typescript npm @org/a 1.0.0 `a.ts`/fnA().";
    let mut batches = BTreeMap::new();
    batches.insert(
        "ca".to_string(),
        Batch {
            edges: vec![
                Edge::new(sym, "defined_in", "file:org/a//a.ts", json!({"line": 1})),
                Edge::new(
                    "pkg:npm/%40org/a@1.0.0",
                    "built_from",
                    "repo:org/a",
                    json!({}),
                ),
            ],
            gaps: vec![],
            ..Default::default()
        },
    );
    batches.insert(
        "cb".to_string(),
        Batch {
            edges: vec![
                Edge::new(
                    "file:org/b//b.ts",
                    "references",
                    sym,
                    json!({"path": "b.ts"}),
                ),
                Edge::new(
                    "pkg:npm/%40org/b@1.0.0",
                    "built_from",
                    "repo:org/b",
                    json!({}),
                ),
                Edge::new(
                    "pkg:npm/%40org/b@1.0.0",
                    "depends_on",
                    "pkg:npm/%40org/a@1.0.0",
                    json!({}),
                ),
                Edge::new(
                    "pkg:npm/%40org/b@1.0.0",
                    "depends_on",
                    "pkg:npm/%40org/c@1.0.0",
                    json!({}),
                ),
            ],
            gaps: vec![],
            ..Default::default()
        },
    );
    batches.insert(
        "cc".to_string(),
        Batch {
            edges: vec![
                Edge::new(
                    "pkg:npm/%40org/c@1.0.0",
                    "built_from",
                    "repo:org/c",
                    json!({}),
                ),
                Edge::new(
                    "pkg:npm/%40org/c@1.0.0",
                    "depends_on",
                    "pkg:npm/%40org/b@1.0.0",
                    json!({}),
                ),
            ],
            gaps: vec![],
            ..Default::default()
        },
    );
    batches.insert(
        "cd".to_string(),
        Batch {
            edges: vec![
                Edge::new(
                    "pkg:npm/%40org/d@1.0.0",
                    "built_from",
                    "repo:org/d",
                    json!({}),
                ),
                Edge::new(
                    "pkg:npm/%40org/d@1.0.0",
                    "depends_on",
                    "pkg:npm/%40org/c@1.0.0",
                    json!({}),
                ),
            ],
            gaps: vec![],
            ..Default::default()
        },
    );
    let pin_a = json!({"org/a": "a".repeat(40)});
    store
        .publish(
            "cyc2",
            &json!({
                "version": 1,
                "view": "cyc2",
                "targets": [
                    target_row("org/a", "ca", vec!["file:org/a//a.ts"], json!({})),
                    target_row("org/b", "cb", vec!["file:org/b//b.ts"], pin_a),
                    target_row("org/c", "cc", vec!["file:org/c//c.ts"], json!({})),
                    target_row("org/d", "cd", vec!["file:org/d//d.ts"], json!({})),
                ]
            }),
            &batches,
        )
        .unwrap();
    let wc = wave(
        &store,
        &WaveOptions {
            view: "cyc2",
            target_symbol: sym,
            intent: "deprecate",
            max_lines_per_pr: 100,
            design_doc_threshold: 2,
        },
        &scope,
    )
    .unwrap();
    let warr = wc["waves"].as_array().unwrap();
    let wnum = |r: &str| {
        warr.iter()
            .find(|x| x["repo"] == r && x["kind"] == "caller_migration")
            .unwrap()["wave"]
            .as_u64()
            .unwrap()
    };
    assert_eq!(wnum("org/b"), 2);
    assert_eq!(wnum("org/c"), 2);
    assert!(wnum("org/d") > wnum("org/c"), "D must follow C: {warr:?}");
}

#[test]
fn query_hides_denied_service_in_runtime_gap_detail() {
    let store = SQLiteStore::open_memory().unwrap();
    let secret_svc = "service:prod/secret/vault";
    let mut rt_row = target_row("org/secret", "bs", vec![], json!({}));
    rt_row["service"] = json!({"service.namespace": "prod", "service.name": "vault", "deployment.environment.name": "secret"});
    let rt_manifest = json!({
        "version": 1,
        "view": "rt",
        "targets": [
            target_row("org/pub", "bp", vec![], json!({})),
            rt_row,
            {
                "repo": "@runtime",
                "target": "otlp",
                "status": "evidence",
                "commit": "a".repeat(40),
                "pins": {},
                "files": {},
                "gaps": [],
                "batch": "brt"
            }
        ]
    });
    let rt_batches = BTreeMap::from([
        ("bp".to_string(), Batch::default()),
        ("bs".to_string(), Batch::default()),
        (
            "brt".to_string(),
            Batch {
                edges: vec![],
                gaps: vec![linchpin::model::Gap::new(
                    "unpaired_span",
                    "deadbeef01020304",
                    secret_svc,
                )],
                ..Default::default()
            },
        ),
    ]);
    store.publish("rt", &rt_manifest, &rt_batches).unwrap();
    let limited = AuthorizedScope::from_repos(BTreeSet::from(["org/pub".to_string()]));
    let qres = query(
        &store,
        &QueryRequest {
            view: "rt",
            op: Operation::Deps,
            node: "repo:org/pub",
            to: None,
            depth: 2,
            limit: 50,
            kinds: None,
        },
        &limited,
    )
    .unwrap();
    assert!(
        !qres.to_string().contains(secret_svc),
        "B5 leaked denied service in gap.detail: {qres}"
    );
}

#[test]
fn weighted_fair_queue_rejects_unknown_lane() {
    let fq = WeightedFairQueue::default_fleet();
    assert!(fq.admit("unknown").is_err());
}

#[tokio::test]
async fn http_rejects_decimal_and_percent_encoded_hosts() {
    let (_dir, app) = setup_phase_c_http();
    for bad_host in ["2130706433", "local%68ost"] {
        let req = Request::builder()
            .uri("/healthz")
            .header(header::HOST, bad_host)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::BAD_REQUEST,
            "host={bad_host}"
        );
    }
}

#[tokio::test]
async fn http_rejects_duplicate_host_header() {
    let (_dir, app) = setup_phase_c_http();
    let mut dup_req = Request::builder()
        .uri("/healthz")
        .header(header::HOST, "localhost")
        .body(Body::empty())
        .unwrap();
    dup_req
        .headers_mut()
        .append(header::HOST, HeaderValue::from_static("localhost"));
    assert_eq!(
        app.clone().oneshot(dup_req).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn http_rejects_non_utf8_host_header() {
    let (_dir, app) = setup_phase_c_http();
    let non_utf8_host = Request::builder()
        .uri("/healthz")
        .header(
            header::HOST,
            HeaderValue::from_bytes(b"local\xffhost").unwrap(),
        )
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(non_utf8_host).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn http_rejects_non_utf8_lane_header() {
    let (_dir, app) = setup_phase_c_http();
    let non_utf8_lane = Request::builder()
        .uri("/v1/views/demo")
        .header(header::HOST, "localhost")
        .header(
            "x-linchpin-lane",
            HeaderValue::from_bytes(b"hu\xffman").unwrap(),
        )
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(non_utf8_lane).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn http_metrics_buckets_unknown_op_path_as_other() {
    let (_dir, app) = setup_phase_c_http();
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/bogus_op_alpha")
                .header(header::HOST, "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let mresp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header(header::HOST, "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let mtxt =
        String::from_utf8_lossy(&mresp.into_body().collect().await.unwrap().to_bytes()).to_string();
    assert!(
        !mtxt.contains("bogus_op_alpha"),
        "unbounded op label: {mtxt}"
    );
    assert!(
        mtxt.contains("op=\"other\""),
        "missing other bucket: {mtxt}"
    );
}

#[test]
fn verify_promotion_rejects_axis_vs_presubmit_status_mismatch() {
    let (dig, sha, secret, base_complete) = promo_fixture();
    assert!(verify_promotion(
        &sign_val(base_complete, secret),
        &promo_opts(&dig, &sha, secret, false)
    )
    .is_err());
}

#[test]
fn verify_promotion_rejects_partial_fallback_missing_gap_counts() {
    let (dig, sha, secret, missing_counts) = partial_fallback_fixture();
    assert!(verify_promotion(
        &sign_val(missing_counts, secret),
        &promo_opts(&dig, &sha, secret, true)
    )
    .is_err());
}

#[test]
fn verify_promotion_rejects_partial_fallback_overflowing_gap_counts() {
    let (dig, sha, secret, mut overflow_counts) = partial_fallback_fixture();
    overflow_counts["presubmit"]["gap_counts"] = json!({"base": u64::MAX, "head": 1});
    assert!(verify_promotion(
        &sign_val(overflow_counts, secret),
        &promo_opts(&dig, &sha, secret, true)
    )
    .is_err());
}

#[test]
fn verify_promotion_rejects_partial_fallback_empty_gap_counts() {
    let (dig, sha, secret, mut empty_incomplete) = partial_fallback_fixture();
    empty_incomplete["presubmit"]["gap_counts"] = json!({"base": 0, "head": 0});
    assert!(verify_promotion(
        &sign_val(empty_incomplete, secret),
        &promo_opts(&dig, &sha, secret, true)
    )
    .is_err());
}

#[test]
fn verify_argo_rollout_rejects_empty_source_repo_url() {
    let (dig, sha, secret, _) = promo_fixture();
    let empty_src_app = json!({
        "kind": "Application",
        "metadata": {"name": "a"},
        "spec": {"project": "p", "source": {}},
        "status": {
            "sync": {"revision": sha, "status": "Synced"},
            "health": {"status": "Healthy"},
            "summary": {"images": [format!("ghcr.io/x@{dig}")]}
        }
    });
    assert!(verify_argo_rollout(
        &empty_src_app,
        &ArgoRolloutOptions {
            project: "p",
            name: "a",
            revision: &sha,
            image: &format!("ghcr.io/x@{dig}"),
            envelope: None,
            allow_unverified_mutation: false,
            allow_unsigned: false,
            secret: Some(secret),
        }
    )
    .is_err());
}

#[test]
fn mcp_binary_enforces_schema_bounds_and_2mib_line_cap() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("mcp.sqlite");
    let mstore = SQLiteStore::open(db.to_str().unwrap()).unwrap();
    ingest(&mstore, &root().join("examples/demo.json"), None).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_linchpin"))
        .env("LINCHPIN_DB", &db)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for (id, name, args) in [
            (
                1,
                "linchpin_wave",
                json!({"view": "demo", "target_symbol": "x", "design_doc_threshold": 0}),
            ),
            (
                2,
                "linchpin_bisect",
                json!({"base_view": "demo", "head_view": "demo", "service": "service:demo/store/shop", "depth": 0}),
            ),
            (
                3,
                "linchpin_bisect",
                json!({"base_view": "demo", "head_view": "demo", "service": "service:demo/store/shop", "depth": 99999}),
            ),
            (
                4,
                "refs",
                json!({"view": "demo", "repo": "demo/pricing", "file": "index.ts", "line": 0, "column": 1}),
            ),
        ] {
            writeln!(stdin, "{}", json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": name, "arguments": args}})).unwrap();
        }
        let oversized = format!("{{\"pad\":\"{}\"}}\n", "a".repeat(2 * 1024 * 1024 + 64));
        stdin.write_all(oversized.as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let lines: Vec<Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 5, "got {lines:?}");
    for (i, line) in lines.iter().enumerate().take(4) {
        assert_eq!(
            line["result"]["isError"],
            true,
            "req {} failed to reject: {}",
            i + 1,
            line
        );
    }
    assert_eq!(
        lines[4]["error"]["code"], -32600,
        "oversized line not -32600: {}",
        lines[4]
    );
}

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use http_body_util::BodyExt;
use linchpin::api::{create_router, AppState};
use linchpin::auth::{sign_cursor, verify_cursor, AuthorizedScope, GrantPolicy};
use linchpin::engine::{diff, filter_view_for_scope, query, Investigation, QueryRequest};
use linchpin::model::{
    canonical, file_id, part, repo_id, service_id, validate_edge_signature, Batch, Edge, Gap,
    LinchpinError, Operation,
};
use linchpin::primitives::{capsule, CapsuleOptions};
use linchpin::search::{run_refs, run_search, RefsRequest};
use linchpin::store::{SQLiteStore, Store};
use proptest::prelude::*;
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

type HmacSha256 = Hmac<Sha256>;

const REPO_NAMES: [&str; 4] = ["org/r0", "org/r1", "org/r2", "org/r3"];
const ABSENT_IDX: usize = 99;
const BAD_COMMIT: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
const SHA_V1: &str = "1111111111111111111111111111111111111111";
const SHA_V2: &str = "2222222222222222222222222222222222222222";
const POLICY_SECRET: &[u8] = b"contract-test-hmac-secret";
const POLICY_EPOCH: &str = "ep-contract-1";
const ALL_OPS: [Operation; 5] = [
    Operation::Direct,
    Operation::Reverse,
    Operation::Deps,
    Operation::Rdeps,
    Operation::Blast,
];

fn repo_name(i: usize) -> String {
    if i < REPO_NAMES.len() {
        REPO_NAMES[i].to_string()
    } else {
        format!("org/r{i}")
    }
}

fn repo_commit(i: usize) -> String {
    format!("{:040x}", 0x1000 + i)
}

fn repo_purl(i: usize) -> String {
    format!("pkg:npm/%40org/r{i}@1.0.0")
}

fn repo_service(i: usize) -> String {
    service_id("org", &format!("r{i}"), "prod").unwrap()
}

fn repo_contract(i: usize) -> String {
    let svc = repo_service(i);
    format!("contract:{}/Get", part(&svc).unwrap())
}

// Keep SCIP descriptor free of the literal "org/rN" substring so an allowed repo's
// own outbound `references` edge does not collide with raw-repo leak assertions.
fn repo_symbol(i: usize) -> String {
    format!("scip:scip-typescript npm @pkg{i} 1.0.0 `mod{i}.ts`/sym{i}().")
}

fn repo_file(i: usize) -> String {
    file_id(&repo_name(i), "index.ts").unwrap()
}

fn repo_advisory(i: usize) -> String {
    format!("advisory:GHSA-0000-0000-000{i}")
}

fn denied_markers(denied_indices: &[usize]) -> Vec<String> {
    let mut markers = Vec::new();
    for &d in denied_indices {
        let name = repo_name(d);
        markers.push(name.clone());
        markers.push(repo_id(&name).unwrap());
        markers.push(repo_file(d));
        markers.push(repo_purl(d));
        markers.push(repo_service(d));
        markers.push(repo_contract(d));
    }
    markers
}

fn assert_no_denied(context: &str, serialized: &str, markers: &[String]) {
    for m in markers {
        assert!(
            !serialized.contains(m.as_str()),
            "denied identifier {m:?} leaked in {context}: {serialized}"
        );
    }
}

fn normalize_value(val: &Value, from: &str, to: &str) -> Value {
    let raw = serde_json::to_string(val).unwrap().replace(from, to);
    serde_json::from_str(&raw).unwrap()
}

fn checked_edge(src: String, kind: &str, dst: String, proof: Value) -> Edge {
    let edge = Edge::new(src, kind, dst, proof);
    validate_edge_signature(&edge)
        .unwrap_or_else(|e| panic!("generated invalid edge {edge:?}: {e}"));
    edge
}

#[derive(Debug, Clone)]
struct GeneratedGraph {
    present: Vec<usize>,
    allowed_mask: [bool; 4],
    refs: Vec<(usize, usize)>,
    pins: Vec<(usize, usize, bool)>,
    depends_on: Vec<(usize, usize)>,
    affected_by: Vec<usize>,
    runs: Vec<(usize, bool)>,
    implemented_by: Vec<(usize, usize)>,
    observed_rpc: Vec<(usize, usize, bool, bool)>,
    supply_gaps: Vec<(u8, usize, usize, bool)>,
    runtime_gaps: Vec<(u8, usize, usize, bool)>,
}

fn graph_strategy() -> impl Strategy<Value = GeneratedGraph> {
    let part_a = (
        prop::sample::subsequence(vec![0usize, 1, 2, 3], 2..=4),
        any::<[bool; 4]>(),
        prop::collection::vec((0usize..4, 0usize..4), 0..=12),
        prop::collection::vec((0usize..4, 0usize..4, any::<bool>()), 0..=8),
        prop::collection::vec((0usize..4, 0usize..4), 0..=8),
        prop::collection::vec(0usize..4, 0..=4),
    );
    let part_b = (
        prop::collection::vec((0usize..4, any::<bool>()), 0..=4),
        prop::collection::vec((0usize..4, 0usize..4), 0..=8),
        prop::collection::vec((0usize..4, 0usize..4, any::<bool>(), any::<bool>()), 0..=8),
        prop::collection::vec((0u8..4, 0usize..4, 0usize..4, any::<bool>()), 0..=6),
        prop::collection::vec((0u8..3, 0usize..4, 0usize..4, any::<bool>()), 0..=6),
    );
    (part_a, part_b).prop_map(
        |(
            (present, allowed_mask, refs, pins, depends_on, affected_by),
            (runs, implemented_by, observed_rpc, supply_gaps, runtime_gaps),
        )| GeneratedGraph {
            present,
            allowed_mask,
            refs,
            pins,
            depends_on,
            affected_by,
            runs,
            implemented_by,
            observed_rpc,
            supply_gaps,
            runtime_gaps,
        },
    )
}

struct BuiltStores {
    full_store: Arc<SQLiteStore>,
    pruned_store: SQLiteStore,
    full_view_v1: Value,
    pruned_view_v1: Value,
    allowed_set: BTreeSet<String>,
    allowed_indices: Vec<usize>,
    denied_indices: Vec<usize>,
}

fn build_gap_from_spec(
    layer: &str,
    kind: u8,
    target_idx: usize,
    detail_idx: usize,
    mention_detail: bool,
) -> Gap {
    let target = if layer == "supply" {
        match kind {
            0 => repo_name(target_idx),
            1 => repo_id(&repo_name(target_idx)).unwrap(),
            2 => repo_purl(target_idx),
            _ => repo_file(target_idx),
        }
    } else {
        match kind {
            0 => repo_service(target_idx),
            1 => repo_contract(target_idx),
            _ => repo_name(target_idx),
        }
    };
    let detail = if !mention_detail {
        format!("{layer} gap note")
    } else if layer == "supply" {
        match kind % 3 {
            0 => format!("blocked by {}", repo_name(detail_idx)),
            1 => format!("waiting on {}", repo_purl(detail_idx)),
            _ => format!("missing {}", repo_file(detail_idx)),
        }
    } else {
        match kind % 3 {
            0 => format!("waiting on {}", repo_service(detail_idx)),
            1 => format!("missing {}", repo_contract(detail_idx)),
            _ => format!("blocked by {}", repo_name(detail_idx)),
        }
    };
    Gap::new("UNVERIFIED_BINDING", target, detail)
}

fn build_graph_stores(g: &GeneratedGraph) -> BuiltStores {
    let present_set: BTreeSet<usize> = g.present.iter().copied().collect();
    let allowed_indices: Vec<usize> = g
        .present
        .iter()
        .copied()
        .filter(|&i| g.allowed_mask[i])
        .collect();
    let denied_indices: Vec<usize> = g
        .present
        .iter()
        .copied()
        .filter(|&i| !g.allowed_mask[i])
        .collect();
    let allowed_set: BTreeSet<String> = (0..4)
        .filter(|&i| g.allowed_mask[i])
        .map(repo_name)
        .collect();
    let is_allowed_idx = |i: usize| g.allowed_mask[i];

    let mut pins_by_repo: BTreeMap<usize, BTreeMap<String, Value>> = BTreeMap::new();
    for &(src, dst, matches_commit) in &g.pins {
        if src == dst || !present_set.contains(&src) || !present_set.contains(&dst) {
            continue;
        }
        let sha = if matches_commit {
            repo_commit(dst)
        } else {
            BAD_COMMIT.to_string()
        };
        pins_by_repo
            .entry(src)
            .or_default()
            .insert(repo_name(dst), json!(sha));
    }

    let mut full_batches: BTreeMap<String, Batch> = BTreeMap::new();
    let mut pruned_batches: BTreeMap<String, Batch> = BTreeMap::new();
    let mut full_targets_v1 = Vec::new();
    let mut full_targets_v2 = Vec::new();
    let mut pruned_targets_v1 = Vec::new();
    let mut pruned_targets_v2 = Vec::new();

    for &i in &present_set {
        let rname = repo_name(i);
        let fid = repo_file(i);
        let bid = format!("b-r{i}");
        let pins_obj = Value::Object(
            pins_by_repo
                .get(&i)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .collect(),
        );
        let row_v1 = json!({
            "repo": rname,
            "target": format!("r{i}/app"),
            "batch": bid,
            "status": "indexed",
            "commit": repo_commit(i),
            "purl": repo_purl(i),
            "service": {
                "service.namespace": "org",
                "service.name": format!("r{i}"),
                "deployment.environment.name": "prod"
            },
            "pins": pins_obj,
            "files": { fid.clone(): SHA_V1 },
            "gaps": [],
        });
        let mut row_v2 = row_v1.clone();
        row_v2["files"] = json!({ fid.clone(): SHA_V2 });

        let mut edges = vec![checked_edge(
            repo_symbol(i),
            "defined_in",
            fid.clone(),
            json!({
                "path": format!("{rname}/index.ts"),
                "range": [0, 0, 0, 10],
                "position_encoding": 2
            }),
        )];
        let mut seen_refs = BTreeSet::new();
        for &(src, dst) in &g.refs {
            if src == i && present_set.contains(&dst) && seen_refs.insert(dst) {
                let line = 1 + dst;
                edges.push(checked_edge(
                    fid.clone(),
                    "references",
                    repo_symbol(dst),
                    json!({
                        "path": format!("{rname}/index.ts"),
                        "range": [line, 0, line, 10],
                        "position_encoding": 2
                    }),
                ));
            }
        }
        let batch = Batch {
            edges,
            gaps: Vec::new(),
            ..Default::default()
        };
        full_batches.insert(bid.clone(), batch.clone());
        full_targets_v1.push(row_v1.clone());
        full_targets_v2.push(row_v2.clone());
        if is_allowed_idx(i) {
            // Keep allowed repos' `pins` maps verbatim on `pruned_store`:
            // `Investigation::open` checks `!scope.allows_repo(provider)` before looking up
            // `owners`, so both stores emit the identical `UNVERIFIED_BINDING` gap for a
            // pinned denied provider (and `filter_view_for_scope` strips denied pin keys).
            pruned_batches.insert(bid, batch);
            pruned_targets_v1.push(row_v1);
            pruned_targets_v2.push(row_v2);
        }
    }

    // Build @supply batch and gaps.
    let mut full_supply_edges = Vec::new();
    let mut pruned_supply_edges = Vec::new();
    let mut seen_dep = BTreeSet::new();
    for &(src, dst) in &g.depends_on {
        if !present_set.contains(&src)
            || !present_set.contains(&dst)
            || !seen_dep.insert((src, dst))
        {
            continue;
        }
        let edge = checked_edge(repo_purl(src), "depends_on", repo_purl(dst), json!({}));
        full_supply_edges.push(edge.clone());
        if is_allowed_idx(src) && is_allowed_idx(dst) {
            pruned_supply_edges.push(edge);
        }
    }
    let mut seen_adv = BTreeSet::new();
    for &src in &g.affected_by {
        if !present_set.contains(&src) || !seen_adv.insert(src) {
            continue;
        }
        let edge = checked_edge(repo_purl(src), "affected_by", repo_advisory(src), json!({}));
        full_supply_edges.push(edge.clone());
        if is_allowed_idx(src) {
            pruned_supply_edges.push(edge);
        }
    }
    let mut full_supply_gaps = Vec::new();
    let mut pruned_supply_gaps = Vec::new();
    for &(kind, target_idx, detail_idx, mention_detail) in &g.supply_gaps {
        if !present_set.contains(&target_idx) || !present_set.contains(&detail_idx) {
            continue;
        }
        let gap = build_gap_from_spec("supply", kind, target_idx, detail_idx, mention_detail);
        full_supply_gaps.push(json!(gap));
        if is_allowed_idx(target_idx) && (!mention_detail || is_allowed_idx(detail_idx)) {
            pruned_supply_gaps.push(json!(gap));
        }
    }
    full_batches.insert(
        "b-supply".to_string(),
        Batch {
            edges: full_supply_edges,
            gaps: Vec::new(),
            ..Default::default()
        },
    );
    pruned_batches.insert(
        "b-supply".to_string(),
        Batch {
            edges: pruned_supply_edges,
            gaps: Vec::new(),
            ..Default::default()
        },
    );
    let full_supply_row = json!({
        "repo": "@supply",
        "target": "supply/sbom",
        "batch": "b-supply",
        "status": "evidence",
        "commit": Value::Null,
        "files": {},
        "gaps": full_supply_gaps,
    });
    let pruned_supply_row = json!({
        "repo": "@supply",
        "target": "supply/sbom",
        "batch": "b-supply",
        "status": "evidence",
        "commit": Value::Null,
        "files": {},
        "gaps": pruned_supply_gaps,
    });
    full_targets_v1.push(full_supply_row.clone());
    full_targets_v2.push(full_supply_row);
    pruned_targets_v1.push(pruned_supply_row.clone());
    pruned_targets_v2.push(pruned_supply_row);

    // Build @runtime batch and gaps.
    let mut full_runtime_edges = Vec::new();
    let mut pruned_runtime_edges = Vec::new();
    let mut seen_runs = BTreeSet::new();
    for &(idx, ver_v2) in &g.runs {
        if !present_set.contains(&idx) || !seen_runs.insert(idx) {
            continue;
        }
        let ver = if ver_v2 { "v2" } else { "v1" };
        let edge = checked_edge(
            repo_service(idx),
            "runs",
            repo_purl(idx),
            json!({"version": ver}),
        );
        full_runtime_edges.push(edge.clone());
        if is_allowed_idx(idx) {
            pruned_runtime_edges.push(edge);
        }
    }
    let mut seen_impl = BTreeSet::new();
    for &(owner, svc) in &g.implemented_by {
        if !present_set.contains(&owner)
            || !present_set.contains(&svc)
            || !seen_impl.insert((owner, svc))
        {
            continue;
        }
        let edge = checked_edge(
            repo_contract(owner),
            "implemented_by",
            repo_service(svc),
            json!({}),
        );
        full_runtime_edges.push(edge.clone());
        if is_allowed_idx(owner) && is_allowed_idx(svc) {
            pruned_runtime_edges.push(edge);
        }
    }
    let mut seen_rpc = BTreeSet::new();
    for &(src, dst, prov_v2, cons_v2) in &g.observed_rpc {
        if !present_set.contains(&src)
            || !present_set.contains(&dst)
            || !seen_rpc.insert((src, dst))
        {
            continue;
        }
        let pv = if prov_v2 { "v2" } else { "v1" };
        let cv = if cons_v2 { "v2" } else { "v1" };
        let edge = checked_edge(
            repo_service(src),
            "observed_rpc",
            repo_service(dst),
            json!({"provider_version": pv, "consumer_version": cv}),
        );
        full_runtime_edges.push(edge.clone());
        if is_allowed_idx(src) && is_allowed_idx(dst) {
            pruned_runtime_edges.push(edge);
        }
    }
    let mut full_runtime_gaps = Vec::new();
    let mut pruned_runtime_gaps = Vec::new();
    for &(kind, target_idx, detail_idx, mention_detail) in &g.runtime_gaps {
        if !present_set.contains(&target_idx) || !present_set.contains(&detail_idx) {
            continue;
        }
        let gap = build_gap_from_spec("runtime", kind, target_idx, detail_idx, mention_detail);
        full_runtime_gaps.push(json!(gap));
        if is_allowed_idx(target_idx) && (!mention_detail || is_allowed_idx(detail_idx)) {
            pruned_runtime_gaps.push(json!(gap));
        }
    }
    full_batches.insert(
        "b-runtime".to_string(),
        Batch {
            edges: full_runtime_edges,
            gaps: Vec::new(),
            ..Default::default()
        },
    );
    pruned_batches.insert(
        "b-runtime".to_string(),
        Batch {
            edges: pruned_runtime_edges,
            gaps: Vec::new(),
            ..Default::default()
        },
    );
    let full_runtime_row = json!({
        "repo": "@runtime",
        "target": "runtime/otlp",
        "batch": "b-runtime",
        "status": "evidence",
        "commit": Value::Null,
        "files": {},
        "gaps": full_runtime_gaps,
    });
    let pruned_runtime_row = json!({
        "repo": "@runtime",
        "target": "runtime/otlp",
        "batch": "b-runtime",
        "status": "evidence",
        "commit": Value::Null,
        "files": {},
        "gaps": pruned_runtime_gaps,
    });
    full_targets_v1.push(full_runtime_row.clone());
    full_targets_v2.push(full_runtime_row);
    pruned_targets_v1.push(pruned_runtime_row.clone());
    pruned_targets_v2.push(pruned_runtime_row);

    let full_store = Arc::new(SQLiteStore::open_memory().unwrap());
    let pruned_store = SQLiteStore::open_memory().unwrap();
    let full_view_v1 = json!({"view": "v1", "targets": full_targets_v1});
    let full_view_v2 = json!({"view": "v2", "targets": full_targets_v2});
    let pruned_view_v1 = json!({"view": "v1", "targets": pruned_targets_v1});
    let pruned_view_v2 = json!({"view": "v2", "targets": pruned_targets_v2});

    full_store
        .publish("v1", &full_view_v1, &full_batches)
        .unwrap();
    full_store
        .publish("v2", &full_view_v2, &full_batches)
        .unwrap();
    pruned_store
        .publish("v1", &pruned_view_v1, &pruned_batches)
        .unwrap();
    pruned_store
        .publish("v2", &pruned_view_v2, &pruned_batches)
        .unwrap();

    BuiltStores {
        full_store,
        pruned_store,
        full_view_v1,
        pruned_view_v1,
        allowed_set,
        allowed_indices,
        denied_indices,
    }
}

fn make_policy_for_repos(allowed: &BTreeSet<String>) -> GrantPolicy {
    let users = BTreeMap::from([("caller".to_string(), allowed.clone())]);
    let workloads = BTreeMap::from([("agent".to_string(), allowed.clone())]);
    GrantPolicy::new(POLICY_EPOCH, POLICY_SECRET.to_vec(), users, workloads, None).unwrap()
}

async fn post_query_http(app: &axum::Router, payload: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/v1/query")
        .header(header::HOST, "127.0.0.1")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-linchpin-user", "caller")
        .header("x-linchpin-workload", "agent")
        .header("x-linchpin-lane", "human")
        .body(Body::from(payload.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

fn assert_cursor_has_no_denied(cursor: &str, markers: &[String]) {
    let (encoded, sig) = cursor.split_once('.').expect("cursor must contain '.'");
    assert!(!encoded.is_empty() && !sig.is_empty());
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .expect("cursor payload must be valid base64url");
    let text = String::from_utf8(decoded).expect("cursor payload must be valid UTF-8");
    let parsed: Value = serde_json::from_str(&text).expect("cursor payload must be JSON");
    assert!(parsed.is_object());
    assert_no_denied("decoded HTTP next_cursor payload", &text, markers);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn b5_zero_oracle_graph_and_scope_property(g in graph_strategy()) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let built = build_graph_stores(&g);
        let scope = AuthorizedScope::from_repos(built.allowed_set.clone());
        let markers = denied_markers(&built.denied_indices);

        // 1. filter_view_for_scope: zero leaks + full/pruned parity.
        let filtered_full = filter_view_for_scope(built.full_view_v1.clone(), &scope);
        let filtered_pruned = filter_view_for_scope(built.pruned_view_v1.clone(), &scope);
        assert_no_denied("filter_view_for_scope", &filtered_full.to_string(), &markers);
        assert_eq!(filtered_full, filtered_pruned);

        // 2. Allowed-node parity + zero leaks across query, diff, search, refs, capsule, exists.
        let search_all_full = run_search(built.full_store.as_ref(), "v1", "sym", None, 50, &scope).unwrap();
        let search_all_pruned = run_search(&built.pruned_store, "v1", "sym", None, 50, &scope).unwrap();
        assert_no_denied("search(all)", &search_all_full.to_string(), &markers);
        assert_eq!(search_all_full, search_all_pruned);

        let policy = Arc::new(make_policy_for_repos(&built.allowed_set));
        let app = create_router(AppState {
            store: built.full_store.clone() as Arc<dyn Store>,
            policy: Some(policy),
            fair_queue: None,
            metrics: Arc::new(Default::default()),
        });

        for &a in &built.allowed_indices {
            let rname = repo_name(a);
            let allowed_nodes = [
                repo_id(&rname).unwrap(),
                repo_file(a),
                repo_purl(a),
                repo_service(a),
                repo_contract(a),
                repo_symbol(a),
            ];
            for node in &allowed_nodes {
                for op in ALL_OPS {
                    let req = QueryRequest {
                        view: "v1",
                        op,
                        node,
                        to: None,
                        depth: 6,
                        limit: 500,
                        kinds: None,
                    };
                    let res_full = query(built.full_store.as_ref(), &req, &scope).unwrap();
                    let res_pruned = query(&built.pruned_store, &req, &scope).unwrap();
                    assert_no_denied(
                        &format!("query({:?}, {node})", op),
                        &res_full.to_string(),
                        &markers,
                    );
                    assert_eq!(
                        res_full, res_pruned,
                        "full_store vs pruned_store mismatch for query({op:?}, {node})"
                    );
                }

                let mut inv_full = Investigation::open(built.full_store.as_ref(), "v1", 500, &scope).unwrap();
                let mut inv_pruned = Investigation::open(&built.pruned_store, "v1", 500, &scope).unwrap();
                let ex_full = inv_full.exists(node).unwrap();
                let ex_pruned = inv_pruned.exists(node).unwrap();
                assert_eq!(ex_full, ex_pruned);
                assert_eq!(inv_full.gaps, inv_pruned.gaps);
                assert_no_denied(
                    &format!("Investigation::exists({node}) gaps"),
                    &canonical(&inv_full.gaps),
                    &markers,
                );
            }

            // HTTP pagination cursor check on allowed nodes.
            for (op_name, node) in [
                ("direct", repo_file(a)),
                ("direct", repo_purl(a)),
                ("direct", repo_service(a)),
                ("reverse", repo_symbol(a)),
            ] {
                let (status, body) = rt.block_on(post_query_http(
                    &app,
                    json!({
                        "view": "v1",
                        "op": op_name,
                        "node": node,
                        "depth": 6,
                        "limit": 500,
                        "page_size": 1
                    }),
                ));
                assert_eq!(status, StatusCode::OK, "HTTP query failed: {body}");
                assert_no_denied("HTTP /v1/query body", &body.to_string(), &markers);
                if let Some(cursor) = body.get("next_cursor").and_then(Value::as_str) {
                    assert_cursor_has_no_denied(cursor, &markers);
                }
            }

            let diff_full = diff(built.full_store.as_ref(), "v1", "v2", &rname, 6, 500, &scope).unwrap();
            let diff_pruned = diff(&built.pruned_store, "v1", "v2", &rname, 6, 500, &scope).unwrap();
            assert_no_denied(&format!("diff({rname})"), &diff_full.to_string(), &markers);
            assert_eq!(diff_full, diff_pruned);

            let search_full = run_search(built.full_store.as_ref(), "v1", "sym", Some(&rname), 50, &scope).unwrap();
            let search_pruned = run_search(&built.pruned_store, "v1", "sym", Some(&rname), 50, &scope).unwrap();
            assert_no_denied(&format!("search({rname})"), &search_full.to_string(), &markers);
            assert_eq!(search_full, search_pruned);

            let refs_req = RefsRequest {
                view: "v1",
                repo: &rname,
                file: "index.ts",
                line: 1,
                column: 1,
                encoding: Some("utf-16"),
                limit: 50,
            cursor: None,
            };
            let refs_full = run_refs(built.full_store.as_ref(), &refs_req, &scope).unwrap();
            let refs_pruned = run_refs(&built.pruned_store, &refs_req, &scope).unwrap();
            assert_no_denied(&format!("refs({rname})"), &refs_full.to_string(), &markers);
            assert_eq!(refs_full, refs_pruned);

            for focus in [
                repo_symbol(a),
                format!("{rname}/index.ts#sym{a}"),
                format!("{rname}/index.ts:1:1"),
            ] {
                let cap_opts = CapsuleOptions {
                    view: "v1",
                    focus: &focus,
                    radius_hops: 2,
                    max_tokens: 3500,
                    include: None,
                    workspace_root: None,
                    presubmit_policy: None,
                };
                let cap_full = capsule(built.full_store.as_ref(), &cap_opts, &scope).unwrap();
                let cap_pruned = capsule(&built.pruned_store, &cap_opts, &scope).unwrap();
                assert_no_denied(&format!("capsule({focus})"), &cap_full.to_string(), &markers);
                assert_eq!(cap_full, cap_pruned);
            }
        }

        // 3. Denied ≡ Absent indistinguishability for every denied repo and node kind.
        let absent_repo = repo_name(ABSENT_IDX);
        for &d in &built.denied_indices {
            let denied_repo = repo_name(d);
            let pairs = [
                (repo_id(&denied_repo).unwrap(), repo_id(&absent_repo).unwrap()),
                (repo_file(d), repo_file(ABSENT_IDX)),
                (repo_purl(d), repo_purl(ABSENT_IDX)),
                (repo_service(d), repo_service(ABSENT_IDX)),
                (repo_contract(d), repo_contract(ABSENT_IDX)),
            ];
            for (denied_node, absent_node) in pairs {
                for op in ALL_OPS {
                    let res_d = query(
                        built.full_store.as_ref(),
                        &QueryRequest {
                            view: "v1",
                            op,
                            node: &denied_node,
                            to: None,
                            depth: 6,
                            limit: 500,
                            kinds: None,
                        },
                        &scope,
                    )
                    .unwrap();
                    let res_a = query(
                        built.full_store.as_ref(),
                        &QueryRequest {
                            view: "v1",
                            op,
                            node: &absent_node,
                            to: None,
                            depth: 6,
                            limit: 500,
                            kinds: None,
                        },
                        &scope,
                    )
                    .unwrap();
                    assert_eq!(res_d["nodes"], json!([]));
                    assert_eq!(res_d["edges"], json!([]));
                    let norm_d = normalize_value(&res_d, &denied_node, &absent_node);
                    assert_no_denied(
                        &format!("query({op:?}, denied={denied_node}) normalized"),
                        &norm_d.to_string(),
                        &markers,
                    );
                    assert_eq!(
                        norm_d, res_a,
                        "denied node {denied_node} distinguishable from absent {absent_node} on {op:?}"
                    );
                }

                let mut inv_d = Investigation::open(built.full_store.as_ref(), "v1", 500, &scope).unwrap();
                let mut inv_a = Investigation::open(built.full_store.as_ref(), "v1", 500, &scope).unwrap();
                assert!(!inv_d.exists(&denied_node).unwrap());
                assert!(!inv_a.exists(&absent_node).unwrap());
                let gaps_d = normalize_value(&json!(inv_d.gaps), &denied_node, &absent_node);
                assert_no_denied(
                    &format!("exists(denied={denied_node}) normalized gaps"),
                    &gaps_d.to_string(),
                    &markers,
                );
                assert_eq!(gaps_d, json!(inv_a.gaps));
            }

            let diff_d = diff(built.full_store.as_ref(), "v1", "v2", &denied_repo, 6, 500, &scope).unwrap();
            let diff_a = diff(built.full_store.as_ref(), "v1", "v2", &absent_repo, 6, 500, &scope).unwrap();
            let diff_norm = normalize_value(&diff_d, &denied_repo, &absent_repo);
            assert_no_denied("diff(denied) normalized", &diff_norm.to_string(), &markers);
            assert_eq!(diff_norm, diff_a);

            let search_d = run_search(built.full_store.as_ref(), "v1", "sym", Some(&denied_repo), 50, &scope).unwrap();
            let search_a = run_search(built.full_store.as_ref(), "v1", "sym", Some(&absent_repo), 50, &scope).unwrap();
            let search_norm = normalize_value(&search_d, &denied_repo, &absent_repo);
            assert_no_denied("search(denied) normalized", &search_norm.to_string(), &markers);
            assert_eq!(search_norm, search_a);

            let refs_d = run_refs(
                built.full_store.as_ref(),
                &RefsRequest {
                    view: "v1",
                    repo: &denied_repo,
                    file: "index.ts",
                    line: 1,
                    column: 1,
                    encoding: Some("utf-16"),
                    limit: 50,
            cursor: None,
                },
                &scope,
            )
            .unwrap();
            let refs_a = run_refs(
                built.full_store.as_ref(),
                &RefsRequest {
                    view: "v1",
                    repo: &absent_repo,
                    file: "index.ts",
                    line: 1,
                    column: 1,
                    encoding: Some("utf-16"),
                    limit: 50,
            cursor: None,
                },
                &scope,
            )
            .unwrap();
            let refs_norm = normalize_value(&refs_d, &denied_repo, &absent_repo);
            assert_no_denied("refs(denied) normalized", &refs_norm.to_string(), &markers);
            assert_eq!(refs_norm, refs_a);

            let focus_d = format!("{denied_repo}/index.ts#sym{d}");
            let focus_a = format!("{absent_repo}/index.ts#sym{ABSENT_IDX}");
            let mut cap_d = capsule(
                built.full_store.as_ref(),
                &CapsuleOptions {
                    view: "v1",
                    focus: &focus_d,
                    radius_hops: 2,
                    max_tokens: 3500,
                    include: None,
                    workspace_root: None,
                    presubmit_policy: None,
                },
                &scope,
            )
            .unwrap();
            let mut cap_a = capsule(
                built.full_store.as_ref(),
                &CapsuleOptions {
                    view: "v1",
                    focus: &focus_a,
                    radius_hops: 2,
                    max_tokens: 3500,
                    include: None,
                    workspace_root: None,
                    presubmit_policy: None,
                },
                &scope,
            )
            .unwrap();
            assert_eq!(cap_d["capsule_sha256"].as_str().unwrap().len(), 64);
            assert_eq!(cap_a["capsule_sha256"].as_str().unwrap().len(), 64);
            cap_d.as_object_mut().unwrap().remove("capsule_sha256");
            cap_a.as_object_mut().unwrap().remove("capsule_sha256");
            let cap_norm = normalize_value(&cap_d, &focus_d, &focus_a);
            assert_no_denied("capsule(denied) normalized", &cap_norm.to_string(), &markers);
            assert_eq!(cap_norm, cap_a);
        }
    }
}

#[tokio::test]
async fn http_next_cursor_payload_contains_no_denied_identifiers() {
    let g = GeneratedGraph {
        present: vec![0, 1, 2],
        allowed_mask: [true, false, true, false],
        refs: vec![(0, 0), (0, 1), (0, 2), (1, 0)],
        pins: vec![(0, 1, true), (0, 2, true)],
        depends_on: vec![(0, 1), (0, 2)],
        affected_by: vec![0, 1],
        runs: vec![(0, false), (1, true), (2, false)],
        implemented_by: vec![(0, 1), (1, 0), (2, 0)],
        observed_rpc: vec![(0, 1, true, false), (1, 0, false, true)],
        supply_gaps: vec![(0, 1, 0, true), (2, 0, 1, true)],
        runtime_gaps: vec![(0, 1, 0, true), (1, 0, 1, true)],
    };
    let built = build_graph_stores(&g);
    let markers = denied_markers(&built.denied_indices);
    let policy = Arc::new(make_policy_for_repos(&built.allowed_set));
    let app = create_router(AppState {
        store: built.full_store.clone() as Arc<dyn Store>,
        policy: Some(policy),
        fair_queue: None,
        metrics: Arc::new(Default::default()),
    });

    // `org/r0`'s index.ts has two valid outbound refs (self sym0 and pinned allowed sym2),
    // while the ref to denied `org/r1`'s sym1 is dropped; `page_size: 1` therefore emits `next_cursor`.
    let (status, body) = post_query_http(
        &app,
        json!({
            "view": "v1",
            "op": "direct",
            "node": repo_file(0),
            "depth": 6,
            "limit": 500,
            "page_size": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "unexpected status: {body}");
    assert_no_denied("HTTP response body", &body.to_string(), &markers);
    assert_eq!(body["edges"].as_array().unwrap().len(), 1);
    let cursor = body["next_cursor"]
        .as_str()
        .expect("expected next_cursor for multi-edge file query");
    assert_cursor_has_no_denied(cursor, &markers);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn tampered_cursor_always_returns_forbidden(
        secret in prop::collection::vec(any::<u8>(), 1..=64),
        alt_secret in prop::collection::vec(any::<u8>(), 1..=64),
        subject in prop::collection::vec(any::<char>(), 1..=24).prop_map(|c| c.into_iter().collect::<String>()),
        alt_subject in prop::collection::vec(any::<char>(), 1..=24).prop_map(|c| c.into_iter().collect::<String>()),
        epoch in prop::collection::vec(any::<char>(), 1..=24).prop_map(|c| c.into_iter().collect::<String>()),
        alt_epoch in prop::collection::vec(any::<char>(), 1..=24).prop_map(|c| c.into_iter().collect::<String>()),
        view in prop::collection::vec(any::<char>(), 1..=24).prop_map(|c| c.into_iter().collect::<String>()),
        alt_view in prop::collection::vec(any::<char>(), 1..=24).prop_map(|c| c.into_iter().collect::<String>()),
        sort_key in prop::collection::vec(any::<char>(), 1..=24).prop_map(|c| c.into_iter().collect::<String>()),
        alt_sort_key in prop::collection::vec(any::<char>(), 1..=24).prop_map(|c| c.into_iter().collect::<String>()),
        offset in 0usize..=(1usize << 50),
        payload_idx in any::<usize>(),
        payload_bit in 0u8..7,
        sig_idx in any::<usize>(),
        sig_delta in 1u8..16,
        trunc_seed in any::<usize>(),
    ) {
        let cursor = sign_cursor(&secret, &subject, &epoch, &view, &sort_key, offset);
        let ok = verify_cursor(&secret, &cursor, &subject, &epoch, &view, &sort_key).unwrap();
        prop_assert_eq!(ok.subject, subject.clone());
        prop_assert_eq!(ok.epoch, epoch.clone());
        prop_assert_eq!(ok.view, view.clone());
        prop_assert_eq!(ok.sort_key, sort_key.clone());
        prop_assert_eq!(ok.offset, offset);

        let (encoded, sig_hex) = cursor.split_once('.').unwrap();

        // 1. Payload bit flip (stays valid ASCII while changing the signed payload byte).
        let mut enc_bytes = encoded.as_bytes().to_vec();
        let epos = payload_idx % enc_bytes.len();
        enc_bytes[epos] ^= 1u8 << payload_bit;
        let flipped_payload = format!("{}.{sig_hex}", String::from_utf8(enc_bytes).unwrap());
        prop_assert!(matches!(
            verify_cursor(&secret, &flipped_payload, &subject, &epoch, &view, &sort_key),
            Err(LinchpinError::Forbidden(_))
        ));

        // 2. Signature nibble flip.
        let mut sig_bytes = sig_hex.as_bytes().to_vec();
        let spos = sig_idx % sig_bytes.len();
        let orig = u8::from_str_radix(std::str::from_utf8(&sig_bytes[spos..=spos]).unwrap(), 16).unwrap();
        sig_bytes[spos] = format!("{:x}", orig ^ sig_delta).as_bytes()[0];
        let flipped_sig = format!("{encoded}.{}", String::from_utf8(sig_bytes).unwrap());
        prop_assert!(matches!(
            verify_cursor(&secret, &flipped_sig, &subject, &epoch, &view, &sort_key),
            Err(LinchpinError::Forbidden(_))
        ));

        // 3. Truncation (strictly shorter than full cursor).
        let trunc_len = trunc_seed % cursor.len();
        prop_assert!(matches!(
            verify_cursor(&secret, &cursor[..trunc_len], &subject, &epoch, &view, &sort_key),
            Err(LinchpinError::Forbidden(_))
        ));

        // 4. Empty payload `".<sig>"`.
        let empty_payload = format!(".{sig_hex}");
        prop_assert!(matches!(
            verify_cursor(&secret, &empty_payload, &subject, &epoch, &view, &sort_key),
            Err(LinchpinError::Forbidden(_))
        ));

        // 5. Empty signature `"<enc>."`.
        let empty_sig = format!("{encoded}.");
        prop_assert!(matches!(
            verify_cursor(&secret, &empty_sig, &subject, &epoch, &view, &sort_key),
            Err(LinchpinError::Forbidden(_))
        ));

        // 6. Missing dot.
        let no_dot = cursor.replace('.', "");
        prop_assert!(matches!(
            verify_cursor(&secret, &no_dot, &subject, &epoch, &view, &sort_key),
            Err(LinchpinError::Forbidden(_))
        ));

        // 7. Extra dot (`"<enc>.<sig>.extra"` and `"a.b.c"`).
        let extra_dot = format!("{encoded}.{sig_hex}.extra");
        prop_assert!(matches!(
            verify_cursor(&secret, &extra_dot, &subject, &epoch, &view, &sort_key),
            Err(LinchpinError::Forbidden(_))
        ));
        prop_assert!(matches!(
            verify_cursor(&secret, "a.b.c", &subject, &epoch, &view, &sort_key),
            Err(LinchpinError::Forbidden(_))
        ));

        // 8-12. Wrong secret / subject / epoch / view / sort_key.
        let wrong_secret = if alt_secret == secret {
            let mut s = alt_secret;
            s.push(0x5a);
            s
        } else {
            alt_secret
        };
        let wrong_subject = if alt_subject == subject { format!("{alt_subject}!") } else { alt_subject };
        let wrong_epoch = if alt_epoch == epoch { format!("{alt_epoch}!") } else { alt_epoch };
        let wrong_view = if alt_view == view { format!("{alt_view}!") } else { alt_view };
        let wrong_sort_key = if alt_sort_key == sort_key { format!("{alt_sort_key}!") } else { alt_sort_key };

        prop_assert!(matches!(
            verify_cursor(&wrong_secret, &cursor, &subject, &epoch, &view, &sort_key),
            Err(LinchpinError::Forbidden(_))
        ));
        prop_assert!(matches!(
            verify_cursor(&secret, &cursor, &wrong_subject, &epoch, &view, &sort_key),
            Err(LinchpinError::Forbidden(_))
        ));
        prop_assert!(matches!(
            verify_cursor(&secret, &cursor, &subject, &wrong_epoch, &view, &sort_key),
            Err(LinchpinError::Forbidden(_))
        ));
        prop_assert!(matches!(
            verify_cursor(&secret, &cursor, &subject, &epoch, &wrong_view, &sort_key),
            Err(LinchpinError::Forbidden(_))
        ));
        prop_assert!(matches!(
            verify_cursor(&secret, &cursor, &subject, &epoch, &view, &wrong_sort_key),
            Err(LinchpinError::Forbidden(_))
        ));
    }
}

#[test]
fn verify_cursor_rejects_empty_string_and_valid_hmac_of_empty_payload() {
    let secret = b"empty-cursor-secret";
    assert!(matches!(
        verify_cursor(secret, "", "alice:ide", "ep-1", "demo", "k"),
        Err(LinchpinError::Forbidden(_))
    ));
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).unwrap();
    mac.update(b"");
    let empty_sig = hex::encode(mac.finalize().into_bytes());
    let forged = format!(".{empty_sig}");
    assert!(matches!(
        verify_cursor(secret, &forged, "alice:ide", "ep-1", "demo", "k"),
        Err(LinchpinError::Forbidden(_))
    ));
}

#[test]
fn grant_policy_from_file_loads_valid_policy_with_default_lanes() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("policy.json");
    fs::write(
        &path,
        json!({
            "epoch": "ep-file-1",
            "hmac_secret": "file-secret",
            "users": {
                "alice": ["org/r0", "org/r1"],
                "bob": ["org/r0"]
            },
            "workloads": {
                "ide": ["org/r0", "org/r2"]
            }
        })
        .to_string(),
    )
    .unwrap();

    let policy = GrantPolicy::from_file(&path).unwrap();
    assert_eq!(policy.epoch(), "ep-file-1");
    assert_eq!(policy.hmac_secret(), b"file-secret".to_vec());
    assert_eq!(
        policy.lanes(),
        BTreeMap::from([
            ("human".to_string(), 60),
            ("agent".to_string(), 225),
            ("ci".to_string(), 15),
        ])
    );
    let principal = policy.authorize("alice", "ide", "human");
    assert_eq!(principal.lane, "human");
    assert_eq!(
        principal.allowed_repos(),
        &BTreeSet::from(["org/r0".to_string()])
    );
}

#[test]
fn grant_policy_from_file_applies_custom_lanes() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("custom_lanes.json");
    fs::write(
        &path,
        json!({
            "epoch": "ep-custom",
            "hmac_secret": "custom-secret",
            "users": { "alice": ["org/r0"] },
            "workloads": { "batch": ["org/r0"] },
            "lanes": { "interactive": 12, "bulk": 88 }
        })
        .to_string(),
    )
    .unwrap();

    let policy = GrantPolicy::from_file(&path).unwrap();
    assert_eq!(
        policy.lanes(),
        BTreeMap::from([("interactive".to_string(), 12), ("bulk".to_string(), 88),])
    );
    assert_eq!(
        policy.authorize("alice", "batch", "interactive").lane,
        "interactive"
    );
    assert_eq!(policy.authorize("alice", "batch", "human").lane, "unknown");
}

#[test]
fn grant_policy_from_file_rejects_missing_file() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("does-not-exist.json");
    assert!(matches!(
        GrantPolicy::from_file(&missing),
        Err(LinchpinError::Io(_))
    ));
}

#[test]
fn grant_policy_from_file_rejects_malformed_json() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("malformed.json");
    fs::write(&path, "{not valid json").unwrap();
    assert!(matches!(
        GrantPolicy::from_file(&path),
        Err(LinchpinError::Usage(_))
    ));
}

#[test]
fn grant_policy_from_file_rejects_empty_epoch() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("empty_epoch.json");
    fs::write(
        &path,
        json!({
            "epoch": "",
            "hmac_secret": "valid-secret",
            "users": {},
            "workloads": {}
        })
        .to_string(),
    )
    .unwrap();
    assert!(matches!(
        GrantPolicy::from_file(&path),
        Err(LinchpinError::Usage(_))
    ));
}

#[test]
fn grant_policy_from_file_rejects_empty_hmac_secret() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("empty_secret.json");
    fs::write(
        &path,
        json!({
            "epoch": "ep-1",
            "hmac_secret": "",
            "users": {},
            "workloads": {}
        })
        .to_string(),
    )
    .unwrap();
    assert!(matches!(
        GrantPolicy::from_file(&path),
        Err(LinchpinError::Usage(_))
    ));
}

#[test]
fn grant_policy_epoch_and_hmac_secret_track_rotate_epoch() {
    let initial_users = BTreeMap::from([(
        "alice".to_string(),
        BTreeSet::from(["org/r0".to_string(), "org/r1".to_string()]),
    )]);
    let initial_workloads = BTreeMap::from([(
        "ide".to_string(),
        BTreeSet::from(["org/r0".to_string(), "org/r1".to_string()]),
    )]);
    let policy = GrantPolicy::new(
        "ep-alpha",
        b"rotate-secret-bytes".to_vec(),
        initial_users,
        initial_workloads,
        None,
    )
    .unwrap();

    assert_eq!(policy.epoch(), "ep-alpha");
    assert_eq!(policy.hmac_secret(), b"rotate-secret-bytes".to_vec());
    assert_eq!(
        policy.epoch_and_secret(),
        ("ep-alpha".to_string(), b"rotate-secret-bytes".to_vec())
    );

    let rotated_users =
        BTreeMap::from([("alice".to_string(), BTreeSet::from(["org/r0".to_string()]))]);
    policy
        .rotate_epoch("ep-beta", Some(rotated_users), None)
        .unwrap();
    assert_eq!(policy.epoch(), "ep-beta");
    assert_eq!(policy.hmac_secret(), b"rotate-secret-bytes".to_vec());
    assert_eq!(
        policy.epoch_and_secret(),
        ("ep-beta".to_string(), b"rotate-secret-bytes".to_vec())
    );
    assert_eq!(
        policy.authorize("alice", "ide", "human").allowed_repos(),
        &BTreeSet::from(["org/r0".to_string()])
    );

    let rotated_workloads = BTreeMap::from([("ide".to_string(), BTreeSet::new())]);
    policy
        .rotate_epoch("ep-gamma", None, Some(rotated_workloads))
        .unwrap();
    assert_eq!(policy.epoch(), "ep-gamma");
    assert_eq!(policy.hmac_secret(), b"rotate-secret-bytes".to_vec());
    assert!(policy
        .authorize("alice", "ide", "human")
        .allowed_repos()
        .is_empty());

    assert!(matches!(
        policy.rotate_epoch("", None, None),
        Err(LinchpinError::Usage(_))
    ));
    assert_eq!(policy.epoch(), "ep-gamma");
    assert_eq!(policy.hmac_secret(), b"rotate-secret-bytes".to_vec());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ErrKind {
    Usage,
    NotFound,
    Forbidden,
    RateLimited,
    Io,
    Storage,
}

fn err_kind(err: &LinchpinError) -> ErrKind {
    match err {
        LinchpinError::Usage(_) => ErrKind::Usage,
        LinchpinError::NotFound(_) => ErrKind::NotFound,
        LinchpinError::Forbidden(_) => ErrKind::Forbidden,
        LinchpinError::RateLimited { .. } => ErrKind::RateLimited,
        LinchpinError::Io(_) => ErrKind::Io,
        LinchpinError::Storage(_) => ErrKind::Storage,
    }
}

#[derive(Debug, Clone)]
enum StoreOp {
    Publish {
        view: String,
        rev: u8,
    },
    SetPointer {
        alias: String,
        target: String,
        expected: Option<String>,
    },
    GetPointer {
        alias: String,
    },
    Rollback {
        alias: String,
        target: Option<String>,
    },
    ResolveViewName {
        name: String,
    },
}

#[derive(Default)]
struct RefStoreModel {
    views: BTreeMap<String, String>,
    pointers: BTreeMap<String, String>,
    history: Vec<(String, Option<String>, String)>,
}

type PointerOutcome = (String, Option<String>, String);

impl RefStoreModel {
    fn publish(&mut self, name: &str, manifest: &Value) -> std::result::Result<(), ErrKind> {
        let body = canonical(manifest);
        if self.pointers.contains_key(name) {
            return Err(ErrKind::Usage);
        }
        if let Some(existing) = self.views.get(name) {
            if existing != &body {
                return Err(ErrKind::Usage);
            }
            return Ok(());
        }
        self.views.insert(name.to_string(), body);
        Ok(())
    }

    fn swap_pointer(
        &mut self,
        alias: &str,
        view_name: &str,
        expected_view: Option<&str>,
    ) -> std::result::Result<PointerOutcome, ErrKind> {
        if !self.views.contains_key(view_name) {
            return Err(ErrKind::NotFound);
        }
        if self.views.contains_key(alias) {
            return Err(ErrKind::Usage);
        }
        let old = self.pointers.get(alias).cloned();
        if let Some(expected) = expected_view {
            if old.as_deref() != Some(expected) {
                return Err(ErrKind::Usage);
            }
        }
        self.pointers
            .insert(alias.to_string(), view_name.to_string());
        self.history
            .push((alias.to_string(), old.clone(), view_name.to_string()));
        Ok((alias.to_string(), old, view_name.to_string()))
    }

    fn set_pointer(
        &mut self,
        alias: &str,
        view_name: &str,
        expected_view: Option<&str>,
    ) -> std::result::Result<PointerOutcome, ErrKind> {
        self.swap_pointer(alias, view_name, expected_view)
    }

    fn get_pointer(&self, alias: &str) -> std::result::Result<PointerOutcome, ErrKind> {
        self.pointers
            .get(alias)
            .cloned()
            .map(|view| (alias.to_string(), None, view))
            .ok_or(ErrKind::NotFound)
    }

    fn rollback_pointer(
        &mut self,
        alias: &str,
        target_view: Option<&str>,
    ) -> std::result::Result<PointerOutcome, ErrKind> {
        let current = self.pointers.get(alias).cloned().ok_or(ErrKind::NotFound)?;
        let target = match target_view {
            Some(t) => t.to_string(),
            None => self
                .history
                .iter()
                .rev()
                .find_map(|(a, old, _)| {
                    if a == alias {
                        old.as_deref()
                            .filter(|o| *o != current.as_str())
                            .map(String::from)
                    } else {
                        None
                    }
                })
                .ok_or(ErrKind::Usage)?,
        };
        self.swap_pointer(alias, &target, Some(&current))
    }

    fn resolve_view_name(&self, name: &str) -> std::result::Result<String, ErrKind> {
        if self.views.contains_key(name) {
            return Ok(name.to_string());
        }
        if let Some(view) = self.pointers.get(name) {
            return Ok(view.clone());
        }
        Err(ErrKind::NotFound)
    }
}

fn store_op_strategy() -> impl Strategy<Value = StoreOp> {
    let alias = prop_oneof![Just("prod"), Just("staging"), Just("demo")];
    let view = prop_oneof![Just("v0"), Just("v1"), Just("v2"), Just("demo")];
    let expected = prop_oneof![
        Just(None),
        Just(Some("v0".to_string())),
        Just(Some("v1".to_string())),
        Just(Some("v2".to_string())),
        Just(Some("demo".to_string())),
        Just(Some("stale".to_string())),
    ];
    let rollback_target = prop_oneof![
        Just(None),
        Just(Some("v0".to_string())),
        Just(Some("v1".to_string())),
        Just(Some("v2".to_string())),
        Just(Some("demo".to_string())),
    ];
    let resolve_name = prop_oneof![
        Just("prod"),
        Just("staging"),
        Just("demo"),
        Just("v0"),
        Just("v1"),
        Just("v2"),
        Just("missing"),
    ];
    prop_oneof![
        (view.clone(), 0u8..=1).prop_map(|(v, rev)| StoreOp::Publish {
            view: v.to_string(),
            rev,
        }),
        (alias.clone(), view, expected).prop_map(|(a, t, e)| StoreOp::SetPointer {
            alias: a.to_string(),
            target: t.to_string(),
            expected: e,
        }),
        alias.clone().prop_map(|a| StoreOp::GetPointer {
            alias: a.to_string(),
        }),
        (alias, rollback_target).prop_map(|(a, t)| StoreOp::Rollback {
            alias: a.to_string(),
            target: t,
        }),
        resolve_name.prop_map(|n| StoreOp::ResolveViewName {
            name: n.to_string(),
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn store_pointer_cas_and_rollback_matches_reference_model(
        ops in prop::collection::vec(store_op_strategy(), 15..=25)
    ) {
        let store = SQLiteStore::open_memory().unwrap();
        let mut model = RefStoreModel::default();
        let empty_batches = BTreeMap::new();

        for (step, op) in ops.iter().enumerate() {
            match op {
                StoreOp::Publish { view, rev } => {
                    let manifest = json!({"view": view, "rev": rev, "targets": []});
                    let got = store.publish(view, &manifest, &empty_batches).map_err(|e| err_kind(&e));
                    let want = model.publish(view, &manifest);
                    prop_assert_eq!(got, want, "step {} Publish({:?}, rev={})", step, view, rev);
                    let got_views = store.list_views().unwrap();
                    let want_views: Vec<String> = model.views.keys().cloned().collect();
                    prop_assert_eq!(got_views, want_views, "step {} list_views", step);
                }
                StoreOp::SetPointer {
                    alias,
                    target,
                    expected,
                } => {
                    let got = store
                        .set_pointer(alias, target, expected.as_deref())
                        .map(|p| (p.alias, p.old_view, p.view))
                        .map_err(|e| err_kind(&e));
                    let want = model.set_pointer(alias, target, expected.as_deref());
                    prop_assert_eq!(
                        got,
                        want,
                        "step {} SetPointer({}, {}, {:?})",
                        step,
                        alias,
                        target,
                        expected
                    );
                }
                StoreOp::GetPointer { alias } => {
                    let got = store
                        .get_pointer(alias)
                        .map(|p| (p.alias, p.old_view, p.view))
                        .map_err(|e| err_kind(&e));
                    let want = model.get_pointer(alias);
                    prop_assert_eq!(got, want, "step {} GetPointer({})", step, alias);
                }
                StoreOp::Rollback { alias, target } => {
                    let got = store
                        .rollback_pointer(alias, target.as_deref())
                        .map(|p| (p.alias, p.old_view, p.view))
                        .map_err(|e| err_kind(&e));
                    let want = model.rollback_pointer(alias, target.as_deref());
                    prop_assert_eq!(
                        got,
                        want,
                        "step {} Rollback({}, {:?})",
                        step,
                        alias,
                        target
                    );
                }
                StoreOp::ResolveViewName { name } => {
                    let got = store.resolve_view_name(name).map_err(|e| err_kind(&e));
                    let want = model.resolve_view_name(name);
                    prop_assert_eq!(got, want, "step {} ResolveViewName({})", step, name);
                }
            }
        }
    }
}

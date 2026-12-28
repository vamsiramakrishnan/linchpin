//! Targeted contract tests killing surviving mutants in `src/engine.rs` (Phase 3B).

use linchpin::auth::AuthorizedScope;
use linchpin::engine::{
    diff, filter_view_for_scope, node_allowed, query, Investigation, QueryRequest,
};
use linchpin::ingestion::ingest;
use linchpin::model::{Batch, Edge, LinchpinError, Operation};
use linchpin::store::{PointerInfo, SQLiteStore, Store};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::TempDir;

const SHA_A: &str = "1111111111111111111111111111111111111111";
const SHA_B: &str = "2222222222222222222222222222222222222222";
const FILE_SHA_1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FILE_SHA_2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SYM_QUOTE: &str = "scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().";
const SYM_LOCAL: &str = "scip:scip-typescript npm @demo/shop 1.0.0 `checkout.ts`/local().";
const PRICING_FILE: &str = "file:demo/pricing//index.ts";
const SHOP_FILE: &str = "file:demo/shop//checkout.ts";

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

struct CountingStore {
    inner: SQLiteStore,
    lookups: Arc<AtomicUsize>,
}

impl Store for CountingStore {
    fn publish(
        &self,
        name: &str,
        manifest: &Value,
        batches: &BTreeMap<String, Batch>,
    ) -> linchpin::model::Result<()> {
        self.inner.publish(name, manifest, batches)
    }
    fn view(&self, name: &str) -> linchpin::model::Result<Value> {
        self.inner.view(name)
    }
    fn repos(&self) -> linchpin::model::Result<linchpin::repos::RepoDirectory> {
        self.inner.repos()
    }
    fn list_views(&self) -> linchpin::model::Result<Vec<String>> {
        self.inner.list_views()
    }
    fn resolve_view_name(&self, name: &str) -> linchpin::model::Result<String> {
        self.inner.resolve_view_name(name)
    }
    fn set_pointer(
        &self,
        alias: &str,
        view_name: &str,
        expected_view: Option<&str>,
    ) -> linchpin::model::Result<PointerInfo> {
        self.inner.set_pointer(alias, view_name, expected_view)
    }
    fn get_pointer(&self, alias: &str) -> linchpin::model::Result<PointerInfo> {
        self.inner.get_pointer(alias)
    }
    fn rollback_pointer(
        &self,
        alias: &str,
        target_view: Option<&str>,
    ) -> linchpin::model::Result<PointerInfo> {
        self.inner.rollback_pointer(alias, target_view)
    }
    fn lookup(
        &self,
        batch_ids: &[String],
        nodes: &[String],
        reverse: bool,
        kinds: Option<&[&str]>,
        limit: usize,
    ) -> linchpin::model::Result<Vec<(String, Edge)>> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        self.inner.lookup(batch_ids, nodes, reverse, kinds, limit)
    }
    fn candidate_ref_batches(
        &self,
        selected_batches: &[String],
        symbol: &str,
    ) -> linchpin::model::Result<Vec<String>> {
        self.inner.candidate_ref_batches(selected_batches, symbol)
    }
}

#[test]
fn open_store_readonly_strips_existing_mode_query_param() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("demo.sqlite");
    let store = SQLiteStore::open(db.to_str().unwrap()).unwrap();
    ingest(
        &store,
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/demo.json"),
        None,
    )
    .unwrap();
    drop(store);

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_linchpin"));
    for k in ENV_CLEAR {
        cmd.env_remove(k);
    }
    let mut child = cmd
        .env("LINCHPIN_DB", format!("file:{}?mode=bogus", db.display()))
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        child.stdin.as_mut().unwrap(),
        "{}",
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    )
    .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("linchpin"),
        "expected initialize response containing linchpin, got {stdout}"
    );
}

#[test]
fn query_and_diff_enforce_depth_and_limit_bounds() {
    let store = SQLiteStore::open_memory().unwrap();
    let scope = AuthorizedScope::unrestricted_local();
    for (depth, limit) in [(0, 10), (33, 10), (1, 0), (1, 5001)] {
        let qres = query(
            &store,
            &QueryRequest {
                view: "v1",
                op: Operation::Direct,
                node: "repo:demo/pricing",
                to: None,
                depth,
                limit,
                kinds: None,
            },
            &scope,
        );
        assert!(
            matches!(qres, Err(LinchpinError::Usage(_))),
            "query expected Usage for depth={depth} limit={limit}, got {qres:?}"
        );
        let dres = diff(&store, "v1", "v1", "demo/pricing", depth, limit, &scope);
        assert!(
            matches!(dres, Err(LinchpinError::Usage(_))),
            "diff expected Usage for depth={depth} limit={limit}, got {dres:?}"
        );
    }
}

#[test]
fn node_allowed_accepts_valid_allowed_contract_and_rejects_empty_segment_contract() {
    let scope = AuthorizedScope::from_repos(BTreeSet::from(["demo/pricing".to_string()]));
    let denied = BTreeSet::from(["service:prod/ns/shop".to_string()]);
    assert!(node_allowed(
        "contract:service%3Aprod%2Fns%2Fpricing/GetPrice",
        &scope,
        &denied
    ));
    assert!(!node_allowed(
        "contract:service%3A%2F%2F/GetPrice",
        &scope,
        &denied
    ));
    assert!(!node_allowed(
        "contract:service%3Aprod%2F%2Fpricing/GetPrice",
        &scope,
        &denied
    ));
}

#[test]
fn gap_allowed_preserves_allowed_detail_tokens_and_blocks_encoded_colon_targets_and_details() {
    let scope = AuthorizedScope::from_repos(BTreeSet::from(["demo/pricing".to_string()]));
    let allowed_ws = json!({
        "code": "SCIP_DIAGNOSTIC",
        "target": "demo/pricing",
        "detail": "allowed repo:demo/pricing note"
    });
    let allowed_delim = json!({
        "code": "SCIP_DIAGNOSTIC",
        "target": "demo/pricing",
        "detail": "see [repo:demo/pricing], ok"
    });
    let denied_target = json!({
        "code": "UNVERIFIED_BINDING",
        "target": "repo%3Aunlisted/secret",
        "detail": "encoded colon target"
    });
    let denied_detail = json!({
        "code": "UNVERIFIED_BINDING",
        "target": "demo/pricing",
        "detail": "see repo%3Aunlisted/secret"
    });
    let manifest = json!({
        "version": 1,
        "view": "v1",
        "targets": [
            {
                "repo": "demo/pricing",
                "target": "ts",
                "status": "indexed",
                "batch": "b-p",
                "commit": SHA_A,
                "files": {},
                "gaps": []
            },
            {
                "repo": "demo/shop",
                "target": "ts",
                "status": "indexed",
                "batch": "b-s",
                "commit": SHA_B,
                "files": {},
                "gaps": []
            },
            {
                "repo": "@runtime",
                "target": "rt",
                "status": "evidence",
                "batch": "b-rt",
                "commit": Value::Null,
                "files": {},
                "gaps": [allowed_ws, allowed_delim, denied_target, denied_detail]
            }
        ]
    });
    let filtered = filter_view_for_scope(manifest, &scope);
    let ev_gaps = filtered["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["repo"] == "@runtime")
        .unwrap()["gaps"]
        .as_array()
        .unwrap();
    assert_eq!(
        ev_gaps,
        &vec![allowed_ws, allowed_delim],
        "expected only allowed gaps retained, got {ev_gaps:?}"
    );
}

#[test]
fn take_expands_past_exact_fetch_boundary_to_detect_truncation() {
    let store = SQLiteStore::open_memory().unwrap();
    let manifest = json!({
        "version": 1,
        "view": "v1",
        "targets": [
            {"repo": "demo/pricing", "target": "t", "status": "indexed", "batch": "b1", "commit": SHA_A, "purl": "pkg:npm/z-a1@1.0.0", "files": {}, "gaps": []},
            {"repo": "demo/pricing2", "target": "t", "status": "indexed", "batch": "b2", "commit": SHA_A, "purl": "pkg:npm/z-a2@1.0.0", "files": {}, "gaps": []},
            {"repo": "demo/shop", "target": "t", "status": "indexed", "batch": "b3", "commit": SHA_B, "purl": "pkg:npm/a-denied@1.0.0", "files": {}, "gaps": []},
            {"repo": "@supply", "target": "sbom", "status": "evidence", "batch": "b-s", "commit": Value::Null, "files": {}, "gaps": []}
        ]
    });
    let mut sbom = Batch::default();
    for dst in [
        "pkg:npm/a-denied@1.0.0",
        "pkg:npm/z-a1@1.0.0",
        "pkg:npm/z-a2@1.0.0",
    ] {
        sbom.edges.push(Edge::new(
            "pkg:npm/shared@1.0.0",
            "depends_on",
            dst,
            json!({}),
        ));
    }
    let batches = BTreeMap::from([
        ("b1".to_string(), Batch::default()),
        ("b2".to_string(), Batch::default()),
        ("b3".to_string(), Batch::default()),
        ("b-s".to_string(), sbom),
    ]);
    store.publish("v1", &manifest, &batches).unwrap();

    let scope = AuthorizedScope::from_repos(BTreeSet::from([
        "demo/pricing".to_string(),
        "demo/pricing2".to_string(),
    ]));
    let res = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Direct,
            node: "pkg:npm/shared@1.0.0",
            to: None,
            depth: 1,
            limit: 1,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(res["edges"].as_array().unwrap().len(), 1);
    assert_eq!(res["truncated"], true, "res={res}");
    assert_eq!(res["coverage"], "partial", "res={res}");
}

#[test]
fn take_and_exists_stop_on_first_exhausted_lookup() {
    let inner = SQLiteStore::open_memory().unwrap();
    let lookups = Arc::new(AtomicUsize::new(0));
    let store = CountingStore {
        inner,
        lookups: lookups.clone(),
    };
    let manifest = json!({
        "version": 1,
        "view": "v1",
        "targets": [
            {"repo": "@supply", "target": "sbom", "status": "evidence", "batch": "b-s", "commit": Value::Null, "files": {}, "gaps": []}
        ]
    });
    let sbom = vec![Edge::new(
        "pkg:npm/shared@1.0.0",
        "depends_on",
        "pkg:npm/leaf@1.0.0",
        json!({}),
    )];
    store
        .publish(
            "v1",
            &manifest,
            &BTreeMap::from([(
                "b-s".to_string(),
                Batch {
                    edges: sbom,
                    gaps: Vec::new(),
                    ..Default::default()
                },
            )]),
        )
        .unwrap();

    let scope = AuthorizedScope::unrestricted_local();
    let mut inv = Investigation::open(&store, "v1", 10, &scope).unwrap();
    lookups.store(0, Ordering::SeqCst);
    let rows = inv
        .take(
            &["pkg:npm/shared@1.0.0".to_string()],
            false,
            None,
            None,
            Some(10),
        )
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(lookups.load(Ordering::SeqCst), 1);

    lookups.store(0, Ordering::SeqCst);
    assert!(!inv.exists("pkg:npm/absent@1.0.0").unwrap());
    assert_eq!(lookups.load(Ordering::SeqCst), 2);
}

#[test]
fn resolve_enforces_exact_definition_budget_threshold() {
    let store = SQLiteStore::open_memory().unwrap();
    let publish_defs = |view: &str, count: usize| -> BTreeSet<String> {
        let mut batch = Batch::default();
        let mut syms = BTreeSet::new();
        for i in 0..count {
            let sym = format!("scip:sym_{i:04}");
            batch.edges.push(Edge::new(
                &sym,
                "defined_in",
                PRICING_FILE,
                json!({"path": "index.ts", "range": [i, 0, i, 4], "position_encoding": 2}),
            ));
            syms.insert(sym);
        }
        let manifest = json!({
            "version": 1,
            "view": view,
            "targets": [
                {"repo": "demo/pricing", "target": "ts", "status": "indexed", "batch": format!("b-{view}"), "commit": SHA_A, "files": {PRICING_FILE: FILE_SHA_1}, "gaps": []}
            ]
        });
        store
            .publish(
                view,
                &manifest,
                &BTreeMap::from([(format!("b-{view}"), batch)]),
            )
            .unwrap();
        syms
    };

    let scope = AuthorizedScope::unrestricted_local();
    let syms_1000 = publish_defs("exact_1000", 1000);
    let mut inv_exact = Investigation::open(&store, "exact_1000", 10, &scope).unwrap();
    inv_exact.resolve(&syms_1000).unwrap();
    assert!(!inv_exact.truncated);
    assert!(
        !inv_exact.gaps.iter().any(|g| g.code == "DEFINITION_BUDGET"),
        "exact max_scan=1000 must not trigger DEFINITION_BUDGET"
    );

    let syms_1001 = publish_defs("over_1001", 1001);
    let mut inv_over = Investigation::open(&store, "over_1001", 10, &scope).unwrap();
    inv_over.resolve(&syms_1001).unwrap();
    assert!(inv_over.truncated);
    assert!(
        inv_over.gaps.iter().any(|g| g.code == "DEFINITION_BUDGET"),
        "1001 definitions must trigger DEFINITION_BUDGET"
    );
}

#[test]
fn runtime_deployment_mismatch_triggers_only_from_runtime_evidence_batches() {
    let store = SQLiteStore::open_memory().unwrap();
    let manifest = json!({
        "version": 1,
        "view": "v1",
        "targets": [
            {
                "repo": "demo/pricing",
                "target": "ts",
                "status": "indexed",
                "batch": "b-p",
                "commit": SHA_A,
                "purl": "pkg:npm/%40demo/pricing@1.0.0",
                "service": {"service.namespace": "ns", "service.name": "pricing", "deployment.environment.name": "prod"},
                "files": {},
                "gaps": []
            },
            {"repo": "@runtime", "target": "rt", "status": "evidence", "batch": "b-rt", "commit": Value::Null, "files": {}, "gaps": []}
        ]
    });
    let rt = vec![
        Edge::new(
            "service:prod/ns/pricing",
            "runs",
            "pkg:npm/%40demo/pricing@1.0.0",
            json!({"version": "v1"}),
        ),
        Edge::new(
            "service:prod/ns/caller",
            "observed_rpc",
            "service:prod/ns/pricing",
            json!({"provider_version": "v2"}),
        ),
    ];
    store
        .publish(
            "v1",
            &manifest,
            &BTreeMap::from([
                ("b-p".to_string(), Batch::default()),
                (
                    "b-rt".to_string(),
                    Batch {
                        edges: rt,
                        gaps: Vec::new(),
                        ..Default::default()
                    },
                ),
            ]),
        )
        .unwrap();

    let scope = AuthorizedScope::unrestricted_local();
    let res = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Direct,
            node: "service:prod/ns/pricing",
            to: None,
            depth: 1,
            limit: 10,
            kinds: Some(&["runs"]),
        },
        &scope,
    )
    .unwrap();
    assert_eq!(res["edges"], json!([]));
    assert_eq!(res["coverage"], "partial");
    assert!(
        res["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["code"] == "DEPLOYMENT_MISMATCH" && g["target"] == "service:prod/ns/pricing"),
        "expected DEPLOYMENT_MISMATCH gap, got {res}"
    );
}

#[test]
fn repository_projection_returns_cross_repo_edges_and_drops_self_loops_and_unindexed() {
    let store = SQLiteStore::open_memory().unwrap();
    let manifest = json!({
        "version": 1,
        "view": "v1",
        "targets": [
            {"repo": "demo/pricing", "target": "ts", "status": "indexed", "batch": "b-p", "commit": SHA_A, "files": {PRICING_FILE: FILE_SHA_1}, "gaps": []},
            {"repo": "demo/shop", "target": "ts", "status": "indexed", "batch": "b-s", "commit": SHA_B, "pins": {"demo/pricing": SHA_A}, "files": {SHOP_FILE: FILE_SHA_1}, "gaps": []},
            {"repo": "demo/ghost", "target": "ts", "status": "unindexed", "commit": SHA_B, "files": {"file:demo/ghost//a.ts": FILE_SHA_1}, "gaps": []}
        ]
    });
    let b_p = vec![Edge::new(
        SYM_QUOTE,
        "defined_in",
        PRICING_FILE,
        json!({"path": "index.ts", "range": [0, 0, 0, 5], "position_encoding": 2}),
    )];
    let b_s = vec![
        Edge::new(
            SYM_LOCAL,
            "defined_in",
            SHOP_FILE,
            json!({"path": "checkout.ts", "range": [0, 0, 0, 5], "position_encoding": 2}),
        ),
        Edge::new(
            SHOP_FILE,
            "references",
            SYM_QUOTE,
            json!({"path": "checkout.ts", "range": [1, 0, 1, 5], "position_encoding": 2}),
        ),
        Edge::new(
            SHOP_FILE,
            "references",
            SYM_LOCAL,
            json!({"path": "checkout.ts", "range": [2, 0, 2, 5], "position_encoding": 2}),
        ),
    ];
    store
        .publish(
            "v1",
            &manifest,
            &BTreeMap::from([
                (
                    "b-p".to_string(),
                    Batch {
                        edges: b_p,
                        gaps: Vec::new(),
                        ..Default::default()
                    },
                ),
                (
                    "b-s".to_string(),
                    Batch {
                        edges: b_s,
                        gaps: Vec::new(),
                        ..Default::default()
                    },
                ),
            ]),
        )
        .unwrap();

    let scope = AuthorizedScope::unrestricted_local();
    let fwd = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Direct,
            node: "repo:demo/shop",
            to: None,
            depth: 1,
            limit: 10,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(fwd["projection"], "repository");
    let fwd_edges = fwd["edges"].as_array().unwrap();
    assert_eq!(fwd_edges.len(), 1, "expected 1 cross-repo edge: {fwd}");
    assert_eq!(fwd_edges[0]["src"], "repo:demo/shop");
    assert_eq!(fwd_edges[0]["dst"], "repo:demo/pricing");
    assert_eq!(fwd_edges[0]["kind"], "repo_depends_on");

    let rev = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Reverse,
            node: "repo:demo/pricing",
            to: None,
            depth: 1,
            limit: 10,
            kinds: Some(&["repo_depends_on"]),
        },
        &scope,
    )
    .unwrap();
    assert_eq!(rev["projection"], "repository");
    let rev_edges = rev["edges"].as_array().unwrap();
    assert_eq!(rev_edges.len(), 1, "expected 1 reverse repo edge: {rev}");
    assert_eq!(rev_edges[0]["src"], "repo:demo/shop");
    assert_eq!(rev_edges[0]["dst"], "repo:demo/pricing");

    let ev = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Direct,
            node: "repo:demo/shop",
            to: None,
            depth: 1,
            limit: 10,
            kinds: Some(&["references"]),
        },
        &scope,
    )
    .unwrap();
    assert_eq!(ev["projection"], "evidence");

    let bad = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Direct,
            node: SHOP_FILE,
            to: None,
            depth: 1,
            limit: 10,
            kinds: Some(&["repo_depends_on"]),
        },
        &scope,
    );
    assert!(matches!(bad, Err(LinchpinError::Usage(_))));

    let ghost = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Direct,
            node: "repo:demo/ghost",
            to: None,
            depth: 1,
            limit: 10,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(ghost["nodes"], json!([]));

    let pricing = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Direct,
            node: "repo:demo/pricing",
            to: None,
            depth: 1,
            limit: 10,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(pricing["nodes"], json!(["repo:demo/pricing"]));
}

#[test]
fn walk_path_stops_at_destination_and_deps_marks_limit_truncation_with_remaining_depth() {
    let store = SQLiteStore::open_memory().unwrap();
    let manifest = json!({
        "version": 1,
        "view": "v1",
        "targets": [
            {"repo": "@supply", "target": "sbom", "status": "evidence", "batch": "b-s", "commit": Value::Null, "files": {}, "gaps": []}
        ]
    });
    let sbom = vec![
        Edge::new(
            "pkg:npm/a@1.0.0",
            "depends_on",
            "pkg:npm/b@1.0.0",
            json!({}),
        ),
        Edge::new(
            "pkg:npm/b@1.0.0",
            "depends_on",
            "pkg:npm/c@1.0.0",
            json!({}),
        ),
        Edge::new(
            "pkg:npm/x@1.0.0",
            "depends_on",
            "pkg:npm/y@1.0.0",
            json!({}),
        ),
    ];
    store
        .publish(
            "v1",
            &manifest,
            &BTreeMap::from([(
                "b-s".to_string(),
                Batch {
                    edges: sbom,
                    gaps: Vec::new(),
                    ..Default::default()
                },
            )]),
        )
        .unwrap();
    let scope = AuthorizedScope::unrestricted_local();

    // Test A: path stops at destination b before exploring c.
    let path_res = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Path,
            node: "pkg:npm/a@1.0.0",
            to: Some("pkg:npm/b@1.0.0"),
            depth: 6,
            limit: 1,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(
        path_res["path"],
        json!(["pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"])
    );
    assert!(
        !path_res["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n == "pkg:npm/c@1.0.0"),
        "walk continued past destination: {path_res}"
    );
    assert_eq!(path_res["frontier_remaining"], false);
    assert_eq!(path_res["truncated"], false);
    assert_eq!(path_res["coverage"], "indexed_scope");

    // Test B: deps hits limit=1 at hop 0 with remaining depth=2 -> truncated & frontier_remaining.
    let deps_res = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Deps,
            node: "pkg:npm/x@1.0.0",
            to: None,
            depth: 2,
            limit: 1,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(deps_res["edges"].as_array().unwrap().len(), 1);
    assert_eq!(deps_res["truncated"], true, "deps={deps_res}");
    assert_eq!(deps_res["frontier_remaining"], true, "deps={deps_res}");
    assert_eq!(deps_res["coverage"], "partial");

    // Test C: one-hop direct query with non-empty next frontier must not mark frontier_remaining.
    let direct_res = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Direct,
            node: "pkg:npm/x@1.0.0",
            to: None,
            depth: 1,
            limit: 10,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(direct_res["frontier_remaining"], false);
    assert_eq!(direct_res["truncated"], false);
}

#[test]
fn query_validates_kinds_and_blast_populates_non_evidence_impacted_repos() {
    let store = SQLiteStore::open_memory().unwrap();
    let manifest = json!({
        "version": 1,
        "view": "v1",
        "targets": [
            {"repo": "demo/shop", "target": "ts", "status": "indexed", "batch": "b-s", "commit": SHA_B, "files": {}, "gaps": []},
            {"repo": "@supply", "target": "sbom", "status": "evidence", "batch": "b-ev", "commit": Value::Null, "files": {}, "gaps": []}
        ]
    });
    let b_s = vec![Edge::new(
        "pkg:npm/x@1.0.0",
        "depends_on",
        "pkg:npm/y@1.0.0",
        json!({}),
    )];
    let b_ev = vec![Edge::new(
        "pkg:npm/z@1.0.0",
        "depends_on",
        "pkg:npm/x@1.0.0",
        json!({}),
    )];
    store
        .publish(
            "v1",
            &manifest,
            &BTreeMap::from([
                (
                    "b-s".to_string(),
                    Batch {
                        edges: b_s,
                        gaps: Vec::new(),
                        ..Default::default()
                    },
                ),
                (
                    "b-ev".to_string(),
                    Batch {
                        edges: b_ev,
                        gaps: Vec::new(),
                        ..Default::default()
                    },
                ),
            ]),
        )
        .unwrap();
    let scope = AuthorizedScope::unrestricted_local();

    for bad_kinds in [&[][..], &["bogus_kind"][..]] {
        let res = query(
            &store,
            &QueryRequest {
                view: "v1",
                op: Operation::Direct,
                node: "pkg:npm/y@1.0.0",
                to: None,
                depth: 1,
                limit: 10,
                kinds: Some(bad_kinds),
            },
            &scope,
        );
        assert!(matches!(res, Err(LinchpinError::Usage(_))));
    }

    let blast = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Blast,
            node: "pkg:npm/y@1.0.0",
            to: None,
            depth: 4,
            limit: 50,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(blast["impacted_repos"], json!(["demo/shop"]));

    let rdeps = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Rdeps,
            node: "pkg:npm/y@1.0.0",
            to: None,
            depth: 4,
            limit: 50,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert!(rdeps.get("impacted_repos").is_none());
}

#[test]
fn diff_truncates_only_above_root_limit_and_propagates_single_side_truncation() {
    let store = SQLiteStore::open_memory().unwrap();
    let base = json!({
        "version": 1,
        "view": "base",
        "targets": [{
            "repo": "demo/pricing",
            "target": "ts",
            "status": "indexed",
            "batch": "b-base",
            "commit": SHA_A,
            "files": {
                "file:demo/pricing//f1.ts": FILE_SHA_1,
                "file:demo/pricing//f2.ts": FILE_SHA_1,
                "file:demo/pricing//f3.ts": FILE_SHA_1,
            },
            "gaps": []
        }]
    });
    let head = json!({
        "version": 1,
        "view": "head",
        "targets": [{
            "repo": "demo/pricing",
            "target": "ts",
            "status": "indexed",
            "batch": "b-head",
            "commit": SHA_B,
            "files": {
                "file:demo/pricing//f1.ts": FILE_SHA_2,
                "file:demo/pricing//f2.ts": FILE_SHA_2,
            },
            "gaps": []
        }]
    });
    let head_empty = json!({
        "version": 1,
        "view": "head_empty",
        "targets": [{
            "repo": "demo/pricing",
            "target": "ts",
            "status": "indexed",
            "batch": "b-empty",
            "commit": SHA_B,
            "files": {},
            "gaps": []
        }]
    });
    store
        .publish(
            "base",
            &base,
            &BTreeMap::from([("b-base".into(), Batch::default())]),
        )
        .unwrap();
    store
        .publish(
            "head",
            &head,
            &BTreeMap::from([("b-head".into(), Batch::default())]),
        )
        .unwrap();
    store
        .publish(
            "head_empty",
            &head_empty,
            &BTreeMap::from([("b-empty".into(), Batch::default())]),
        )
        .unwrap();

    let scope = AuthorizedScope::unrestricted_local();
    let exact = diff(&store, "base", "head", "demo/pricing", 2, 3, &scope).unwrap();
    assert_eq!(exact["truncated"], false, "exact={exact}");
    assert_eq!(exact["coverage"], "indexed_scope", "exact={exact}");

    let over = diff(&store, "base", "head", "demo/pricing", 2, 1, &scope).unwrap();
    assert_eq!(over["truncated"], true, "over={over}");
    assert_eq!(over["coverage"], "partial", "over={over}");

    let one_side = diff(&store, "base", "head_empty", "demo/pricing", 2, 1, &scope).unwrap();
    assert_eq!(one_side["base"]["truncated"], true);
    assert_eq!(one_side["head"]["truncated"], false);
    assert_eq!(one_side["truncated"], true, "one_side={one_side}");
    assert_eq!(one_side["coverage"], "partial", "one_side={one_side}");
}

use linchpin::auth::AuthorizedScope;
use linchpin::engine::{filter_view_for_scope, query, Investigation, QueryRequest};
use linchpin::ingestion::ingest;
use linchpin::model::{Batch, Edge, Gap, Operation, SkippedFileRecord};
use linchpin::primitives::{capsule, CapsuleOptions};
use linchpin::search::{run_refs, run_search, RefsRequest};
use linchpin::store::{SQLiteStore, Store};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use tempfile::TempDir;

fn bob_scope() -> AuthorizedScope {
    AuthorizedScope::from_repos(BTreeSet::from(["demo/pricing".to_string()]))
}

fn shop_row() -> serde_json::Value {
    json!({
        "repo": "demo/shop",
        "target": "shop/app",
        "batch": "b-shop",
        "status": "indexed",
        "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "purl": "pkg:npm/@demo/shop@1.0.0",
        "service": {
            "service.namespace": "shop",
            "service.name": "api",
            "deployment.environment.name": "prod"
        },
        "files": {},
        "gaps": [],
    })
}

fn pricing_row() -> serde_json::Value {
    json!({
        "repo": "demo/pricing",
        "target": "pricing/lib",
        "batch": "b-pricing",
        "status": "indexed",
        "commit": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "purl": "pkg:npm/@demo/pricing@1.0.0",
        "service": {
            "service.namespace": "pricing",
            "service.name": "api",
            "deployment.environment.name": "prod"
        },
        "files": {},
        "gaps": [],
    })
}

#[test]
fn view_filter_strips_denied_nodes_from_evidence_gaps() {
    let view = json!({
        "targets": [
            pricing_row(),
            shop_row(),
            {
                "repo": "@supply",
                "target": "supply/sbom",
                "batch": "b-supply",
                "status": "evidence",
                "gaps": [
                    {"code": "PIN_MISMATCH", "target": "demo/shop", "detail": "stale pin"},
                    {"code": "UNVERIFIED_BINDING", "target": "service:prod/shop/api", "detail": "missing contract"},
                    {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "waiting on demo/shop"},
                    {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "bad pkg:npm/@demo/shop@1.0.0"},
                    {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "self gap stays visible"}
                ]
            }
        ]
    });

    let filtered = filter_view_for_scope(view, &bob_scope());
    let supply = filtered["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["repo"] == "@supply")
        .unwrap();
    let gaps = supply["gaps"].as_array().unwrap();
    let serialized = filtered.to_string();
    assert!(
        !serialized.contains("demo/shop"),
        "denied repo leaked in filtered view: {serialized}"
    );
    assert!(
        !serialized.contains("service:prod/shop/api"),
        "denied service leaked in filtered view: {serialized}"
    );
    assert!(
        !serialized.contains("pkg:npm/@demo/shop@1.0.0"),
        "denied purl leaked in filtered view: {serialized}"
    );
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0]["detail"], "self gap stays visible");
}

#[test]
fn investigation_exists_hides_nodes_only_connected_to_denied_repo() {
    let store = SQLiteStore::open_memory().unwrap();
    let manifest = json!({
        "targets": [
            pricing_row(),
            shop_row(),
            {
                "repo": "@supply",
                "target": "supply/sbom",
                "batch": "b-supply",
                "status": "evidence",
                "gaps": []
            }
        ]
    });
    let batches = BTreeMap::from([
        ("b-pricing".to_string(), Batch::default()),
        ("b-shop".to_string(), Batch::default()),
        (
            "b-supply".to_string(),
            Batch {
                edges: vec![Edge::new(
                    "pkg:npm/@demo/shop@1.0.0",
                    "depends_on",
                    "pkg:npm/secret-only@1.0.0",
                    json!({}),
                )],
                gaps: vec![],
                ..Default::default()
            },
        ),
    ]);
    store.publish("v1", &manifest, &batches).unwrap();

    let scope = bob_scope();
    let mut inv = Investigation::open(&store, "v1", 50, &scope).unwrap();
    assert!(
        !inv.exists("pkg:npm/secret-only@1.0.0").unwrap(),
        "exists() leaked a package reachable only from a denied repo"
    );
    assert!(inv.gaps.iter().any(|g| g.code == "UNKNOWN_NODE"));
}

#[test]
fn gap_allowed_strips_raw_denied_repo_names_in_evidence_and_extra_gaps() {
    let store = SQLiteStore::open_memory().unwrap();
    let manifest = json!({
        "targets": [
            pricing_row(),
            shop_row(),
            {
                "repo": "@supply",
                "target": "supply/sbom",
                "batch": "b-supply",
                "status": "evidence",
                "gaps": [
                    {"code": "PIN_MISMATCH", "target": "demo/shop", "detail": "raw repo target"},
                    {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "blocked on demo/shop"},
                    {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "allowed detail"}
                ]
            }
        ]
    });
    let batches = BTreeMap::from([
        ("b-pricing".to_string(), Batch::default()),
        ("b-shop".to_string(), Batch::default()),
        ("b-supply".to_string(), Batch::default()),
    ]);
    store.publish("v1", &manifest, &batches).unwrap();

    let scope = bob_scope();
    let mut inv = Investigation::open(&store, "v1", 50, &scope).unwrap();
    let summary = inv.summary();
    let text = summary.to_string();
    assert!(
        !text.contains("demo/shop"),
        "raw denied repo name leaked in Investigation summary gaps: {text}"
    );
    let gaps = summary["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0]["detail"], "allowed detail");

    // Also verify extra_gaps() path in coverage() drops raw denied repo names.
    struct ExtraGapStore<'a> {
        inner: &'a dyn Store,
    }
    impl Store for ExtraGapStore<'_> {
        fn facts(
            &self,
            batch_id: &str,
        ) -> linchpin::model::Result<std::sync::Arc<linchpin::facts::FactFile>> {
            self.inner.facts(batch_id)
        }
        fn publish(
            &self,
            n: &str,
            m: &serde_json::Value,
            b: &BTreeMap<String, Batch>,
        ) -> linchpin::model::Result<()> {
            self.inner.publish(n, m, b)
        }
        fn view(&self, n: &str) -> linchpin::model::Result<serde_json::Value> {
            self.inner.view(n)
        }
        fn repos(&self) -> linchpin::model::Result<linchpin::repos::RepoDirectory> {
            self.inner.repos()
        }
        fn list_views(&self) -> linchpin::model::Result<Vec<String>> {
            self.inner.list_views()
        }
        fn resolve_view_name(&self, n: &str) -> linchpin::model::Result<String> {
            self.inner.resolve_view_name(n)
        }
        fn set_pointer(
            &self,
            a: &str,
            v: &str,
            e: Option<&str>,
        ) -> linchpin::model::Result<linchpin::store::PointerInfo> {
            self.inner.set_pointer(a, v, e)
        }
        fn get_pointer(&self, a: &str) -> linchpin::model::Result<linchpin::store::PointerInfo> {
            self.inner.get_pointer(a)
        }
        fn rollback_pointer(
            &self,
            a: &str,
            t: Option<&str>,
        ) -> linchpin::model::Result<linchpin::store::PointerInfo> {
            self.inner.rollback_pointer(a, t)
        }
        fn lookup(
            &self,
            bids: &[String],
            nodes: &[String],
            rev: bool,
            kinds: Option<&[&str]>,
            limit: usize,
        ) -> linchpin::model::Result<Vec<(String, Edge)>> {
            self.inner.lookup(bids, nodes, rev, kinds, limit)
        }
        fn extra_gaps(&self) -> Vec<Gap> {
            vec![
                Gap::new("UNINDEXED", "demo/shop", "extra gap target"),
                Gap::new("UNINDEXED", "demo/pricing", "mentions demo/shop"),
            ]
        }
    }
    let wrapped = ExtraGapStore { inner: &store };
    let mut inv2 = Investigation::open(&wrapped, "v1", 50, &scope).unwrap();
    let summary2 = inv2.summary();
    assert!(
        !summary2.to_string().contains("demo/shop"),
        "raw denied repo leaked from extra_gaps(): {summary2}"
    );
}

#[test]
fn runtime_deployment_mismatch_ignores_denied_service_edges() {
    let store = SQLiteStore::open_memory().unwrap();
    let manifest = json!({
        "targets": [
            pricing_row(),
            shop_row(),
            {
                "repo": "@runtime",
                "target": "runtime/otlp",
                "batch": "b-runtime",
                "status": "evidence",
                "gaps": []
            }
        ]
    });
    let batches = BTreeMap::from([
        ("b-pricing".to_string(), Batch::default()),
        ("b-shop".to_string(), Batch::default()),
        (
            "b-runtime".to_string(),
            Batch {
                edges: vec![
                    Edge::new(
                        "service:prod/pricing/api",
                        "runs",
                        "pkg:npm/@demo/pricing@1.0.0",
                        json!({"version": "v1"}),
                    ),
                    Edge::new(
                        "service:prod/shop/api",
                        "observed_rpc",
                        "service:prod/pricing/api",
                        json!({"provider_version": "v2"}),
                    ),
                ],
                gaps: vec![],
                ..Default::default()
            },
        ),
    ]);
    store.publish("v1", &manifest, &batches).unwrap();

    let scope = bob_scope();
    let mut inv = Investigation::open(&store, "v1", 50, &scope).unwrap();
    let facts = inv
        .take(
            &["service:prod/pricing/api".to_string()],
            false,
            Some(&["runs"]),
            None,
            None,
        )
        .unwrap();
    let kept = inv.checked(facts).unwrap();
    assert_eq!(kept.len(), 1);
    assert!(
        !inv.gaps.iter().any(|g| g.code == "DEPLOYMENT_MISMATCH"),
        "denied service edge caused DEPLOYMENT_MISMATCH oracle: {:?}",
        inv.gaps
    );
}

#[test]
fn b5_blocks_percent_encoded_raw_at_unencoded_contract_and_delimiter_leaks() {
    let view = json!({
        "targets": [
            {
                "repo": "demo/pricing",
                "target": "pricing/lib",
                "batch": "b-pricing",
                "status": "indexed",
                "commit": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "service": {"service.namespace": "ns", "service.name": "pricing", "deployment.environment.name": "prod"},
                "files": {},
                "gaps": []
            },
            {
                "repo": "demo/shop",
                "target": "shop/app",
                "batch": "b-shop",
                "status": "indexed",
                "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "service": {"service.namespace": "ns", "service.name": "shop", "deployment.environment.name": "prod"},
                "files": {},
                "gaps": []
            },
            {
                "repo": "@org/secret",
                "target": "org/secret",
                "batch": "b-org",
                "status": "indexed",
                "commit": "cccccccccccccccccccccccccccccccccccccccc",
                "files": {},
                "gaps": []
            },
            {
                "repo": "demo/at-shop",
                "target": "at-shop/app",
                "batch": "b-at-shop",
                "status": "indexed",
                "commit": "dddddddddddddddddddddddddddddddddddddddd",
                "service": {"service.namespace": "ns", "service.name": "@shop", "deployment.environment.name": "prod"},
                "files": {},
                "gaps": []
            },
            {
                "repo": "@runtime",
                "target": "rt",
                "batch": "b-rt",
                "status": "evidence",
                "gaps": [
                    {"code": "UNVERIFIED_BINDING", "target": "demo%2Fshop", "detail": "encoded target"},
                    {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "blocked by demo%2Fshop"},
                    {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "blocked by %40org/secret"},
                    {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "blocked by @org%2Fsecret"},
                    {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "see [repo:unlisted/secret]"},
                    {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "ref=repo:unlisted/secret"},
                    {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "at:file:unlisted/secret//a.ts"},
                    {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "span<repo:unlisted/secret>"},
                    {"code": "UNVERIFIED_BINDING", "target": "service:prod/ns/%73hop", "detail": "pct svc"},
                    {"code": "UNVERIFIED_BINDING", "target": "service:prod/ns/@shop", "detail": "raw @ svc"},
                    {"code": "UNVERIFIED_BINDING", "target": "contract:service:prod/ns/shop/GetPrice", "detail": "unencoded contract"},
                    {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "allowed control gap"}
                ]
            }
        ]
    });

    // Note: `@org/secret` starts with `@` so mark it as a real non-evidence repo check using a regular name too.
    let scope = bob_scope();
    let filtered = filter_view_for_scope(view.clone(), &scope);
    let rt = filtered["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["repo"] == "@runtime")
        .unwrap();
    let gaps = rt["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 1, "leaked gaps in filtered view: {gaps:?}");
    assert_eq!(gaps[0]["detail"], "allowed control gap");

    // Also verify query & capsule blind_spots against a DB containing %73hop, @shop, and unencoded contract edges.
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("f1.sqlite");
    let store = SQLiteStore::open(db.to_str().unwrap()).unwrap();
    let mut manifest = view;
    manifest["targets"][2]["repo"] = json!("org/secret");
    // Ensure @org/secret gap still tests encoded non-`@` repo name via repo:org/secret denial.
    manifest["targets"][4]["gaps"] = json!([
        {"code": "UNVERIFIED_BINDING", "target": "demo%2Fshop", "detail": "encoded target"},
        {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "blocked by demo%2Fshop"},
        {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "blocked by org%2Fsecret"},
        {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "see [repo:unlisted/secret]"},
        {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "ref=repo:unlisted/secret"},
        {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "at:file:unlisted/secret//a.ts"},
        {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "span<repo:unlisted/secret>"},
        {"code": "UNVERIFIED_BINDING", "target": "service:prod/ns/%73hop", "detail": "pct svc"},
        {"code": "UNVERIFIED_BINDING", "target": "service:prod/ns/@shop", "detail": "raw @ svc"},
        {"code": "UNVERIFIED_BINDING", "target": "contract:service:prod/ns/shop/GetPrice", "detail": "unencoded contract"},
        {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "allowed control gap"}
    ]);
    let batches = BTreeMap::from([
        ("b-pricing".to_string(), Batch::default()),
        ("b-shop".to_string(), Batch::default()),
        ("b-org".to_string(), Batch::default()),
        ("b-at-shop".to_string(), Batch::default()),
        (
            "b-rt".to_string(),
            Batch {
                edges: vec![
                    Edge::new(
                        "service:prod/ns/%73hop",
                        "observed_rpc",
                        "service:prod/ns/pricing",
                        json!({}),
                    ),
                    // Publishing does not validate edges, so this malformed ID reaches queries.
                    Edge::new(
                        "contract:service:prod/ns/shop/GetPrice",
                        "implemented_by",
                        "service:prod/ns/pricing",
                        json!({}),
                    ),
                    Edge::new(
                        "service:prod/ns/@shop",
                        "observed_rpc",
                        "service:prod/ns/pricing",
                        json!({}),
                    ),
                ],
                gaps: vec![],
                ..Default::default()
            },
        ),
    ]);
    store.publish("v1", &manifest, &batches).unwrap();

    let q = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Reverse,
            node: "service:prod/ns/pricing",
            to: None,
            depth: 2,
            limit: 50,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    let qt = q.to_string();
    for forbidden in [
        "demo%2Fshop",
        "org%2Fsecret",
        "unlisted/secret",
        "%73hop",
        "service:prod/ns/@shop",
        "contract:service:prod/ns/shop/GetPrice",
    ] {
        assert!(!qt.contains(forbidden), "query leaked {forbidden}: {qt}");
    }

    let cap = capsule(
        &store,
        &CapsuleOptions {
            view: "v1",
            focus: "demo/pricing/index.ts#quote",
            radius_hops: 2,
            max_tokens: 3500,
            include: None,
            workspace_root: None,
            presubmit_policy: None,
        },
        &scope,
    )
    .unwrap();
    let ct = cap["blind_spots"].to_string();
    for forbidden in [
        "demo%2Fshop",
        "service:prod/ns/%73hop",
        "service:prod/ns/@shop",
        "contract:service:prod/ns/shop/GetPrice",
    ] {
        assert!(
            !ct.contains(forbidden),
            "capsule blind_spots leaked {forbidden}: {ct}"
        );
    }
}

#[test]
fn b5_filter_view_drops_malformed_gaps_scrubs_files_and_restricts_evidence_status() {
    let view = json!({
        "targets": [
            pricing_row(),
            shop_row(),
            {
                "repo": "demo/quoted\"repo",
                "target": "q",
                "batch": "b-q",
                "status": "indexed",
                "files": {},
                "gaps": []
            },
            {
                "repo": "demo/spoof-ev",
                "target": "spoof",
                "batch": "b-spoof",
                "status": "evidence",
                "commit": "2222222222222222222222222222222222222222",
                "files": {"file:demo/spoof-ev//secret.ts": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
                "gaps": []
            },
            {
                "repo": "@supply",
                "target": "supply/sbom",
                "batch": "b-supply",
                "status": "evidence",
                "files": {
                    "file:demo/pricing//index.ts": "1111111111111111111111111111111111111111111111111111111111111111",
                    "file:demo/shop//secret-file.ts": "2222222222222222222222222222222222222222222222222222222222222222"
                },
                "gaps": [
                    {"detail": "missing code field", "target": "demo/quoted\"repo"},
                    {"detail": "missing code field", "target": "repo:unlisted/secret"},
                    {"detail": "missing code field", "target": "demo%2Fshop"},
                    {"code": "UNVERIFIED_BINDING", "target": "demo/pricing", "detail": "keep valid"}
                ]
            }
        ]
    });

    let filtered = filter_view_for_scope(view, &bob_scope());
    let serialized = filtered.to_string();
    for forbidden in [
        "demo/spoof-ev",
        "secret-file.ts",
        "unlisted/secret",
        "demo%2Fshop",
        "quoted",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "filtered view leaked {forbidden}: {serialized}"
        );
    }
    let supply = filtered["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["repo"] == "@supply")
        .unwrap();
    assert!(supply["files"]
        .as_object()
        .unwrap()
        .contains_key("file:demo/pricing//index.ts"));
    let gaps = supply["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0]["detail"], "keep valid");
}

#[test]
fn b5_walk_and_runtime_runs_do_not_leak_truncation_from_denied_edges() {
    let store = SQLiteStore::open_memory().unwrap();
    let manifest = json!({
        "targets": [
            pricing_row(),
            shop_row(),
            {
                "repo": "@supply",
                "target": "supply/sbom",
                "batch": "b-supply",
                "status": "evidence",
                "gaps": []
            },
            {
                "repo": "@runtime",
                "target": "rt",
                "batch": "b-rt",
                "status": "evidence",
                "gaps": []
            }
        ]
    });
    let mut supply_edges = vec![Edge::new(
        "pkg:npm/@demo/shop@1.0.0",
        "depends_on",
        "pkg:npm/shared@1.0.0",
        json!({}),
    )];
    supply_edges.push(Edge::new(
        "pkg:npm/@demo/pricing@1.0.0",
        "depends_on",
        "pkg:npm/shared@1.0.0",
        json!({}),
    ));
    let mut rt_edges = vec![Edge::new(
        "service:prod/pricing/api",
        "runs",
        "pkg:npm/@demo/pricing@1.0.0",
        json!({"version": "v1"}),
    )];
    for i in 0..1001 {
        rt_edges.push(Edge::new(
            "service:prod/shop/api",
            "observed_rpc",
            "service:prod/pricing/api",
            json!({"seq": i, "provider_version": "v1"}),
        ));
    }
    let batches = BTreeMap::from([
        ("b-pricing".to_string(), Batch::default()),
        ("b-shop".to_string(), Batch::default()),
        (
            "b-supply".to_string(),
            Batch {
                edges: supply_edges,
                gaps: vec![],
                ..Default::default()
            },
        ),
        (
            "b-rt".to_string(),
            Batch {
                edges: rt_edges,
                gaps: vec![],
                ..Default::default()
            },
        ),
    ]);
    store.publish("v1", &manifest, &batches).unwrap();

    let scope = bob_scope();
    let walk_res = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Reverse,
            node: "pkg:npm/shared@1.0.0",
            to: None,
            depth: 1,
            limit: 1,
            kinds: Some(&["depends_on"]),
        },
        &scope,
    )
    .unwrap();
    assert_eq!(walk_res["edges"].as_array().unwrap().len(), 1);
    assert_eq!(
        walk_res["truncated"], false,
        "walk leaked truncation: {walk_res}"
    );
    assert_eq!(walk_res["coverage"], "indexed_scope", "{walk_res}");

    let rt_res = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Direct,
            node: "service:prod/pricing/api",
            to: None,
            depth: 1,
            limit: 5,
            kinds: Some(&["runs"]),
        },
        &scope,
    )
    .unwrap();
    assert_eq!(rt_res["edges"].as_array().unwrap().len(), 1);
    assert_eq!(
        rt_res["truncated"], false,
        "runtime runs leaked truncation: {rt_res}"
    );
    assert_eq!(rt_res["coverage"], "indexed_scope", "{rt_res}");
}

#[test]
fn b5_exists_finds_allowed_edge_behind_1001_denied_edges() {
    let store = SQLiteStore::open_memory().unwrap();
    let manifest = json!({
        "targets": [
            pricing_row(),
            shop_row(),
            {
                "repo": "@supply",
                "target": "supply/sbom",
                "batch": "b-supply",
                "status": "evidence",
                "gaps": []
            }
        ]
    });
    let mut edges = Vec::new();
    for i in 0..1001 {
        edges.push(Edge::new(
            "pkg:npm/@demo/shop@1.0.0",
            "depends_on",
            "pkg:npm/shared@1.0.0",
            json!({"seq": i}),
        ));
    }
    edges.push(Edge::new(
        "pkg:npm/z-allowed@1.0.0",
        "depends_on",
        "pkg:npm/shared@1.0.0",
        json!({}),
    ));
    let batches = BTreeMap::from([
        ("b-pricing".to_string(), Batch::default()),
        ("b-shop".to_string(), Batch::default()),
        (
            "b-supply".to_string(),
            Batch {
                edges,
                gaps: vec![],
                ..Default::default()
            },
        ),
    ]);
    store.publish("v1", &manifest, &batches).unwrap();

    let scope = bob_scope();
    let mut inv = Investigation::open(&store, "v1", 1, &scope).unwrap();
    assert!(
        inv.exists("pkg:npm/shared@1.0.0").unwrap(),
        "exists() hid allowed edge behind 1001 denied edges"
    );
    assert!(!inv.truncated);
}

#[test]
fn b2_batchless_unindexed_target_gaps_are_not_swallowed() {
    let store = SQLiteStore::open_memory().unwrap();
    let manifest = json!({
        "targets": [
            pricing_row(),
            {
                "repo": "demo/pricing",
                "target": "missing-ts",
                "status": "unindexed",
                "gaps": [
                    {"code": "UNINDEXED", "target": "demo/pricing", "detail": "missing batch artifact"}
                ]
            }
        ]
    });
    let batches = BTreeMap::from([("b-pricing".to_string(), Batch::default())]);
    store.publish("v1", &manifest, &batches).unwrap();

    let scope = AuthorizedScope::unrestricted_local();
    let q = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Direct,
            node: "repo:demo/pricing",
            to: None,
            depth: 1,
            limit: 50,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(
        q["coverage"], "partial",
        "query swallowed batchless gap: {q}"
    );
    assert!(q["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["code"] == "UNINDEXED" && g["detail"] == "missing batch artifact"));

    let s = run_search(&store, "v1", "quote", None, 20, &scope).unwrap();
    assert_eq!(
        s["coverage"], "partial",
        "search swallowed batchless gap: {s}"
    );
    assert!(s["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["code"] == "UNINDEXED" && g["detail"] == "missing batch artifact"));
}

#[test]
fn b2_non_indexed_target_without_explicit_gaps_forces_partial_and_exit_3() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("unindexed.sqlite");
    let store = SQLiteStore::open(db.to_str().unwrap()).unwrap();
    let v1 = json!({
        "version": 1,
        "view": "v1",
        "targets": [{
            "repo": "demo/pricing",
            "target": "ts",
            "status": "unindexed",
            "commit": "1".repeat(40),
            "files": {},
            "gaps": []
        }]
    });
    store.publish("v1", &v1, &BTreeMap::new()).unwrap();

    let scope = AuthorizedScope::unrestricted_local();
    let q = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Direct,
            node: "repo:demo/pricing",
            to: None,
            depth: 1,
            limit: 50,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(q["coverage"], "partial", "expected partial coverage: {q}");
    assert!(
        q["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["code"] == "UNINDEXED" && g["target"] == "demo/pricing:ts"),
        "expected synthesized UNINDEXED gap for demo/pricing:ts: {q}"
    );

    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_linchpin"));
    for k in [
        "LINCHPIN_DB",
        "LINCHPIN_AUTH_POLICY",
        "LINCHPIN_USER",
        "LINCHPIN_WORKLOAD",
        "LINCHPIN_LANE",
        "DEPWALK_DB",
        "DEPWALK_AUTH_POLICY",
        "DEPWALK_USER",
        "DEPWALK_WORKLOAD",
        "DEPWALK_LANE",
    ] {
        cmd.env_remove(k);
    }
    let out = cmd
        .env("LINCHPIN_DB", &db)
        .args([
            "query",
            "direct",
            "repo:demo/pricing",
            "--view",
            "v1",
            "--require-complete",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(3),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Zero-oracle B5: denied unindexed target must NOT force partial coverage for bob.
    let v2 = json!({
        "version": 1,
        "view": "v2",
        "targets": [
            pricing_row(),
            {
                "repo": "demo/shop",
                "target": "ts",
                "status": "unindexed",
                "commit": "2".repeat(40),
                "files": {},
                "gaps": []
            }
        ]
    });
    store
        .publish(
            "v2",
            &v2,
            &BTreeMap::from([("b-pricing".to_string(), Batch::default())]),
        )
        .unwrap();
    let bob = bob_scope();
    let q_bob = query(
        &store,
        &QueryRequest {
            view: "v2",
            op: Operation::Direct,
            node: "repo:demo/pricing",
            to: None,
            depth: 1,
            limit: 50,
            kinds: None,
        },
        &bob,
    )
    .unwrap();
    assert_eq!(
        q_bob["coverage"], "indexed_scope",
        "denied unindexed target leaked into bob coverage: {q_bob}"
    );
    assert_eq!(q_bob["gaps"], json!([]));
}

/// A view of `acme/web` as its owner sees it, while the hidden repo `acme/api` is in the same
/// view, only in another one, or nowhere.
fn web_next_to_hidden_api(hidden_in: &str, web_gaps: serde_json::Value) -> serde_json::Value {
    let (web, api) = (
        "rk_00000000000000000000000000000001",
        "rk_00000000000000000000000000000002",
    );
    let record = |key: &str, path: &str| json!({"repo_key": key, "host": "local", "path": path});
    let row = |key: &str, batch: &str, gaps: serde_json::Value| {
        json!({
            "repo": key, "target": "acme/api", "batch": batch, "status": "indexed",
            "commit": "a".repeat(40), "files": {}, "gaps": gaps,
        })
    };
    let store = SQLiteStore::open_memory().unwrap();
    let views = [
        ("v", row(web, "b-web", web_gaps), record(web, "acme/web")),
        (
            "other",
            row(api, "b-api", json!([])),
            record(api, "acme/api"),
        ),
    ];
    for (view, target, repo) in &views {
        let (mut targets, mut repos) = (vec![target], vec![repo]);
        if *view == "v" && hidden_in == "v" {
            targets.push(&views[1].1);
            repos.push(&views[1].2);
        }
        if *view == "v" || hidden_in == *view {
            let manifest = json!({"targets": targets, "repos": repos});
            let skipped = SkippedFileRecord {
                path: "vendor/acme/api/legacy.ts".to_string(),
                language: "typescript".to_string(),
                reason: "too large".to_string(),
                package_name: String::new(),
                imports: Vec::new(),
                identifiers: Vec::new(),
                flags: vec!["oversized_or_binary".to_string()],
                defines: None,
            };
            let batch = Batch {
                skipped_files: vec![skipped],
                ..Default::default()
            };
            let batches = targets
                .iter()
                .map(|t| (t["batch"].as_str().unwrap().to_string(), batch.clone()))
                .collect();
            store.publish(view, &manifest, &batches).unwrap();
        }
    }
    let scope = AuthorizedScope::from_repos(BTreeSet::from(["acme/web".to_string()]));
    let mut inv = Investigation::open(&store, "v", 50, &scope).unwrap();
    // The caller's own package happens to be named like the hidden repo.
    let own = "scip:scip-typescript npm @acme/api 1.0.0 src/`c.ts`/opts.typeLiteral0:retries.";
    inv.ts_structural_gaps(own).unwrap();
    inv.skipped_file_gaps(own).unwrap();
    inv.summary()
}

#[test]
fn a_hidden_repo_does_not_silence_a_gap_about_visible_code() {
    let alone = web_next_to_hidden_api("nowhere", json!([]));
    assert_eq!(alone["coverage"], "partial");
    assert_eq!(alone["gaps"][0]["code"], "ANONYMOUS_STRUCTURAL_SYMBOL");
    assert_eq!(alone["gaps"][1]["code"], "SKIPPED_FILE_MATCH");
    for hidden_in in ["v", "other"] {
        assert_eq!(
            web_next_to_hidden_api(hidden_in, json!([])),
            alone,
            "{hidden_in}"
        );
    }
}

#[test]
fn a_gap_in_a_visible_repo_survives_without_the_hidden_name() {
    let (web, api) = (
        "rk_00000000000000000000000000000001",
        "rk_00000000000000000000000000000002",
    );
    let file = format!("file:{web}//clients/acme/api/a.ts");
    let gap =
        |target: &str, detail: &str| json!({"code": "STORED", "target": target, "detail": detail});
    let gaps = json!([
        gap(&file, "1 bad range"),
        gap(&format!("{web}:acme/api"), "2 no occurrences"),
        gap(&file, "3 scip-go gomod acme/api . x/Y()."),
        // These are about the hidden repo itself.
        gap("acme/api", "4 by name"),
        gap(&format!("file:{api}//a.ts"), "5 by file"),
        gap(&format!("{api}:t"), "6 by target"),
    ]);
    for hidden_in in ["v", "other"] {
        let answer = web_next_to_hidden_api(hidden_in, gaps.clone());
        let details: Vec<&str> = answer["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|g| g["code"] == "STORED")
            .map(|g| g["detail"].as_str().unwrap())
            .collect();
        let kept = [
            "1 bad range",
            "mentions something outside your grants",
            "2 no occurrences",
        ];
        assert_eq!(details, kept, "{hidden_in}: {answer}");
    }
}

#[test]
fn a_repository_with_only_text_is_a_gap_for_typescript_and_stays_hidden() {
    let store = SQLiteStore::open_memory().unwrap();
    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    ingest(&store, &examples.join("demo.json"), None).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("more.json");
    let row = json!({
        "repo": "demo/docs", "target": "text", "commit": "a".repeat(40), "status": "text",
    });
    let doc = json!({"view": "more", "targets": [row]});
    std::fs::write(&manifest, doc.to_string()).unwrap();
    ingest(&store, &manifest, Some("demo")).unwrap();
    let ask = |scope: &AuthorizedScope| {
        let request = RefsRequest {
            view: "more",
            repo: "demo/pricing",
            file: "index.ts",
            line: 2,
            column: 17,
            encoding: None,
            limit: 50,
            cursor: None,
        };
        let refs = run_refs(&store, &request, scope).unwrap();
        let search = run_search(&store, "more", "quote", None, 50, scope).unwrap();
        (refs, search)
    };
    let (refs, search) = ask(&AuthorizedScope::unrestricted_local());
    assert!(!refs["results"].as_array().unwrap().is_empty(), "{refs}");
    assert_eq!(refs["checked"]["text_only"], 1);
    let gap = json!({
        "code": "UNINDEXED",
        "target": "demo/docs",
        "detail": "it has code without a map, so only a text search covers that",
    });
    assert!(refs["gaps"].as_array().unwrap().contains(&gap), "{refs}");
    assert!(search["gaps"].to_string().contains("definitions: 1."));

    let known = ["demo/pricing", "demo/shop"].map(String::from);
    let (refs, search) = ask(&AuthorizedScope::from_repos(BTreeSet::from(known)));
    assert!(!refs["results"].as_array().unwrap().is_empty(), "{refs}");
    assert_eq!(refs["checked"]["text_only"], 0);
    for answer in [refs, search] {
        let said = answer.to_string();
        assert!(!said.contains("docs") && !said.contains("code without a map"));
        assert!(!said.contains("definitions: 1."), "{said}");
    }
}

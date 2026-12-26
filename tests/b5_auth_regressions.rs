use linchpin::auth::AuthorizedScope;
use linchpin::engine::{filter_view_for_scope, Investigation};
use linchpin::model::{Batch, Edge, Gap};
use linchpin::store::{SQLiteStore, Store};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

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

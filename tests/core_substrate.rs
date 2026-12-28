use linchpin::artifact_store::ArtifactStore;
use linchpin::auth::AuthorizedScope;
use linchpin::engine::{diff, query, QueryRequest};
use linchpin::ingestion::ingest;
use linchpin::model::Operation;
use linchpin::search::{run_refs, run_search, RefsRequest};
use linchpin::store::{SQLiteStore, Store};
use proptest::prelude::*;
use serde_json::json;
use std::collections::BTreeSet;
use std::path::Path;
use tempfile::TempDir;

const QUOTE: &str = "scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().";
const SHOP: &str = "pkg:npm/%40demo/shop@1.0.0";
const PRICING: &str = "pkg:npm/%40demo/pricing@1.0.0";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn setup_store() -> (TempDir, SQLiteStore) {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("test.sqlite");
    let store = SQLiteStore::open(db.to_str().unwrap()).unwrap();
    ingest(&store, &root().join("examples/demo.json"), None).unwrap();
    ingest(&store, &root().join("examples/head.json"), Some("demo")).unwrap();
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
    (dir, store)
}

fn quote_reverse_request() -> QueryRequest<'static> {
    QueryRequest {
        view: "demo",
        op: Operation::Reverse,
        node: QUOTE,
        to: None,
        depth: 6,
        limit: 500,
        kinds: Some(&["references"]),
    }
}

#[test]
fn query_reverse_references_returns_expected_files() {
    let (_dir, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();

    let res = query(&store, &quote_reverse_request(), &scope).unwrap();
    assert_eq!(res["coverage"], "indexed_scope");
    let srcs: BTreeSet<_> = res["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["src"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        srcs,
        BTreeSet::from([
            "file:demo/shop//checkout.ts".to_string(),
            "file:demo/shop//preview.ts".to_string(),
        ])
    );
}

#[test]
fn query_path_finds_dependency_to_advisory() {
    let (_dir, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();

    let path_res = query(
        &store,
        &QueryRequest {
            view: "demo",
            op: Operation::Path,
            node: SHOP,
            to: Some("advisory:OSV-TEST-1"),
            depth: 6,
            limit: 500,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(
        path_res["path"],
        json!([SHOP, PRICING, "advisory:OSV-TEST-1"])
    );
}

#[test]
fn refs_returns_five_spans_and_excludes_decoy() {
    let (_dir, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();

    let refs = run_refs(
        &store,
        &RefsRequest {
            view: "demo",
            repo: "demo/shop",
            file: "checkout.ts",
            line: 4,
            column: 10,
            encoding: Some("utf-16"),
            limit: 20,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(refs["coverage"], "indexed_scope");
    assert_eq!(refs["results"].as_array().unwrap().len(), 5);
    assert!(refs["results"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["file"] != "decoy.ts"));
}

#[test]
fn refs_returns_empty_without_gaps_for_unreferenced_symbol() {
    let (_dir, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();

    let zero = run_refs(
        &store,
        &RefsRequest {
            view: "demo",
            repo: "demo/pricing",
            file: "index.ts",
            line: 6,
            column: 17,
            encoding: Some("utf-16"),
            limit: 20,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(zero["coverage"], "indexed_scope");
    assert_eq!(zero["results"].as_array().unwrap().len(), 0);
    assert!(zero["gaps"].as_array().unwrap().is_empty());
}

#[test]
fn diff_reports_partial_coverage_impacted_repos_and_gaps() {
    let (_dir, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();

    let head_ok = diff(&store, "demo", "head", "demo/pricing", 6, 500, &scope).unwrap();
    assert_eq!(head_ok["coverage"], "indexed_scope");
    assert_eq!(head_ok["immediate_impact"], json!([]));
    assert_eq!(head_ok["upgrade_impact"], json!(["demo/shop"]));
    assert_eq!(head_ok["impacted_repos"], json!(["demo/shop"]));

    let impact = diff(
        &store,
        "demo",
        "head_unindexed_pin",
        "demo/pricing",
        6,
        500,
        &scope,
    )
    .unwrap();
    assert_eq!(impact["coverage"], "partial");
    assert_eq!(impact["impacted_repos"], json!(["demo/shop"]));
    let head_codes: BTreeSet<_> = impact["head"]["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["code"].as_str().unwrap())
        .collect();
    assert!(head_codes.contains("PIN_MISMATCH"));
    assert!(head_codes.contains("UNVERIFIED_BINDING"));
}

#[test]
fn search_finds_pricing_quote_symbol() {
    let (_dir, store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();

    let found = run_search(&store, "demo", "quote", Some("demo/pricing"), 20, &scope).unwrap();
    assert!(found["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["symbol"] == QUOTE));
}

#[test]
fn artifact_store_query_matches_indexed_scope_without_durable_graph() {
    let scope = AuthorizedScope::unrestricted_local();
    let artifacts = ArtifactStore::open(&root().join("examples/demo.json")).unwrap();
    let req = quote_reverse_request();
    let res = query(&artifacts, &req, &scope).unwrap();
    assert_eq!(res["coverage"], "indexed_scope");
    assert_eq!(res["edges"].as_array().unwrap().len(), 5);
    assert_eq!(res["execution"]["durable_graph"], false);
}

#[test]
fn readonly_sqlite_uri_serves_reverse_reference_query() {
    let (dir, _store) = setup_store();
    let scope = AuthorizedScope::unrestricted_local();
    let req = quote_reverse_request();
    let ro_uri = format!("file:{}?mode=ro", dir.path().join("test.sqlite").display());
    let ro = SQLiteStore::open(&ro_uri).unwrap();
    let ro_res = query(&ro, &req, &scope).unwrap();
    assert_eq!(ro_res["edges"].as_array().unwrap().len(), 5);
}

#[test]
fn unindexed_target_forces_partial_coverage() {
    let dir = TempDir::new().unwrap();
    let manifest_path = dir.path().join("missing.json");
    std::fs::write(
        &manifest_path,
        json!({
            "view": "broken",
            "targets": [{
                "repo": "demo/offers",
                "target": "ts",
                "commit": "a".repeat(40),
                "status": "unindexed",
                "reason": "compiler failed"
            }]
        })
        .to_string(),
    )
    .unwrap();
    let store = SQLiteStore::open_memory().unwrap();
    let summary = ingest(&store, &manifest_path, None).unwrap();
    assert_eq!(summary["unindexed"], json!(["demo/offers:ts"]));

    let scope = AuthorizedScope::unrestricted_local();
    let res = query(
        &store,
        &QueryRequest {
            view: "broken",
            op: Operation::Reverse,
            node: QUOTE,
            to: None,
            depth: 6,
            limit: 500,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(res["coverage"], "partial");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(80))]
    #[test]
    fn pin_mismatch_never_certifies_complete(pin_char in prop::sample::select(vec!['0','1','2','a','b','f'])) {
        let store = SQLiteStore::open_memory().unwrap();
        let bad_sha = std::iter::repeat_n(pin_char, 40).collect::<String>();
        let manifest = json!({
            "version": 1,
            "view": "fuzz-pin",
            "targets": [
                {
                    "repo": "demo/pricing",
                    "target": "ts",
                    "commit": "89ab61f4ee611432ab2762797dd8dc69f05f2858",
                    "status": "indexed",
                    "files": {},
                    "gaps": [],
                    "batch": "b1"
                },
                {
                    "repo": "demo/shop",
                    "target": "ts",
                    "commit": "ff69c348333c0c5494f68a39480fe596bd5918d6",
                    "status": "indexed",
                    "pins": {"demo/pricing": bad_sha},
                    "files": {},
                    "gaps": [],
                    "batch": "b2"
                }
            ]
        });
        let mut batches = std::collections::BTreeMap::new();
        batches.insert("b1".to_string(), linchpin::model::Batch::default());
        batches.insert("b2".to_string(), linchpin::model::Batch::default());
        store.publish("fuzz-pin", &manifest, &batches).unwrap();
        let scope = AuthorizedScope::unrestricted_local();
        let res = query(
            &store,
            &QueryRequest {
                view: "fuzz-pin",
                op: Operation::Reverse,
                node: "repo:demo/pricing",
                to: None,
                depth: 6,
                limit: 500,
                kinds: None,
            },
            &scope,
        )
        .unwrap();
        prop_assert_eq!(res["coverage"].as_str(), Some("partial"));
    }
}

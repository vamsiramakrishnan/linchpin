use linchpin::artifact_store::ArtifactStore;
use linchpin::auth::AuthorizedScope;
use linchpin::engine::{diff, query, QueryRequest};
use linchpin::ingestion::ingest;
use linchpin::model::{Batch, Edge, EpistemicCoverage, Operation};
use linchpin::primitives::{capsule, CapsuleOptions};
use linchpin::search::{run_refs, RefsRequest};
use linchpin::store::{SQLiteStore, Store};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const C1: &str = "6499ea8da0bfb4d16deceb49a3bbe5ad9c1b41bd";
const C0: &str = "1111111111111111111111111111111111111111";
const S1: &str = "9ff03ddd210c408fe5d4c8cb2f3514893c66598d";

const SYM_SHA: &str =
    "scip:scip-go gomod example.org/pricing 6499ea8da0bf `example.org/pricing`/Quote().";
const SYM_V1: &str = "scip:scip-go gomod example.org/pricing v1.0.0 `example.org/pricing`/Quote().";
const SYM_V2: &str = "scip:scip-go gomod example.org/pricing v2.0.0 `example.org/pricing`/Quote().";

fn def_edge(sym: &str, file: &str) -> Edge {
    Edge::new(
        sym,
        "defined_in",
        file,
        json!({
            "path": "price.go",
            "range": [2, 5, 2, 10],
            "language": "go",
            "position_encoding": 1,
            "roles": 1,
            "indexer": "scip-go",
            "version": "0.2.10",
        }),
    )
}

fn ref_edge(file: &str, sym: &str, line: i32) -> Edge {
    Edge::new(
        file,
        "references",
        sym,
        json!({
            "path": "checkout.go",
            "range": [line, 16, line, 21],
            "language": "go",
            "position_encoding": 1,
            "roles": 0,
            "indexer": "scip-go",
            "version": "0.2.10",
        }),
    )
}

fn publish_view(
    store: &SQLiteStore,
    view: &str,
    pricing_sym: &str,
    shop_refs: &[&str],
    shop_pin: &str,
) {
    let refs = shop_refs.iter().zip(5..);
    let refs = refs.map(|(sym, line)| ref_edge("file:example.org/shop//checkout.go", sym, line));
    publish_refs(store, view, pricing_sym, refs.collect(), shop_pin);
}

fn publish_refs(
    store: &SQLiteStore,
    view: &str,
    pricing_sym: &str,
    shop_refs: Vec<Edge>,
    shop_pin: &str,
) {
    let p_file = "file:example.org/pricing//price.go";
    let s_file = "file:example.org/shop//checkout.go";
    let p_batch = Batch {
        edges: vec![
            def_edge(pricing_sym, p_file),
            Edge::new(
                "repo:example.org/pricing",
                "includes",
                p_file,
                json!({"path": "price.go"}),
            ),
        ],
        gaps: vec![],
        ..Default::default()
    };
    let mut s_edges = vec![Edge::new(
        "repo:example.org/shop",
        "includes",
        s_file,
        json!({"path": "checkout.go"}),
    )];
    s_edges.extend(shop_refs);
    let s_batch = Batch {
        edges: s_edges,
        gaps: vec![],
        ..Default::default()
    };
    let manifest = json!({
        "version": 1,
        "view": view,
        "targets": [
            {
                "repo": "example.org/pricing",
                "target": "go",
                "commit": C1,
                "status": "indexed",
                "batch": format!("{view}-p"),
                "files": { p_file: "a".repeat(64) },
                "gaps": [],
            },
            {
                "repo": "example.org/shop",
                "target": "go",
                "commit": S1,
                "status": "indexed",
                "batch": format!("{view}-s"),
                "files": { s_file: "b".repeat(64) },
                "pins": { "example.org/pricing": shop_pin },
                "gaps": [],
            }
        ]
    });
    store
        .publish(
            view,
            &manifest,
            &BTreeMap::from([
                (format!("{view}-p"), p_batch),
                (format!("{view}-s"), s_batch),
            ]),
        )
        .unwrap();
}

#[test]
fn pr0_cross_version_refs_diff_rdeps_capsule_preserve_raw_symbols() {
    let store = SQLiteStore::open_memory().unwrap();
    publish_view(&store, "v1", SYM_SHA, &[SYM_V1], C1);
    let scope = AuthorizedScope::unrestricted_local();

    // 1. refs finds shop across mismatched version strings (git SHA vs v1.0.0)
    let refs = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example.org/pricing",
            file: "price.go",
            line: 3,
            column: 6,
            encoding: None,
            limit: 20,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(refs["coverage"], "indexed_scope", "refs={refs}");
    assert_eq!(refs["gaps"].as_array().unwrap().len(), 0, "refs={refs}");
    let results = refs["results"].as_array().unwrap();
    assert_eq!(results.len(), 1, "expected shop ref, got {refs}");
    assert_eq!(results[0]["repo"], "example.org/shop");
    assert_eq!(results[0]["file"], "checkout.go");
    // Raw versioned symbol preserved in output
    assert!(
        refs["symbol"].as_str() == Some(SYM_SHA)
            || refs["symbols"][0]["symbol"].as_str() == Some(SYM_SHA),
        "raw versioned symbol must be preserved: {refs}"
    );

    // 2. query --op rdeps finds shop
    let rdeps = query(
        &store,
        &QueryRequest {
            view: "v1",
            op: Operation::Rdeps,
            node: "repo:example.org/pricing",
            to: None,
            depth: 4,
            limit: 50,
            kinds: Some(&["repo_depends_on"]),
        },
        &scope,
    )
    .unwrap();
    assert_eq!(rdeps["coverage"], "indexed_scope", "rdeps={rdeps}");
    assert!(
        rdeps["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n == "repo:example.org/shop"),
        "expected shop in rdeps: {rdeps}"
    );
    let edges = rdeps["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1, "rdeps={rdeps}");
    assert_eq!(edges[0]["proof"]["symbol"], SYM_V1);

    // 3. diff finds shop when price.go changes
    let p_file = "file:example.org/pricing//price.go";
    let head_manifest = json!({
        "version": 1,
        "view": "v2",
        "targets": [
            {
                "repo": "example.org/pricing",
                "target": "go",
                "commit": C1,
                "status": "indexed",
                "batch": "v2-p",
                "files": { p_file: "c".repeat(64) },
                "gaps": [],
            },
            {
                "repo": "example.org/shop",
                "target": "go",
                "commit": S1,
                "status": "indexed",
                "batch": "v1-s",
                "files": { "file:example.org/shop//checkout.go": "b".repeat(64) },
                "pins": { "example.org/pricing": C1 },
                "gaps": [],
            }
        ]
    });
    store
        .publish(
            "v2",
            &head_manifest,
            &BTreeMap::from([(
                "v2-p".to_string(),
                Batch {
                    edges: vec![def_edge(SYM_SHA, p_file)],
                    gaps: vec![],
                    ..Default::default()
                },
            )]),
        )
        .unwrap();
    let d = diff(&store, "v1", "v2", "example.org/pricing", 4, 50, &scope).unwrap();
    assert!(
        d["impacted_repos"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "example.org/shop"),
        "expected shop in diff impacted_repos: {d}"
    );

    // 4. capsule includes shop caller
    let cap = capsule(
        &store,
        &CapsuleOptions {
            view: "v1",
            focus: SYM_SHA,
            radius_hops: 2,
            max_tokens: 4000,
            include: None,
            workspace_root: None,
            presubmit_policy: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(cap["coverage"], "indexed_scope", "cap={cap}");
    assert_eq!(
        cap["verified_callers"].as_array().unwrap().len(),
        1,
        "cap={cap}"
    );
    assert_eq!(cap["verified_callers"][0]["repo"], "example.org/shop");
}

#[test]
fn pr0_wrong_pin_stays_fail_closed() {
    let store = SQLiteStore::open_memory().unwrap();
    publish_view(&store, "v1", SYM_SHA, &[SYM_V1], C0);
    let scope = AuthorizedScope::unrestricted_local();

    let refs = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example.org/pricing",
            file: "price.go",
            line: 3,
            column: 6,
            encoding: None,
            limit: 20,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(refs["coverage"], EpistemicCoverage::Partial.as_str());
    let gaps = refs["gaps"].as_array().unwrap();
    assert!(
        gaps.iter()
            .any(|g| g["code"] == "PIN_MISMATCH" || g["code"] == "UNVERIFIED_BINDING"),
        "expected pin gap, got {gaps:?}"
    );
    assert_eq!(refs["results"].as_array().unwrap().len(), 0);
}

#[test]
fn pr0_multi_version_consumer_settled_by_version_string() {
    let store = SQLiteStore::open_memory().unwrap();
    // Consumer uses both v1.0.0 and v2.0.0; provider is indexed at v1.0.0.
    publish_view(&store, "v1", SYM_V1, &[SYM_V1, SYM_V2], C1);
    let scope = AuthorizedScope::unrestricted_local();

    let refs = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example.org/pricing",
            file: "price.go",
            line: 3,
            column: 6,
            encoding: None,
            limit: 20,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(refs["coverage"], "indexed_scope", "refs={refs}");
    assert_eq!(refs["gaps"].as_array().unwrap().len(), 0, "refs={refs}");
    let results = refs["results"].as_array().unwrap();
    assert_eq!(
        results.len(),
        1,
        "only the v1.0.0 ref should match, got {refs}"
    );
    assert_eq!(results[0]["line"], 6);
}

/// A fact file stores a reference with an unusual proof whole. Its version must still count.
#[test]
fn a_version_seen_only_in_an_unusual_reference_still_makes_the_package_ambiguous() {
    let store = SQLiteStore::open_memory().unwrap();
    let s_file = "file:example.org/shop//checkout.go";
    let mut unusual = ref_edge(s_file, SYM_V2, 6);
    unusual.proof["note"] = json!("kept");
    let refs = vec![ref_edge(s_file, SYM_V1, 5), unusual];
    publish_refs(&store, "v1", SYM_SHA, refs, C1);
    let request = RefsRequest {
        view: "v1",
        repo: "example.org/pricing",
        file: "price.go",
        line: 3,
        column: 6,
        encoding: None,
        limit: 20,
        cursor: None,
    };
    let refs = run_refs(&store, &request, &AuthorizedScope::unrestricted_local()).unwrap();
    assert_eq!(refs["coverage"], "partial", "refs={refs}");
    let mut gaps = refs["gaps"].as_array().unwrap().iter();
    assert!(
        gaps.any(|g| g["code"] == "AMBIGUOUS_VERSION"),
        "refs={refs}"
    );
}

#[test]
fn pr0_multi_version_consumer_ambiguous_emits_gap() {
    let store = SQLiteStore::open_memory().unwrap();
    // Consumer uses both v1.0.0 and v2.0.0; provider is indexed at git SHA matching neither.
    publish_view(&store, "v1", SYM_SHA, &[SYM_V1, SYM_V2], C1);
    let scope = AuthorizedScope::unrestricted_local();

    let refs = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example.org/pricing",
            file: "price.go",
            line: 3,
            column: 6,
            encoding: None,
            limit: 20,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(refs["coverage"], "partial", "refs={refs}");
    let gaps = refs["gaps"].as_array().unwrap();
    assert!(
        gaps.iter().any(|g| g["code"] == "AMBIGUOUS_VERSION"),
        "expected AMBIGUOUS_VERSION gap, got {refs}"
    );
    // Ensure provider repo name is NOT leaked into gap.detail for B5 safety
    for g in gaps {
        if g["code"] == "AMBIGUOUS_VERSION" {
            let detail = g["detail"].as_str().unwrap_or("");
            assert!(
                !detail.contains("example.org/pricing"),
                "gap.detail must not leak provider repo name: {detail}"
            );
        }
    }
}

#[test]
fn pr0_b5_zero_oracle_and_artifact_store_parity() {
    // Denied consumer must never leak via symbol_join_keys or AMBIGUOUS_VERSION.
    let store = SQLiteStore::open_memory().unwrap();
    publish_view(&store, "v1", SYM_SHA, &[SYM_V1, SYM_V2], C1);
    let scoped = AuthorizedScope::from_repos(std::collections::BTreeSet::from([
        "example.org/pricing".to_string(),
    ]));
    let refs_scoped = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example.org/pricing",
            file: "price.go",
            line: 3,
            column: 6,
            encoding: None,
            limit: 20,
            cursor: None,
        },
        &scoped,
    )
    .unwrap();
    assert_eq!(refs_scoped["coverage"], "indexed_scope", "{refs_scoped}");
    assert_eq!(refs_scoped["results"].as_array().unwrap().len(), 0);
    assert_eq!(refs_scoped["gaps"].as_array().unwrap().len(), 0);

    // ArtifactStore parity using real examples/go fixtures (and verified cross-version match)
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = TempDir::new().unwrap();
    let manifest_path = dir.path().join("manifest.json");
    let raw_manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("examples/go/manifest.json")).unwrap()).unwrap();
    // Copy scip files into tempdir for clean isolation
    fs::create_dir_all(dir.path().join("pricing")).unwrap();
    fs::create_dir_all(dir.path().join("shop")).unwrap();
    fs::copy(
        root.join("examples/go/pricing/index.scip"),
        dir.path().join("pricing/index.scip"),
    )
    .unwrap();
    fs::copy(
        root.join("examples/go/pricing/price.go"),
        dir.path().join("pricing/price.go"),
    )
    .unwrap();
    fs::copy(
        root.join("examples/go/shop/index.scip"),
        dir.path().join("shop/index.scip"),
    )
    .unwrap();
    fs::copy(
        root.join("examples/go/shop/checkout.go"),
        dir.path().join("shop/checkout.go"),
    )
    .unwrap();
    fs::write(&manifest_path, serde_json::to_vec(&raw_manifest).unwrap()).unwrap();

    let art = ArtifactStore::open(&manifest_path).unwrap();
    let sql = SQLiteStore::open_memory().unwrap();
    ingest(&sql, &manifest_path, None).unwrap();
    let scope = AuthorizedScope::unrestricted_local();
    let req = RefsRequest {
        view: "go-demo",
        repo: "example.org/pricing",
        file: "price.go",
        line: 3,
        column: 6,
        encoding: None,
        limit: 20,
        cursor: None,
    };
    assert_eq!(
        run_refs(&art, &req, &scope).unwrap()["results"],
        run_refs(&sql, &req, &scope).unwrap()["results"]
    );
}

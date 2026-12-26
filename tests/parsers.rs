use linchpin::model::validate_edge_signature;
use linchpin::runtime::read_runtime;
use linchpin::scip::{documents, read_scip, utf16_to_utf8_offset};
use linchpin::supply::{read_supply, require_purl};
use serde_json::json;
use std::path::Path;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn scip_documents_lists_pricing_index_ts() {
    let pricing_scip = root().join("examples/pricing/index.scip");
    let docs = documents(&pricing_scip).unwrap();
    assert_eq!(docs, vec!["index.ts"]);
}

#[test]
fn parses_ts_pricing_scip_definitions_and_signatures() {
    let pricing_scip = root().join("examples/pricing/index.scip");
    let p_batch = read_scip(&pricing_scip, "demo/pricing").unwrap();
    assert!(p_batch.gaps.is_empty(), "gaps: {:?}", p_batch.gaps);
    assert!(p_batch
        .edges
        .iter()
        .any(|e| e.kind == "defined_in" && e.src.contains("quote().")));
    for edge in &p_batch.edges {
        validate_edge_signature(edge).unwrap();
    }
}

#[test]
fn parses_ts_shop_scip_references_excluding_decoy() {
    let shop_scip = root().join("examples/shop/index.scip");
    let s_batch = read_scip(&shop_scip, "demo/shop").unwrap();
    assert!(s_batch.gaps.is_empty(), "gaps: {:?}", s_batch.gaps);
    let quote_refs: Vec<_> = s_batch
        .edges
        .iter()
        .filter(|e| {
            e.kind == "references" && e.dst.contains("@demo/pricing 1.0.0 `index.ts`/quote().")
        })
        .collect();
    assert_eq!(quote_refs.len(), 5);
    assert!(quote_refs.iter().all(|e| !e.src.ends_with("decoy.ts")));
}

#[test]
fn parses_go_pricing_scip_without_gaps() {
    let go_pricing = read_scip(
        &root().join("examples/go/pricing/index.scip"),
        "example.org/pricing",
    )
    .unwrap();
    assert!(go_pricing.gaps.is_empty(), "{:?}", go_pricing.gaps);
}

#[test]
fn parses_go_shop_scip_without_gaps() {
    let go_shop = read_scip(
        &root().join("examples/go/shop/index.scip"),
        "example.org/shop",
    )
    .unwrap();
    assert!(go_shop.gaps.is_empty(), "{:?}", go_shop.gaps);
}

#[test]
fn utf16_surrogate_and_crlf_conversion() {
    let line = "😀 price(100)\r\n".as_bytes();
    assert_eq!(utf16_to_utf8_offset(line, 0).unwrap(), 0);
    assert!(
        utf16_to_utf8_offset(line, 1).is_err(),
        "mid-surrogate must fail"
    );
    assert_eq!(utf16_to_utf8_offset(line, 2).unwrap(), 4);
    assert_eq!(utf16_to_utf8_offset(line, 3).unwrap(), 5);
    assert!(utf16_to_utf8_offset(line, 99).is_err());
}

#[test]
fn parses_supply_fixtures_and_validates_edge_signatures() {
    let cfg = json!({
        "npm": "npm-tree.json",
        "sbom": ["demo.spdx.json", "demo.cdx.json"],
        "guac": "guac.json",
        "osv": "osv.json",
    });
    let batch = read_supply(&cfg, &root().join("examples/supply")).unwrap();
    assert!(batch
        .edges
        .iter()
        .any(|e| e.kind == "affected_by" && e.dst == "advisory:OSV-TEST-1"));
    assert!(batch.edges.iter().any(|e| e.kind == "contains_package"));
    assert!(batch.edges.iter().any(|e| e.kind == "depends_on"));
    for edge in &batch.edges {
        validate_edge_signature(edge).unwrap();
    }
}

#[test]
fn parses_bazel_build_xml_fixture() {
    let bazel = json!({
        "bazel": "bazel/build.xml",
        "workspace": "demo",
    });
    let b_batch = read_supply(&bazel, &root().join("examples/supply")).unwrap();
    assert!(b_batch.edges.iter().any(|e| e.kind == "build_depends_on"));
}

#[test]
fn require_purl_rejects_unpinned_versions() {
    assert!(require_purl(Some("pkg:npm/foo@latest"), None).is_err());
    assert!(require_purl(Some("pkg:npm/foo@^1.0.0"), None).is_err());
    assert!(require_purl(Some("pkg:npm/foo"), None).is_err());
}

#[test]
fn parses_real_runtime_contracts_and_otlp_traces() {
    let cfg = json!({
        "catalog": "catalog.json",
        "traces": ["traces.json"],
    });
    let batch = read_runtime(&cfg, &root().join("examples/runtime")).unwrap();
    let rpcs = batch
        .edges
        .iter()
        .filter(|e| e.kind == "observed_rpc")
        .count();
    let events = batch
        .edges
        .iter()
        .filter(|e| e.kind == "observed_event")
        .count();
    let uses = batch
        .edges
        .iter()
        .filter(|e| e.kind == "observed_use")
        .count();
    assert_eq!(
        rpcs, 2,
        "expected 2 RPC observations, edges={:?}",
        batch.edges
    );
    assert_eq!(events, 1, "expected 1 Kafka event observation");
    assert_eq!(uses, 3, "expected 3 contract-bound observed_use edges");
    for edge in &batch.edges {
        validate_edge_signature(edge).unwrap();
    }
}

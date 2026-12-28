//! Targeted contract tests killing all 27 killable surviving mutants in `src/store.rs` (Phase 3D-1).
//! Note: 10 remaining mutants are mathematically equivalent under the bundled crate:
//! `65:9` (empty `Vec`), `82:28` (`model::part` encodes `/` and `\`),
//! `177:19` (`libsqlite3-sys` compiles with `-DSQLITE_USE_URI`, and clearing `SQLITE_OPEN_NO_MUTEX`
//! leaves `FULLMUTEX` behind `!Sync` pooled connections), `182:47` (disjoint `RDWR | CREATE == ^`),
//! and `525:33/53/75`, `735:33/53/75` (empty short-circuits mirroring empty lookups).

use linchpin::artifact_store::ArtifactStore;
use linchpin::ingestion::ingest;
use linchpin::model::{Batch, Edge, LinchpinError, Result};
use linchpin::store::{PointerInfo, SQLiteStore, Store};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use tempfile::TempDir;

const SHA_A: &str = "1111111111111111111111111111111111111111";

struct StubStore;

impl Store for StubStore {
    fn publish(&self, _: &str, _: &Value, _: &BTreeMap<String, Batch>) -> Result<()> {
        Ok(())
    }
    fn view(&self, _: &str) -> Result<Value> {
        Ok(json!({}))
    }
    fn repos(&self) -> Result<linchpin::repos::RepoDirectory> {
        Ok(linchpin::repos::RepoDirectory::default())
    }
    fn list_views(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    fn resolve_view_name(&self, name: &str) -> Result<String> {
        Ok(name.to_string())
    }
    fn set_pointer(&self, alias: &str, view: &str, _: Option<&str>) -> Result<PointerInfo> {
        Ok(PointerInfo {
            alias: alias.to_string(),
            old_view: None,
            view: view.to_string(),
            updated_at: String::new(),
        })
    }
    fn get_pointer(&self, alias: &str) -> Result<PointerInfo> {
        Err(LinchpinError::NotFound(alias.to_string()))
    }
    fn rollback_pointer(&self, alias: &str, _: Option<&str>) -> Result<PointerInfo> {
        Err(LinchpinError::NotFound(alias.to_string()))
    }
    fn lookup(
        &self,
        _: &[String],
        _: &[String],
        _: bool,
        _: Option<&[&str]>,
        _: usize,
    ) -> Result<Vec<(String, Edge)>> {
        Ok(Vec::new())
    }
}

#[test]
fn store_trait_default_methods_contract() {
    let stub = StubStore;
    assert_eq!(
        stub.candidate_ref_batches(&["b1".to_string()], "sym")
            .unwrap(),
        vec!["b1".to_string()]
    );
    assert!(stub.extra_gaps().is_empty());
    assert!(stub.execution_stats().is_none());
}

#[test]
fn roaring_candidate_ref_batches_distinguishes_distinct_symbols() {
    let store = SQLiteStore::open_memory().unwrap();
    let manifest = json!({
        "version": 1,
        "view": "v1",
        "targets": [
            {"repo": "demo/a", "target": "t", "status": "indexed", "batch": "b1", "commit": SHA_A, "files": {}, "gaps": []},
            {"repo": "demo/b", "target": "t", "status": "indexed", "batch": "b2", "commit": SHA_A, "files": {}, "gaps": []}
        ]
    });
    let b1 = Batch {
        edges: vec![Edge::new(
            "file:demo/a//a.ts",
            "references",
            "scip:sym_a",
            json!({}),
        )],
        gaps: Vec::new(),
        ..Default::default()
    };
    let b2 = Batch {
        edges: vec![Edge::new(
            "file:demo/b//b.ts",
            "references",
            "scip:sym_b",
            json!({}),
        )],
        gaps: Vec::new(),
        ..Default::default()
    };
    store
        .publish(
            "v1",
            &manifest,
            &BTreeMap::from([("b1".to_string(), b1), ("b2".to_string(), b2)]),
        )
        .unwrap();

    let sel = vec!["b1".to_string(), "b2".to_string()];
    assert_eq!(
        store.candidate_ref_batches(&sel, "scip:sym_a").unwrap(),
        vec!["b1".to_string()]
    );
    assert_eq!(
        store.candidate_ref_batches(&sel, "scip:sym_b").unwrap(),
        vec!["b2".to_string()]
    );
}

#[test]
fn validate_alias_rejects_slashes_backslashes_and_encoded_chars_with_alias_error() {
    let store = SQLiteStore::open_memory().unwrap();
    store
        .publish("v1", &json!({"targets": []}), &BTreeMap::new())
        .unwrap();
    for bad in ["a/b", "a\\b", "a b"] {
        let err = store.set_pointer(bad, "v1", None).unwrap_err();
        assert!(
            matches!(err, LinchpinError::Usage(ref msg) if msg.contains("invalid pointer alias")),
            "expected invalid pointer alias for {bad:?}, got {err:?}"
        );
    }
}

#[test]
fn sqlite_store_open_enforces_uri_and_readonly_mode_flags() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("ro.sqlite");
    let writer = SQLiteStore::open(db.to_str().unwrap()).unwrap();
    ingest(
        &writer,
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/demo.json"),
        None,
    )
    .unwrap();
    drop(writer);

    let ro = SQLiteStore::open(&format!("file:{}?mode=ro", db.display())).unwrap();
    assert!(ro.view("demo").is_ok());
    assert!(ro
        .publish("v2", &json!({"targets": []}), &BTreeMap::new())
        .is_err());

    let db2 = dir.path().join("shared.sqlite");
    let shared = SQLiteStore::open(&format!("file:{}?cache=shared", db2.display())).unwrap();
    shared
        .publish("v1", &json!({"targets": []}), &BTreeMap::new())
        .unwrap();
    assert!(db2.exists(), "URI ?cache=shared must open real path");
    assert!(
        !dir.path().join("shared.sqlite?cache=shared").exists(),
        "URI query must not leak into filename"
    );

    let db3 = dir.path().join("rwc.sqlite");
    let rwc = SQLiteStore::open(&format!("file:{}?mode=rwc", db3.display())).unwrap();
    rwc.publish("v1", &json!({"targets": []}), &BTreeMap::new())
        .unwrap();
    assert!(db3.exists(), "URI ?mode=rwc must open real path");
}

#[test]
fn a_database_from_an_older_version_is_refused_not_misread() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("legacy.sqlite");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(
        "CREATE TABLE batches(id TEXT PRIMARY KEY);
         CREATE TABLE facts(
             batch TEXT REFERENCES batches(id), src TEXT, kind TEXT, dst TEXT, proof TEXT,
             PRIMARY KEY (src, kind, dst, proof, batch)
         ) WITHOUT ROWID;
         CREATE TABLE views(name TEXT PRIMARY KEY, body TEXT NOT NULL);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO views(name, body) VALUES ('v1', '{\"targets\":[]}')",
        [],
    )
    .unwrap();
    drop(conn);

    let before = std::fs::read(&db).unwrap();

    for uri in [
        format!("file:{}?mode=ro", db.display()),
        db.display().to_string(),
    ] {
        let Err(LinchpinError::Usage(why)) = SQLiteStore::open(&uri) else {
            panic!("{uri} was opened");
        };
        assert!(why.contains("ingest your manifests again"), "{why}");
    }
    let tables: i64 = Connection::open(&db)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(tables, 3, "the refused database gained tables");
    assert_eq!(std::fs::read(&db).unwrap().len(), before.len());
}

#[test]
fn publish_does_not_mutate_facts_of_existing_immutable_batch() {
    let store = SQLiteStore::open_memory().unwrap();
    let e1 = Edge::new(
        "pkg:npm/a@1.0.0",
        "depends_on",
        "pkg:npm/b@1.0.0",
        json!({}),
    );
    let e2 = Edge::new(
        "pkg:npm/x@1.0.0",
        "depends_on",
        "pkg:npm/y@1.0.0",
        json!({}),
    );
    let m1 = json!({
        "targets": [{"repo": "@supply", "target": "s", "status": "evidence", "batch": "b1", "files": {}, "gaps": []}]
    });
    store
        .publish(
            "v1",
            &m1,
            &BTreeMap::from([(
                "b1".to_string(),
                Batch {
                    edges: vec![e1.clone()],
                    gaps: Vec::new(),
                    ..Default::default()
                },
            )]),
        )
        .unwrap();
    store
        .publish(
            "v2",
            &m1,
            &BTreeMap::from([(
                "b1".to_string(),
                Batch {
                    edges: vec![e1, e2],
                    gaps: Vec::new(),
                    ..Default::default()
                },
            )]),
        )
        .unwrap();
    assert!(store
        .lookup(
            &["b1".to_string()],
            &["pkg:npm/x@1.0.0".to_string()],
            false,
            None,
            10
        )
        .unwrap()
        .is_empty());
}

#[test]
fn artifact_store_reads_supply_runtime_layers_filters_prefixes_and_reports_extra_gaps() {
    let store =
        ArtifactStore::open(&Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/demo.json"))
            .unwrap();
    assert!(matches!(
        store.publish("x", &json!({}), &BTreeMap::new()),
        Err(LinchpinError::Usage(_))
    ));
    assert_eq!(store.list_views().unwrap(), vec!["demo".to_string()]);
    assert_eq!(store.resolve_view_name("demo").unwrap(), "demo");
    assert!(matches!(
        store.resolve_view_name("nope"),
        Err(LinchpinError::NotFound(_))
    ));

    let view = store.view("demo").unwrap();
    let all_bids: Vec<String> = view["targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["batch"].as_str().map(String::from))
        .collect();

    // Lookup with only a file: node must not materialize @supply or @runtime layers.
    let _ = store
        .lookup(
            &all_bids,
            &["file:demo/shop//checkout.ts".to_string()],
            false,
            None,
            10,
        )
        .unwrap();
    let decoded = store.execution_stats().unwrap().decoded_targets;
    assert!(
        !decoded
            .iter()
            .any(|t| t == &["@supply", "supply"] || t == &["@runtime", "runtime"]),
        "decoded non-static layers on file: lookup: {decoded:?}"
    );

    let targets = view["targets"].as_array().unwrap();
    let supply_bid = targets
        .iter()
        .find(|t| t["repo"] == "@supply")
        .and_then(|t| t["batch"].as_str())
        .unwrap()
        .to_string();
    let runtime_bid = targets
        .iter()
        .find(|t| t["repo"] == "@runtime")
        .and_then(|t| t["batch"].as_str())
        .unwrap()
        .to_string();

    // Lookup pkg: node materializes @supply and returns @supply edges.
    let supply_edges = store
        .lookup(
            &all_bids,
            &["pkg:npm/%40demo/pricing@1.0.0".to_string()],
            true,
            None,
            10,
        )
        .unwrap();
    assert!(
        supply_edges.iter().any(|(bid, _)| bid == &supply_bid),
        "expected @supply edges, got {supply_edges:?}"
    );
    let decoded = store.execution_stats().unwrap().decoded_targets;
    assert!(
        decoded
            .iter()
            .any(|t| t[0] == "@supply" && t[1] == "supply"),
        "expected @supply layer to decode on pkg: lookup: {decoded:?}"
    );

    // Lookup service: node materializes @runtime and returns @runtime edges.
    let rt_edges = store
        .lookup(
            &all_bids,
            &["service:demo/store/shop".to_string()],
            false,
            None,
            10,
        )
        .unwrap();
    assert!(
        rt_edges.iter().any(|(bid, _)| bid == &runtime_bid),
        "expected @runtime edges, got {rt_edges:?}"
    );
    let decoded = store.execution_stats().unwrap().decoded_targets;
    assert!(
        decoded
            .iter()
            .any(|t| t[0] == "@runtime" && t[1] == "runtime"),
        "expected @runtime layer to decode on service: lookup: {decoded:?}"
    );

    // Manifest with null supply/runtime must not synthesize @supply/@runtime rows.
    let dir = TempDir::new().unwrap();
    let null_manifest = dir.path().join("null.json");
    std::fs::write(
        &null_manifest,
        json!({"view": "empty", "targets": [], "supply": Value::Null, "runtime": Value::Null})
            .to_string(),
    )
    .unwrap();
    let null_store = ArtifactStore::open(&null_manifest).unwrap();
    assert_eq!(null_store.view("empty").unwrap()["targets"], json!([]));

    // Supply npm fixture with non-exact version surfaces via ArtifactStore::extra_gaps().
    std::fs::write(
        dir.path().join("npm.json"),
        json!({
            "name": "app",
            "version": "1.0.0",
            "dependencies": {
                "bad": {"name": "bad", "version": "^1.0.0"}
            }
        })
        .to_string(),
    )
    .unwrap();
    let gap_manifest = dir.path().join("gap.json");
    std::fs::write(
        &gap_manifest,
        json!({"view": "gappy", "targets": [], "supply": {"npm": "npm.json"}}).to_string(),
    )
    .unwrap();
    let gap_store = ArtifactStore::open(&gap_manifest).unwrap();
    let sbom_bid = gap_store.view("gappy").unwrap()["targets"][0]["batch"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = gap_store
        .lookup(
            &[sbom_bid],
            &["pkg:npm/app@1.0.0".to_string()],
            false,
            None,
            10,
        )
        .unwrap();
    assert!(
        !gap_store.extra_gaps().is_empty(),
        "expected unresolved_package gap from ArtifactStore::extra_gaps()"
    );
}

//! PR 11: `.lpf` v1 fact files return the same rows as SQLite and are named by their content.
//!
//! `LINCHPIN_FACTS_MANIFEST` points the parity test at another manifest, such as a real repo's.

use linchpin::facts::{Directory, FactFile, FactSource, Section, FOOTER_LEN};
use linchpin::ingestion::ingest;
use linchpin::model::{
    canonical, file_id, sha256_hex, symbol_join_key, Batch, Edge, Result, SymbolMeta,
};
use linchpin::store::{PointerInfo, SQLiteStore, Store};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

type Published = (Value, BTreeMap<String, Batch>);

/// A SQLite store that also keeps what was published to it.
struct Capture {
    inner: SQLiteStore,
    seen: Mutex<Published>,
}

impl Store for Capture {
    fn publish(&self, name: &str, m: &Value, batches: &BTreeMap<String, Batch>) -> Result<()> {
        *self.seen.lock().unwrap() = (m.clone(), batches.clone());
        self.inner.publish(name, m, batches)
    }
    fn view(&self, name: &str) -> Result<Value> {
        self.inner.view(name)
    }
    fn repos(&self) -> Result<linchpin::repos::RepoDirectory> {
        self.inner.repos()
    }
    fn list_views(&self) -> Result<Vec<String>> {
        self.inner.list_views()
    }
    fn resolve_view_name(&self, name: &str) -> Result<String> {
        self.inner.resolve_view_name(name)
    }
    fn set_pointer(&self, a: &str, v: &str, e: Option<&str>) -> Result<PointerInfo> {
        self.inner.set_pointer(a, v, e)
    }
    fn get_pointer(&self, a: &str) -> Result<PointerInfo> {
        self.inner.get_pointer(a)
    }
    fn rollback_pointer(&self, a: &str, v: Option<&str>) -> Result<PointerInfo> {
        self.inner.rollback_pointer(a, v)
    }
    fn lookup(
        &self,
        batches: &[String],
        nodes: &[String],
        reverse: bool,
        kinds: Option<&[&str]>,
        limit: usize,
    ) -> Result<Vec<(String, Edge)>> {
        self.inner.lookup(batches, nodes, reverse, kinds, limit)
    }
}

fn capture(manifest: &Path) -> (SQLiteStore, Published) {
    let store = Capture {
        inner: SQLiteStore::open_memory().unwrap(),
        seen: Mutex::default(),
    };
    ingest(&store, manifest, None).unwrap();
    (store.inner, store.seen.into_inner().unwrap())
}

/// Rows of indexed targets, which are the ones that get a fact file.
fn indexed_rows((manifest, batches): &Published) -> Vec<(&Value, &Batch)> {
    manifest["targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["status"] == "indexed")
        .map(|row| (row, &batches[row["batch"].as_str().unwrap()]))
        .collect()
}

fn round_trip(row: &Value, batch: &Batch) -> FactFile {
    let built = FactFile::build(&FactSource::from_row(row, batch).unwrap()).unwrap();
    let encoded = built.encode().unwrap();
    let decoded = FactFile::decode(&encoded.bytes, &encoded.sha256).unwrap();
    assert_eq!(built, decoded);
    assert_eq!(
        FactFile::verify(&encoded.bytes, &encoded.sha256).unwrap(),
        built
    );
    decoded
}

fn sorted(edges: impl IntoIterator<Item = Edge>) -> Vec<String> {
    let mut out: Vec<String> = edges.into_iter().map(|e| canonical(&e)).collect();
    out.sort();
    out
}

fn assert_same_rows_as_sqlite(manifest: &Path) -> usize {
    let (sqlite, published) = capture(manifest);
    let mut checked = 0;
    for (row, batch) in indexed_rows(&published) {
        let bid = [row["batch"].as_str().unwrap().to_string()];
        let facts = round_trip(row, batch);
        assert_eq!(sorted(facts.edges().unwrap()), sorted(batch.edges.clone()));

        let nodes: BTreeSet<&str> = batch
            .edges
            .iter()
            .flat_map(|e| [e.src.as_str(), e.dst.as_str()])
            .chain(batch.symbol_meta.iter().map(|m| m.symbol.as_str()))
            .collect();
        for node in nodes {
            for reverse in [false, true] {
                let rows = sqlite
                    .lookup(&bid, &[node.to_string()], reverse, None, 1 << 30)
                    .unwrap();
                assert_eq!(
                    sorted(facts.lookup(node, reverse).unwrap()),
                    sorted(rows.into_iter().map(|(_, e)| e)),
                    "{node} reverse={reverse}"
                );
                checked += 1;
            }
        }

        for m in &batch.symbol_meta {
            let row = sqlite
                .symbol_meta_by_join_keys(&bid, std::slice::from_ref(&m.join_key))
                .unwrap();
            assert_eq!(
                facts.symbol_meta(&m.symbol).unwrap().as_ref(),
                row.first().map(|(_, m)| m)
            );
        }
        assert_eq!(facts.symbol_metas().unwrap().len(), batch.symbol_meta.len());
        let methods: BTreeSet<&str> = batch
            .symbol_meta
            .iter()
            .map(|m| m.method_name.as_str())
            .filter(|n| !n.is_empty())
            .collect();
        for name in methods {
            let by_key = |m: &SymbolMeta| m.join_key.clone();
            let ours = facts.symbol_metas_by_method(name).unwrap();
            let ours: BTreeSet<String> = ours.iter().map(by_key).collect();
            let rows = sqlite
                .symbol_meta_by_method_names(&bid, &[name.to_string()])
                .unwrap();
            assert_eq!(ours, rows.iter().map(|(_, m)| by_key(m)).collect());
        }
        assert_eq!(
            *facts.package_versions(),
            sqlite.batch_package_versions(&bid[0]).unwrap()
        );
        let skipped = sqlite.skipped_files_for_batches(&bid).unwrap();
        assert!(facts
            .skipped_files()
            .iter()
            .eq(skipped.iter().map(|(_, f)| f)));
    }
    checked
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn fact_files_return_the_same_rows_as_sqlite() {
    let manifests = match std::env::var("LINCHPIN_FACTS_MANIFEST") {
        Ok(path) => vec![PathBuf::from(path)],
        Err(_) => vec![
            root().join("examples/demo.json"),
            root().join("examples/head.json"),
        ],
    };
    for manifest in manifests {
        assert!(assert_same_rows_as_sqlite(&manifest) > 0, "{manifest:?}");
    }
}

/// A batch holding every kind of row, including edges the compact columns cannot express.
fn mixed_batch() -> (Value, Batch) {
    let sym = |v: &str, d: &str| format!("scip:t npm pkg {v} {d}");
    let occ = |path: &str, line: i32, roles: i32, language: &str| {
        json!({
            "path": path, "range": [line, 4, line, 9], "language": language,
            "position_encoding": 2, "roles": roles, "indexer": "t", "version": "1",
        })
    };
    let (iface, class, method) = (
        sym("1.0", "`a.ts`/I#"),
        sym("1.0", "`a.ts`/C#"),
        sym("1.0", "`a.ts`/C#run()."),
    );
    let link = |source: &str| json!({"source": source, "is_reference": true, "indexer": "t", "version": "1"});
    let mut odd_version = occ("b.ts", 7, 0, "TypeScript");
    odd_version["version"] = json!("2");
    let mut odd_indexer = occ("b.ts", 10, 0, "TypeScript");
    odd_indexer["indexer"] = json!("u");
    let mut short_range = occ("b.ts", 11, 0, "TypeScript");
    short_range["range"] = json!([11, 4, 9]);
    let link_with = |field: &str, value: Value| {
        let mut l = link("scip");
        l[field] = value;
        l
    };
    let iface_method = sym("1.0", "`a.ts`/I#run().");
    let mut extra_field = occ("b.ts", 8, 0, "TypeScript");
    extra_field["note"] = json!("kept");
    let edges = vec![
        Edge::new(
            &class,
            "defined_in",
            "file:o/r//a.ts",
            occ("a.ts", 1, 1, "TypeScript"),
        ),
        Edge::new(
            &method,
            "defined_in",
            "file:o/r//a.ts",
            occ("a.ts", 2, 1, "TypeScript"),
        ),
        Edge::new(
            "file:o/r//b.ts",
            "references",
            &class,
            occ("b.ts", 3, 8, "TypeScript"),
        ),
        // Another version of the same symbol: `lookup` must return both.
        Edge::new(
            "file:o/r//b.ts",
            "references",
            sym("2.0", "`a.ts`/C#"),
            occ("b.ts", 4, 0, "TypeScript"),
        ),
        // A forward definition counts as a reference.
        Edge::new(
            "file:o/r//b.ts",
            "references",
            &class,
            occ("b.ts", 5, 0x41, "TypeScript"),
        ),
        Edge::new(
            "file:o/r//b.ts",
            "references",
            &class,
            occ("b.ts", 6, 0, "Vue"),
        ),
        Edge::new("file:o/r//b.ts", "references", &class, odd_version),
        Edge::new("file:o/r//b.ts", "references", &class, extra_field),
        Edge::new("file:o/r//b.ts", "references", &class, odd_indexer),
        Edge::new("file:o/r//b.ts", "references", &class, short_range),
        // Proof and edge disagree about the file.
        Edge::new(
            "file:o/r//a.ts",
            "references",
            &class,
            occ("b.ts", 9, 0, "TypeScript"),
        ),
        Edge::new(&class, "implements", &iface, link("scip")),
        Edge::new(&class, "implements", &iface, link("ts-extends")),
        Edge::new(&class, "implements", &iface, link("future-source")),
        Edge::new(&method, "implements", &iface_method, link("scip")),
        Edge::new(
            &class,
            "implements",
            &iface,
            link_with("indexer", json!("u")),
        ),
        Edge::new(
            &class,
            "implements",
            &iface,
            link_with("version", json!("2")),
        ),
        Edge::new(
            &class,
            "implements",
            &iface,
            link_with("note", json!("kept")),
        ),
        // Only one end is a SCIP symbol.
        Edge::new("pkg:npm/other", "implements", &iface, link("scip")),
        // The proof names another file, then another repo is the source.
        Edge::new(
            "repo:o/r",
            "includes",
            "file:o/r//a.ts",
            json!({"path": "b.ts"}),
        ),
        Edge::new(
            "repo:o/other",
            "includes",
            "file:o/r//a.ts",
            json!({"path": "a.ts"}),
        ),
        Edge::new(
            "repo:o/r",
            "includes",
            "file:o/r//a.ts",
            json!({"path": "a.ts"}),
        ),
        Edge::new(
            "repo:o/r",
            "includes",
            "file:o/r//b.ts",
            json!({"path": "b.ts"}),
        ),
        Edge::new(
            "pkg:npm/pkg@1.0",
            "built_from",
            "repo:o/r",
            json!({"source": "build"}),
        ),
    ];
    let meta = |symbol: &str, method_name: &str, def_file: &str| SymbolMeta {
        symbol: symbol.to_string(),
        join_key: linchpin::model::symbol_join_key(symbol),
        kind: -3,
        signature: "sig".into(),
        method_name: method_name.into(),
        embedded_types: vec!["x".into(), "y".into()],
        def_file: def_file.into(),
        sig_truncated: true,
        ..Default::default()
    };
    let batch = Batch {
        edges,
        symbol_meta: vec![meta(&class, "", "file:o/r//a.ts"), meta(&method, "run", "")],
        ..Default::default()
    };
    let row = json!({
        "repo": "o/r", "target": "ts", "commit": "a".repeat(40), "artifact": "b".repeat(64),
        "files": {"file:o/r//a.ts": "c".repeat(64), "file:o/r//b.ts": "d".repeat(64)},
    });
    (row, batch)
}

#[test]
fn edges_the_columns_cannot_express_are_kept_verbatim() {
    let (row, batch) = mixed_batch();
    let facts = round_trip(&row, &batch);
    assert_eq!(sorted(facts.edges().unwrap()), sorted(batch.edges.clone()));

    let store = SQLiteStore::open_memory().unwrap();
    let batches = BTreeMap::from([("b".to_string(), batch.clone())]);
    store
        .publish("v", &json!({"targets": []}), &batches)
        .unwrap();
    for e in &batch.edges {
        for (node, reverse) in [
            (&e.src, false),
            (&e.dst, true),
            (&e.src, true),
            (&e.dst, false),
        ] {
            let rows = store
                .lookup(
                    &["b".into()],
                    std::slice::from_ref(node),
                    reverse,
                    None,
                    1000,
                )
                .unwrap();
            assert_eq!(
                sorted(facts.lookup(node, reverse).unwrap()),
                sorted(rows.into_iter().map(|(_, e)| e)),
                "{node} reverse={reverse}"
            );
        }
    }
}

#[test]
fn accessors_return_what_was_stored() {
    let (row, mut batch) = mixed_batch();
    let names = ["alpha", "run", "run", "zed", ""];
    let named = |i: usize| format!("scip:t npm pkg 1.0 `a.ts`/M{i}#");
    batch.symbol_meta = (0..names.len())
        .map(|i| SymbolMeta {
            symbol: named(i),
            join_key: linchpin::model::symbol_join_key(&named(i)),
            method_name: names[i].into(),
            ..Default::default()
        })
        .collect();
    batch.skipped_files = vec![linchpin::model::SkippedFileRecord {
        path: "win.ts".into(),
        ..Default::default()
    }];
    let facts = round_trip(&row, &batch);
    let by_method = |name: &str| -> Vec<String> {
        facts
            .symbol_metas_by_method(name)
            .unwrap()
            .iter()
            .map(|s| s.symbol.clone())
            .collect()
    };
    assert_eq!(by_method("alpha"), [named(0)]);
    assert_eq!(by_method("run"), [named(1), named(2)]);
    assert_eq!(by_method("zed"), [named(3)]);
    for missing in ["", "aaa", "ruin", "zzz"] {
        assert!(by_method(missing).is_empty(), "{missing:?}");
    }

    assert_eq!(facts.skipped_files(), batch.skipped_files);
    assert_eq!(facts.metadata().repo_key, "o/r");
    assert_eq!(facts.metadata().target, "ts");
    let mut want: std::collections::BTreeSet<&str> = (batch.edges.iter())
        .flat_map(|e| [e.src.as_str(), e.dst.as_str()])
        .filter(|s| s.starts_with("scip:"))
        .collect();
    want.extend(batch.symbol_meta.iter().map(|s| s.symbol.as_str()));
    let got: std::collections::BTreeSet<&str> = facts.symbols().collect();
    assert_eq!(got, want);
    assert_eq!(facts.symbols().len(), want.len());
}

#[test]
fn equal_facts_in_any_order_give_the_same_file() {
    let (row, batch) = mixed_batch();
    let encode = |b: &Batch| {
        FactFile::build(&FactSource::from_row(&row, b).unwrap())
            .unwrap()
            .encode()
            .unwrap()
    };
    let want = encode(&batch);
    assert_eq!(want.sha256, sha256_hex(&want.bytes));
    for shift in 1..batch.edges.len() {
        let mut other = batch.clone();
        other.edges.rotate_left(shift);
        other.edges.push(batch.edges[shift].clone());
        other.symbol_meta.reverse();
        assert_eq!(encode(&other), want, "rotated by {shift}");
    }
}

#[test]
fn building_refuses_facts_it_would_have_to_drop() {
    let (row, batch) = mixed_batch();
    let refuses = |b: &Batch| FactFile::build(&FactSource::from_row(&row, b).unwrap()).is_err();
    let mut twice = batch.clone();
    twice.symbol_meta.push(batch.symbol_meta[0].clone());
    assert!(refuses(&twice));
    let mut elsewhere = batch.clone();
    elsewhere.symbol_meta[0].def_file = "file:o/r//missing.ts".into();
    assert!(refuses(&elsewhere));
    let mut foreign = row.clone();
    foreign["files"] = json!({"file:o/other//a.ts": "c".repeat(64)});
    assert!(FactSource::from_row(&foreign, &batch).is_err());
}

#[test]
fn layout_matches_the_documented_offsets() {
    let (row, batch) = mixed_batch();
    let e = FactFile::build(&FactSource::from_row(&row, &batch).unwrap())
        .unwrap()
        .encode()
        .unwrap();
    let b = &e.bytes;
    assert_eq!(&b[..8], b"LPFACT\x00\x01");
    assert_eq!(b[8..12], [1, 0, 0, 0], "format version 1, no flags");
    assert_eq!(b[12..16], [2, 0, 0, 0], "UTF-16 positions");
    assert_eq!(b[16..20], [7, 0, 0, 0], "seven sections");
    assert!(b[20..64].iter().all(|x| *x == 0));
    assert_eq!(FOOTER_LEN, 504);
    assert_eq!(hex::encode(&b[b.len() - 40..b.len() - 8]), e.footer_sha256);
    assert_eq!(&b[b.len() - 8..], b"LPFEND\x01\x00");
}

#[test]
fn a_damaged_file_is_rejected_even_when_renamed_to_match() {
    let (row, batch) = mixed_batch();
    let good = round_trip(&row, &batch);
    let e = good.encode().unwrap();
    for i in 0..e.bytes.len() {
        let mut bad = e.bytes.clone();
        bad[i] ^= 0x41;
        assert!(FactFile::decode(&bad, &e.sha256).is_err(), "byte {i}");
        // A few zstd bits, and the header's copy of the position encoding, change no fact.
        let renamed = FactFile::verify(&bad, &sha256_hex(&bad));
        if i < 64 && !(12..16).contains(&i) {
            assert!(renamed.is_err(), "header byte {i}");
        }
        if let Ok(renamed) = renamed {
            assert_eq!(renamed, good, "byte {i} changed a fact unnoticed");
        }
        let short = &e.bytes[..i];
        assert!(FactFile::decode(short, &sha256_hex(short)).is_err());
    }
}

#[test]
fn a_section_can_be_read_from_the_footer_and_one_range() {
    let (row, batch) = mixed_batch();
    let e = FactFile::build(&FactSource::from_row(&row, &batch).unwrap())
        .unwrap()
        .encode()
        .unwrap();
    let len = e.bytes.len();
    let tail = &e.bytes[len - FOOTER_LEN..];
    let dir = Directory::parse(tail, len as u64, &e.footer_sha256).unwrap();
    let entry = dir.entry(Section::Documents);
    let at = entry.offset as usize;
    let packed = &e.bytes[at..at + entry.compressed_len as usize];
    assert!(dir.open(Section::Documents, packed).unwrap().len() > 8);

    assert!(dir.open(Section::Metadata, packed).is_err());
    assert!(dir.open(Section::Documents, &packed[1..]).is_err());
    assert!(Directory::parse(tail, len as u64, &"0".repeat(64)).is_err());
    assert!(Directory::parse(tail, len as u64 + 1, &e.footer_sha256).is_err());
}

#[test]
fn a_directory_claiming_an_oversized_section_is_rejected_before_allocation() {
    let (row, batch) = mixed_batch();
    let e = FactFile::build(&FactSource::from_row(&row, &batch).unwrap())
        .unwrap()
        .encode()
        .unwrap();
    let start = e.bytes.len() - FOOTER_LEN;
    // `uncompressed_len` of the first entry, then both digests made valid again.
    let mut bad = e.bytes.clone();
    bad[start + 24..start + 32].copy_from_slice(&u64::MAX.to_le_bytes());
    let footer = sha256_hex(&bad[start..start + 448]);
    let at = bad.len() - 40;
    bad[at..at + 32].copy_from_slice(&hex::decode(footer).unwrap());
    let err = FactFile::decode(&bad, &sha256_hex(&bad)).unwrap_err();
    assert!(err.to_string().contains("too large"), "{err}");
}

/// File IDs are percent-encoded but proofs hold the plain path, as in `app/[id]/page.tsx`.
#[test]
fn paths_that_file_ids_escape_are_stored_and_found() {
    let (path, class) = ("app/[id]/50% é.tsx", "scip:t npm pkg 1.0 `x`/C#");
    let file = file_id("o/r", path).unwrap();
    let proof = |line: i32, roles: i32| {
        json!({
            "path": path, "range": [line, 0, line, 3], "language": "TypeScript",
            "position_encoding": 2, "roles": roles, "indexer": "t", "version": "1",
        })
    };
    let edges = vec![
        Edge::new(class, "defined_in", &file, proof(1, 1)),
        Edge::new(&file, "references", class, proof(2, 0)),
        Edge::new("repo:o/r", "includes", &file, json!({"path": path})),
    ];
    let meta = SymbolMeta {
        symbol: class.into(),
        join_key: symbol_join_key(class),
        def_file: file.clone(),
        ..Default::default()
    };
    let batch = Batch {
        edges: edges.clone(),
        symbol_meta: vec![meta.clone()],
        ..Default::default()
    };
    let row = json!({
        "repo": "o/r", "target": "ts", "commit": "c", "batch": "b",
        "files": {file.clone(): "a".repeat(64)},
    });
    let facts = round_trip(&row, &batch);
    assert_eq!(sorted(facts.edges().unwrap()), sorted(edges.clone()));
    assert_eq!(facts.symbol_meta(class).unwrap(), Some(meta));
    let into = facts.lookup(&file, true).unwrap();
    assert_eq!(sorted(into), sorted([edges[0].clone(), edges[2].clone()]));
    let from = facts.lookup(&file, false).unwrap();
    assert_eq!(sorted(from), sorted([edges[1].clone()]));
}

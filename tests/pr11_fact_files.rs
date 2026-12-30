//! PR 11: `.lpf` v1 fact files hold exactly what was ingested and are named by their content.
//!
//! `LINCHPIN_FACTS_MANIFEST` points the scan test at another manifest, such as a real repo's.

use linchpin::facts::{Directory, FactFile, FactSource, Section, FOOTER_LEN};
use linchpin::ingestion::ingest;
use linchpin::model::{
    canonical, directory_key, file_id, parse_scip_symbol, sha256_hex, symbol_join_key,
    symbol_package_key, Batch, Edge, Result, SymbolMeta,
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
    fn facts(
        &self,
        batch_id: &str,
    ) -> linchpin::model::Result<std::sync::Arc<linchpin::facts::FactFile>> {
        self.inner.facts(batch_id)
    }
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
    let (left_out, size) = FactFile::decode_skipped(&encoded.bytes, &encoded.sha256).unwrap();
    assert_eq!(left_out, built.skipped_files());
    assert!((8..encoded.bytes.len()).contains(&size), "{size}");
    decoded
}

fn sorted(edges: impl IntoIterator<Item = Edge>) -> Vec<String> {
    let mut out: Vec<String> = edges.into_iter().map(|e| canonical(&e)).collect();
    out.sort();
    out
}

/// Source, kind, destination, proof and batch, which is also the order rows come back in.
type Row = [String; 5];

fn row(id: &str, e: &Edge) -> Row {
    let own = str::to_string;
    [
        own(&e.src),
        own(&e.kind),
        own(&e.dst),
        canonical(&e.proof),
        own(id),
    ]
}

/// Every edge that leaves each join key, or arrives at it when `reverse`.
fn scan(batches: &BTreeMap<String, Batch>, reverse: bool) -> BTreeMap<String, BTreeSet<Row>> {
    let mut out: BTreeMap<String, BTreeSet<Row>> = BTreeMap::new();
    for (id, batch) in batches {
        for e in &batch.edges {
            let key = symbol_join_key(if reverse { &e.dst } else { &e.src });
            out.entry(key).or_default().insert(row(id, e));
        }
    }
    out
}

/// Ask the store for everything, across all batches at once, and compare with a plain scan of
/// what was ingested. Nothing here uses the fact file code to decide what is right.
fn assert_answers_match_a_scan(store: &SQLiteStore, batches: &BTreeMap<String, Batch>) -> usize {
    let ids: Vec<String> = batches.keys().cloned().collect();
    let mut nodes: BTreeSet<&str> = BTreeSet::from(["scip:t npm none 1 x#", "file:none//x"]);
    for batch in batches.values() {
        nodes.extend(batch.edges.iter().flat_map(|e| [&*e.src, &*e.dst]));
        nodes.extend(batch.symbol_meta.iter().map(|m| &*m.symbol));
    }
    let mut checked = 0;
    for reverse in [false, true] {
        let expected = scan(batches, reverse);
        for node in &nodes {
            let rows = store
                .lookup(&ids, &[node.to_string()], reverse, None, 1 << 30)
                .unwrap();
            let rows: Vec<Row> = rows.iter().map(|(id, e)| row(id, e)).collect();
            let want = expected.get(&symbol_join_key(node));
            assert!(
                rows.iter().eq(want.into_iter().flatten()),
                "{node} {reverse}"
            );
            checked += 1;
        }
    }

    // Metadata comes back by batch, then join key.
    let mut metas: Vec<(&String, &SymbolMeta)> = Vec::new();
    for (id, batch) in batches {
        let mut own: Vec<_> = batch.symbol_meta.iter().map(|m| (id, m)).collect();
        own.sort_by_key(|(_, m)| &m.join_key);
        metas.extend(own);
    }
    type Field = fn(&SymbolMeta) -> &String;
    type Query = fn(&SQLiteStore, &[String], &[String]) -> Result<Vec<(String, SymbolMeta)>>;
    let queries: [(Field, Query); 4] = [
        (|m| &m.join_key, SQLiteStore::symbol_meta_by_join_keys),
        (|m| &m.enclosing_type, SQLiteStore::symbol_meta_by_enclosing),
        (|m| &m.method_name, SQLiteStore::symbol_meta_by_method_names),
        (|m| &m.def_file, SQLiteStore::symbol_meta_by_files),
    ];
    for (field, query) in queries {
        let mut by_value: BTreeMap<&String, Vec<(&String, &SymbolMeta)>> = BTreeMap::new();
        for (id, m) in &metas {
            by_value.entry(field(m)).or_default().push((*id, *m));
        }
        by_value.retain(|value, _| !value.is_empty());
        for (value, want) in by_value {
            let rows = query(store, &ids, std::slice::from_ref(value)).unwrap();
            assert!(rows.iter().map(|(id, m)| (id, m)).eq(want), "{value}");
            checked += 1;
        }
    }
    let rows = store.symbol_meta_with_embeds(&ids).unwrap();
    let want = metas.iter().filter(|(_, m)| !m.embedded_types.is_empty());
    assert!(rows.iter().map(|(id, m)| (id, m)).eq(want.copied()));

    for (id, batch) in batches {
        let mut want: BTreeMap<_, BTreeSet<String>> = BTreeMap::new();
        for e in batch.edges.iter().filter(|e| e.kind == "references") {
            if let (Some(key), Some(p)) = (symbol_package_key(&e.dst), parse_scip_symbol(&e.dst)) {
                want.entry(key).or_default().insert(p.version.to_string());
            }
        }
        assert_eq!(store.batch_package_versions(id).unwrap(), want);
        let mut want: Vec<_> = batch.skipped_files.iter().collect();
        want.sort_by_key(|f| &f.path);
        assert!(store.skipped_files(id).unwrap().iter().eq(want));
    }
    checked
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn answers_match_a_scan_of_what_was_ingested() {
    let manifests = match std::env::var("LINCHPIN_FACTS_MANIFEST") {
        Ok(path) => vec![PathBuf::from(path)],
        Err(_) => vec![
            root().join("examples/demo.json"),
            root().join("examples/head.json"),
        ],
    };
    for manifest in manifests {
        let (store, published) = capture(&manifest);
        for (row, batch) in indexed_rows(&published) {
            let facts = round_trip(row, batch);
            assert_eq!(sorted(facts.edges().unwrap()), sorted(batch.edges.clone()));
        }
        let checked = assert_answers_match_a_scan(&store, &published.1);
        assert!(checked > 0, "{manifest:?}");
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
        // The only sign of this version is an edge that the compact form cannot hold.
        Edge::new(
            "file:o/r//b.ts",
            "references",
            sym("3.0", "`a.ts`/C#"),
            extra_field.clone(),
        ),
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
    let mut manifest = json!({"targets": [row]});
    manifest["targets"][0]["batch"] = json!("b");
    store.publish("v", &manifest, &batches).unwrap();
    assert!(assert_answers_match_a_scan(&store, &batches) > 0);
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
    assert_eq!(b[8..12], [2, 0, 0, 0], "format version 2, no flags");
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
    let into = facts
        .lookup(std::slice::from_ref(&file), true, None)
        .unwrap();
    assert_eq!(sorted(into), sorted([edges[0].clone(), edges[2].clone()]));
    let from = facts
        .lookup(std::slice::from_ref(&file), false, None)
        .unwrap();
    assert_eq!(sorted(from), sorted([edges[1].clone()]));
}

/// The directory finds the files to open, so every spelling of a symbol must share one entry.
#[test]
fn every_version_of_a_symbol_shares_one_directory_entry() {
    let v1 = "scip:scip-go gomod example.org/a v1 `example.org/a/b c`/Run().";
    let v2 = "scip:scip-go gomod example.org/a v2 `example.org/a/b c`/Run().";
    let package = "scip-join:scip-go gomod example.org/a ";
    for node in [v1, v2, symbol_join_key(v1).as_str()] {
        assert_eq!(directory_key(node), package, "{node}");
    }
    // SCIP writes a space inside a name as two.
    let spaced = "scip:tool npm my  pkg 1 `a.ts`/f().";
    assert_eq!(directory_key(spaced), "scip-join:tool npm my  pkg ");
    assert_eq!(
        directory_key(&symbol_join_key(spaced)),
        directory_key(spaced)
    );
    assert_eq!(directory_key("file:acme/api//src/a.ts"), "repo:acme/api");
    assert_eq!(directory_key("pkg:npm/a@1"), "pkg:npm/a@1");
}

#[cfg(unix)]
#[test]
fn whoever_can_read_the_database_can_read_its_facts() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    let demo = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/demo.json");
    for mode in [0o600, 0o640, 0o644] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let store = SQLiteStore::open(path.to_str().unwrap()).unwrap();
        fs::set_permissions(&path, PermissionsExt::from_mode(mode)).unwrap();
        ingest(&store, &demo, None).unwrap();
        let files = fs::read_dir(dir.path().join("db.sqlite.blobs/sha256")).unwrap();
        let modes: BTreeSet<u32> = files
            .map(|f| f.unwrap().metadata().unwrap().permissions().mode() & 0o777)
            .collect();
        assert_eq!(modes, BTreeSet::from([mode]));
    }
}

/// Only root can give a file to another user, so this checks nothing when run as anyone else.
#[cfg(unix)]
#[test]
fn facts_belong_to_whoever_owns_the_database() {
    use std::os::unix::fs::{chown, MetadataExt};
    let demo = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/demo.json");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db.sqlite");
    let store = SQLiteStore::open(path.to_str().unwrap()).unwrap();
    if chown(&path, Some(1234), Some(5678)).is_err() {
        return;
    }
    ingest(&store, &demo, None).unwrap();
    let files = std::fs::read_dir(dir.path().join("db.sqlite.blobs/sha256")).unwrap();
    let owners: BTreeSet<(u32, u32)> = files
        .map(|f| f.unwrap().metadata().unwrap())
        .map(|m| (m.uid(), m.gid()))
        .collect();
    assert_eq!(owners, BTreeSet::from([(1234, 5678)]));
}

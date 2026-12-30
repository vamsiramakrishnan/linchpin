//! `ArtifactStore` and `SQLiteStore` must give the same answers for the same manifest. If the
//! artifact store dropped symbol metadata, skipped files or indexed targets, the gaps built from
//! them would disappear and an incomplete answer would look complete.

use linchpin::artifact_store::ArtifactStore;
use linchpin::ingestion::ingest;
use linchpin::model::{sha256_hex, SymbolMeta};
use linchpin::scip::{
    Document, Index, Metadata, Occurrence, Signature, SymbolInformation, ToolInfo,
};
use linchpin::store::{SQLiteStore, Store};
use prost::Message;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;
use tempfile::TempDir;

const APP_COMMIT: &str = "1111111111111111111111111111111111111111";
const LIB_COMMIT: &str = "2222222222222222222222222222222222222222";
const LIB: &str = "scip-go gomod example.org/lib v1.0.0 `example.org/lib`/";
const APP: &str = "scip-go gomod example.org/app v1.0.0 `example.org/app`/";

const INTERFACE: i32 = 21;
const METHOD: i32 = 26;
const METHOD_SPECIFICATION: i32 = 67;
const STRUCT: i32 = 49;

fn occurrence(symbol: &str, line: i32, roles: i32) -> Occurrence {
    Occurrence {
        range: vec![line, 5, 9],
        symbol: symbol.to_string(),
        symbol_roles: roles,
        ..Default::default()
    }
}

fn declared(symbol: &str, kind: i32, signature: &str) -> SymbolInformation {
    SymbolInformation {
        symbol: symbol.to_string(),
        kind,
        signature_documentation: Some(Signature {
            text: signature.to_string(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Writes one Go target and returns its manifest entry.
fn go_target(root: &Path, repo: &str, commit: &str, target: &str, doc: Document) -> Value {
    let dir = root.join(repo).join(target);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let source = format!("package {target}\n");
    std::fs::write(dir.join("src").join(&doc.relative_path), &source).unwrap();
    std::fs::write(
        dir.join("src/skipped_windows.go"),
        format!("//go:build windows\n\npackage {target}\n\nvar Handle = Open\n"),
    )
    .unwrap();
    let checksums = json!({ doc.relative_path.clone(): sha256_hex(source.as_bytes()) });
    let index = Index {
        metadata: Some(Metadata {
            tool_info: Some(ToolInfo {
                name: "scip-go".to_string(),
                version: "0.2.10".to_string(),
                ..Default::default()
            }),
            text_document_encoding: 1,
            ..Default::default()
        }),
        documents: vec![doc],
        ..Default::default()
    }
    .encode_to_vec();
    std::fs::write(dir.join("index.scip"), &index).unwrap();
    json!({
        "repo": repo,
        "target": target,
        "commit": commit,
        "indexer": "scip-go",
        "status": "indexed",
        "verified": true,
        "scip": format!("{repo}/{target}/index.scip"),
        "sha256": sha256_hex(&index),
        "sources": format!("{repo}/{target}/src"),
        "checksums": checksums,
    })
}

fn fixture(root: &Path) -> std::path::PathBuf {
    let go = |path: &str, occurrences, symbols| Document {
        relative_path: path.to_string(),
        language: "go".to_string(),
        position_encoding: 1,
        occurrences,
        symbols,
        ..Default::default()
    };
    let closer = format!("{LIB}Closer#");
    let close = format!("{LIB}Closer#Close().");
    let read_closer = format!("{LIB}ReadCloser#");
    let embedded = format!("{LIB}ReadCloser#Closer.");
    let file = format!("{APP}File#");
    let file_close = format!("{APP}File#Close().");
    let lib = go(
        "lib.go",
        vec![
            occurrence(&closer, 2, 1),
            occurrence(&close, 3, 1),
            occurrence(&read_closer, 6, 1),
            // An embedded interface is a field definition and a type reference at one range.
            occurrence(&embedded, 7, 1),
            occurrence(&closer, 7, 0),
        ],
        vec![
            declared(&closer, INTERFACE, "type Closer interface"),
            declared(&close, METHOD_SPECIFICATION, "func Close() error"),
            declared(&read_closer, INTERFACE, "type ReadCloser interface"),
        ],
    );
    let app = go(
        "app.go",
        vec![
            occurrence(&file, 2, 1),
            occurrence(&file_close, 3, 1),
            occurrence(&closer, 4, 0),
        ],
        vec![
            declared(&file, STRUCT, "type File struct"),
            declared(&file_close, METHOD, "func (f File) Close() error"),
        ],
    );
    let extra = go("tool.go", vec![occurrence(&close, 1, 0)], Vec::new());
    let manifest = json!({
        "version": 1,
        "view": "v1",
        "targets": [
            go_target(root, "example/lib", LIB_COMMIT, "lib", lib),
            go_target(root, "example/app", APP_COMMIT, "app", app),
            go_target(root, "example/tool", LIB_COMMIT, "tool", extra),
            {"repo": "example/app", "target": "web", "commit": APP_COMMIT, "status": "unindexed"},
        ],
        "supply": {"npm": "npm.json"},
    });
    std::fs::write(
        root.join("npm.json"),
        json!({"name": "app", "version": "1.0.0", "dependencies": {}}).to_string(),
    )
    .unwrap();
    let path = root.join("manifest.json");
    std::fs::write(&path, manifest.to_string()).unwrap();
    path
}

#[test]
fn artifact_store_answers_every_query_like_sqlite() {
    let dir = TempDir::new().unwrap();
    let manifest = fixture(dir.path());
    let sql = SQLiteStore::open_memory().unwrap();
    ingest(&sql, &manifest, None).unwrap();
    let art = ArtifactStore::open(&manifest).unwrap();

    let view = sql.view("v1").unwrap();
    let mut batches: Vec<String> = view["targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["status"] == "indexed")
        .map(|t| t["batch"].as_str().unwrap().to_string())
        .collect();
    batches.sort();
    assert_eq!(batches.len(), 3);

    let repos = sql.repos().unwrap();
    let files = [
        "file:example/lib//lib.go",
        "file:example/app//app.go",
        "file:example/tool//tool.go",
    ]
    .map(|name| repos.node(name));
    let metas: Vec<SymbolMeta> = sql
        .symbol_meta_by_files(&batches, &files)
        .unwrap()
        .into_iter()
        .map(|(_, m)| m)
        .collect();
    assert_eq!(metas.len(), 5, "{metas:?}");
    let column = |field: fn(&SymbolMeta) -> &String| -> BTreeSet<String> {
        let values: BTreeSet<String> = metas.iter().map(field).cloned().collect();
        values.into_iter().filter(|v| !v.is_empty()).collect()
    };

    // Each query must also return something, or two empty stores would agree.
    for key in column(|m| &m.join_key) {
        let key = [key];
        let rows = sql.symbol_meta_by_join_keys(&batches, &key).unwrap();
        assert_eq!(rows.len(), 1, "{key:?}");
        assert_eq!(art.symbol_meta_by_join_keys(&batches, &key).unwrap(), rows);
    }
    let enclosing = column(|m| &m.enclosing_type);
    assert_eq!(enclosing.len(), 2);
    for key in enclosing {
        let key = [key];
        let rows = sql.symbol_meta_by_enclosing(&batches, &key).unwrap();
        assert_eq!(rows.len(), 1, "{key:?}");
        assert_eq!(art.symbol_meta_by_enclosing(&batches, &key).unwrap(), rows);
    }
    let close = ["Close".to_string()];
    let rows = sql.symbol_meta_by_method_names(&batches, &close).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        art.symbol_meta_by_method_names(&batches, &close).unwrap(),
        rows
    );
    let rows = sql.symbol_meta_with_embeds(&batches).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(art.symbol_meta_with_embeds(&batches).unwrap(), rows);
    for file in &files[..2] {
        let file = [file.clone()];
        let rows = sql.symbol_meta_by_files(&batches, &file).unwrap();
        assert!(!rows.is_empty(), "{file:?}");
        assert_eq!(art.symbol_meta_by_files(&batches, &file).unwrap(), rows);
    }
    let mut skipped = 0;
    for batch in &batches {
        let rows = sql.skipped_files(batch).unwrap();
        assert_eq!(art.skipped_files(batch).unwrap(), rows);
        skipped += rows.len();
    }
    assert_eq!(skipped, 3);

    let mut packages = 0;
    for batch in &batches {
        let expected = sql.batch_package_versions(batch).unwrap();
        packages += expected.len();
        assert_eq!(art.batch_package_versions(batch).unwrap(), expected);
    }
    assert_eq!(packages, 3);

    // `web` shares the first commit but is not indexed, so it must not count as coverage.
    for (repo, commit, target) in [
        ("example/app", APP_COMMIT, Some("app")),
        ("example/tool", LIB_COMMIT, Some("tool")),
        ("example/lib", LIB_COMMIT, Some("lib")),
        ("example/lib", APP_COMMIT, None),
    ] {
        let repo = &repos.key(repo);
        let expected = sql.find_indexed_targets_for_commit(repo, commit).unwrap();
        let names: Vec<&str> = expected
            .iter()
            .filter_map(|t| t["target"].as_str())
            .collect();
        assert_eq!(names, target.into_iter().collect::<Vec<_>>());
        assert_eq!(
            art.find_indexed_targets_for_commit(repo, commit).unwrap(),
            expected
        );
    }
}

#[test]
fn a_lookup_that_cannot_match_does_not_decode_artifacts() {
    let dir = TempDir::new().unwrap();
    let art = ArtifactStore::open(&fixture(dir.path())).unwrap();
    let view = art.view("v1").unwrap();
    let supply = view["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["repo"] == "@supply")
        .unwrap()["batch"]
        .as_str()
        .unwrap()
        .to_string();
    let decoded = || {
        art.execution_stats()
            .unwrap()
            .decoded_targets
            .iter()
            .any(|[repo, _]| repo == "@supply")
    };
    let node = ["pkg:npm/app@1.0.0".to_string()];
    let supply = [supply];
    assert!(art
        .lookup(&supply, &node, false, Some(&[]), 10)
        .unwrap()
        .is_empty());
    assert!(!decoded());
    assert!(art
        .lookup(&supply, &node, false, None, 0)
        .unwrap()
        .is_empty());
    assert!(!decoded());
    art.lookup(&supply, &node, false, None, 10).unwrap();
    assert!(decoded());
}

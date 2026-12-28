//! A new commit can change a signature or an unread file and leave every name where it was. The
//! store must not take the new facts for the old ones.

use linchpin::auth::AuthorizedScope;
use linchpin::engine::diff;
use linchpin::ingestion::ingest;
use linchpin::model::sha256_hex;
use linchpin::scip::{Document, Index, Metadata, Occurrence, SymbolInformation, ToolInfo};
use linchpin::search::{run_refs, RefsRequest};
use linchpin::store::SQLiteStore;
use prost::Message;
use serde_json::{json, Value};
use std::fs;
use tempfile::TempDir;

const LOAD: &str = "scip-typescript npm lib 1.0.0 src/`a.ts`/load().";

/// One repo whose `load` is declared as `signature`, next to a file that the map leaves out.
fn load_view(store: &SQLiteStore, view: &str, commit: char, signature: &str, unread: &str) {
    let dir = TempDir::new().unwrap();
    let index = Index {
        metadata: Some(Metadata {
            tool_info: Some(ToolInfo {
                name: "scip-typescript".into(),
                version: "0.6.0".into(),
                ..ToolInfo::default()
            }),
            ..Metadata::default()
        }),
        documents: vec![Document {
            relative_path: "src/a.ts".into(),
            language: "typescript".into(),
            position_encoding: 2,
            occurrences: vec![Occurrence {
                range: vec![0, 16, 20],
                symbol: LOAD.into(),
                symbol_roles: 1,
                ..Occurrence::default()
            }],
            symbols: vec![SymbolInformation {
                symbol: LOAD.into(),
                documentation: vec![format!("```ts\n{signature}\n```")],
                ..SymbolInformation::default()
            }],
            ..Document::default()
        }],
        ..Index::default()
    };
    let bytes = index.encode_to_vec();
    fs::write(dir.path().join("lib.scip"), &bytes).unwrap();
    fs::create_dir_all(dir.path().join("lib/src")).unwrap();
    let text = format!("export {signature} {{}}\n");
    fs::write(dir.path().join("lib/src/a.ts"), text).unwrap();
    fs::write(dir.path().join("lib/src/b.ts"), unread).unwrap();
    let manifest = dir.path().join("m.json");
    let target = json!({
        "repo": "t/lib", "target": "ts", "commit": commit.to_string().repeat(40),
        "indexer": "scip-typescript", "status": "indexed", "verified": true,
        "scip": "lib.scip", "sha256": sha256_hex(&bytes), "sources": "lib",
    });
    fs::write(
        &manifest,
        json!({"view": view, "targets": [target]}).to_string(),
    )
    .unwrap();
    let report = ingest(store, &manifest, None).unwrap();
    assert_eq!(report["unindexed"], json!([]), "{report}");
}

fn refs(store: &SQLiteStore, view: &str) -> Value {
    let request = RefsRequest {
        view,
        repo: "t/lib",
        file: "src/a.ts",
        line: 1,
        column: 17,
        encoding: None,
        limit: 50,
        cursor: None,
    };
    run_refs(store, &request, &AuthorizedScope::unrestricted_local()).unwrap()
}

#[test]
fn a_changed_signature_is_seen_when_nothing_moves() {
    let store = SQLiteStore::open_memory().unwrap();
    load_view(&store, "old", 'a', "function load(x: number)", "");
    load_view(&store, "new", 'b', "function load(x: string)", "");
    let scope = AuthorizedScope::unrestricted_local();
    let change = diff(&store, "old", "new", "t/lib", 5, 50, &scope).unwrap();
    assert!(
        change["changed_symbols"].to_string().contains("load"),
        "{change}"
    );
}

#[test]
fn a_changed_unread_file_is_seen_when_nothing_else_changes() {
    let store = SQLiteStore::open_memory().unwrap();
    let signature = "function load(x: number)";
    load_view(&store, "old", 'a', signature, "export {}\n");
    assert_eq!(refs(&store, "old")["coverage"], "indexed_scope");
    let user = "import { load } from \"./a\"\nload(1)\n";
    load_view(&store, "new", 'b', signature, user);
    let answer = refs(&store, "new");
    assert_eq!(answer["coverage"], "partial", "{answer}");
    assert_eq!(answer["gaps"][0]["code"], "SKIPPED_FILE_MATCH");
    // The older view still gives its own answer.
    assert_eq!(refs(&store, "old")["coverage"], "indexed_scope");
}

use linchpin::auth::AuthorizedScope;
use linchpin::model::{symbol_id, Batch, Edge};
use linchpin::primitives::{capsule, CapsuleOptions};
use linchpin::scip::{read_scip, Document, Index, Metadata, Occurrence, ToolInfo};
use linchpin::search::{run_refs, RefsRequest};
use linchpin::store::{SQLiteStore, Store};
use prost::Message;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use tempfile::TempDir;

const C1: &str = "6499ea8da0bfb4d16deceb49a3bbe5ad9c1b41bd";

const MULTILINE_SYM: &str = "scip-typescript npm typeorm 1.1.4 src/query-runner/`BaseQueryRunner.ts`/BaseQueryRunner#deleteTypeormMetadataSql().(`{\n        database,\n        schema,\n    }`)typeLiteral1:database.";
const ESCAPED_BT_SYM: &str = "scip-typescript npm pkg 1.0.0 `a``b/c\td\re.ts`/fn().";

#[test]
fn pr2_scip_accepts_backtick_escaped_multiline_and_rejects_malformed() {
    let dir = TempDir::new().unwrap();
    let idx = Index {
        metadata: Some(Metadata {
            version: 0,
            tool_info: Some(ToolInfo {
                name: "scip-typescript".to_string(),
                version: "0.6.2".to_string(),
                arguments: Vec::new(),
            }),
            project_root: "file:///ignored".to_string(),
            text_document_encoding: 2,
        }),
        documents: vec![Document {
            relative_path: "src/a.ts".to_string(),
            occurrences: vec![
                Occurrence {
                    range: vec![0, 0, 0, 5],
                    symbol: MULTILINE_SYM.to_string(),
                    symbol_roles: 0x1,
                    diagnostics: Vec::new(),
                    single_line_range: None,
                    multi_line_range: None,
                },
                Occurrence {
                    range: vec![1, 0, 1, 5],
                    symbol: ESCAPED_BT_SYM.to_string(),
                    symbol_roles: 0x1,
                    diagnostics: Vec::new(),
                    single_line_range: None,
                    multi_line_range: None,
                },
                // Bad: NUL inside backticks
                Occurrence {
                    range: vec![2, 0, 2, 5],
                    symbol: "scip-ts npm pkg 1.0.0 `a\0b`.fn().".to_string(),
                    symbol_roles: 0x1,
                    diagnostics: Vec::new(),
                    single_line_range: None,
                    multi_line_range: None,
                },
                // Bad: unclosed backtick
                Occurrence {
                    range: vec![3, 0, 3, 5],
                    symbol: "scip-ts npm pkg 1.0.0 `unclosed".to_string(),
                    symbol_roles: 0x1,
                    diagnostics: Vec::new(),
                    single_line_range: None,
                    multi_line_range: None,
                },
                // Bad: raw newline outside backticks
                Occurrence {
                    range: vec![4, 0, 4, 5],
                    symbol: "scip-ts npm pkg 1.0.0 foo\nbar().".to_string(),
                    symbol_roles: 0x1,
                    diagnostics: Vec::new(),
                    single_line_range: None,
                    multi_line_range: None,
                },
                // Bad: raw DEL outside backticks
                Occurrence {
                    range: vec![5, 0, 5, 5],
                    symbol: "scip-ts npm pkg 1.0.0 a\x7fb().".to_string(),
                    symbol_roles: 0x1,
                    diagnostics: Vec::new(),
                    single_line_range: None,
                    multi_line_range: None,
                },
            ],
            language: "typescript".to_string(),
            text: String::new(),
            position_encoding: 2,
            symbols: Vec::new(),
        }],
        external_symbols: Vec::new(),
    };
    let path = dir.path().join("index.scip");
    std::fs::write(&path, idx.encode_to_vec()).unwrap();
    let batch = read_scip(&path, "demo/a").unwrap();
    assert_eq!(batch.edges.len(), 2, "batch={batch:?}");
    assert_eq!(batch.gaps.len(), 4, "gaps={:?}", batch.gaps);
    assert!(batch.gaps.iter().all(|g| g.code == "INVALID_SYMBOL"));
    assert!(symbol_id(MULTILINE_SYM).is_ok());
    assert!(symbol_id(ESCAPED_BT_SYM).is_ok());
    assert!(symbol_id("npm pkg foo 1.0 a\x7fb").is_err());
    assert!(symbol_id("scip-ts npm pkg 1.0.0 `a\0b`.").is_err());
}

#[test]
fn pr2_multi_symbol_cursor_uses_c5_shape_for_refs_and_capsule() {
    let store = SQLiteStore::open_memory().unwrap();
    let f = "file:demo/a//db.go";
    let sym_field = "scip:scip-go gomod demo/a v1.0.0 `demo/a`/DB#metrics.";
    let sym_type = "scip:scip-go gomod demo/a v1.0.0 `demo/a`/Metrics#";
    let batch = Batch {
        edges: vec![
            Edge::new("repo:demo/a", "includes", f, json!({"path": "db.go"})),
            Edge::new(
                sym_field,
                "defined_in",
                f,
                json!({"path": "db.go", "range": [9, 1, 9, 8], "position_encoding": 1}),
            ),
            Edge::new(
                f,
                "references",
                sym_type,
                json!({"path": "db.go", "range": [9, 1, 9, 8], "position_encoding": 1}),
            ),
            Edge::new(
                sym_type,
                "defined_in",
                f,
                json!({"path": "db.go", "range": [1, 5, 1, 12], "position_encoding": 1}),
            ),
            Edge::new(
                f,
                "references",
                sym_field,
                json!({"path": "db.go", "range": [20, 4, 20, 11], "position_encoding": 1}),
            ),
            Edge::new(
                f,
                "references",
                sym_type,
                json!({"path": "db.go", "range": [30, 4, 30, 11], "position_encoding": 1}),
            ),
        ],
        gaps: vec![],
        ..Default::default()
    };
    let manifest = json!({
        "version": 1,
        "view": "v1",
        "targets": [{
            "repo": "demo/a",
            "target": "go",
            "commit": C1,
            "status": "indexed",
            "batch": "b1",
            "files": { f: "a".repeat(64) },
            "gaps": [],
        }]
    });
    store
        .publish(
            "v1",
            &manifest,
            &BTreeMap::from([("b1".to_string(), batch)]),
        )
        .unwrap();
    let scope = AuthorizedScope::unrestricted_local();

    // C-5: multi-symbol position returns symbols[] + flat results[] with per-row symbol,
    // NO top-level "symbol"/"definition", NO AMBIGUOUS_OCCURRENCE gap.
    let refs = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "demo/a",
            file: "db.go",
            line: 10,
            column: 2,
            encoding: None,
            limit: 20,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(refs["coverage"], "indexed_scope", "refs={refs}");
    assert!(refs["gaps"].as_array().unwrap().is_empty(), "refs={refs}");
    assert!(
        refs.get("symbol").is_none(),
        "C-5 removes top-level symbol: {refs}"
    );
    assert!(
        refs.get("definition").is_none(),
        "C-5 removes top-level definition: {refs}"
    );
    let syms: BTreeSet<_> = refs["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["symbol"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        syms,
        BTreeSet::from([sym_field.to_string(), sym_type.to_string()])
    );
    let results = refs["results"].as_array().unwrap();
    assert_eq!(results.len(), 3, "refs={refs}");
    assert!(results.iter().all(|r| r.get("symbol").is_some()));

    // C-5: single-symbol position also uses exact same shape (no top-level symbol/definition).
    let single = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "demo/a",
            file: "db.go",
            line: 2,
            column: 6,
            encoding: None,
            limit: 20,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert!(single.get("symbol").is_none(), "{single}");
    assert!(single.get("definition").is_none(), "{single}");
    assert_eq!(single["symbols"].as_array().unwrap().len(), 1);
    assert_eq!(single["symbols"][0]["symbol"], sym_type);
    assert!(single["results"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["symbol"] == sym_type));

    // C-5: capsule includes ALL symbols at cursor position within one token budget.
    let cap = capsule(
        &store,
        &CapsuleOptions {
            view: "v1",
            focus: "demo/a/db.go:10:2",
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
    let cap_syms: BTreeSet<_> = cap["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s.as_str().map(String::from))
        .collect();
    assert_eq!(
        cap_syms,
        BTreeSet::from([sym_field.to_string(), sym_type.to_string()]),
        "cap={cap}"
    );
}

#[test]
fn pr2_b5_scrubs_multiline_symbol_gap_referencing_denied_node() {
    let store = SQLiteStore::open_memory().unwrap();
    let f_pub = "file:demo/public//a.ts";
    let f_priv = "file:demo/secret//s.ts";
    let leaky_multiline =
        "scip-typescript npm pkg 1.0.0 src/`a.ts`/fn().(`{\n    repo:demo/secret\n}`)";
    let manifest = json!({
        "version": 1,
        "view": "v1",
        "targets": [
            {
                "repo": "demo/public",
                "target": "ts",
                "commit": C1,
                "status": "indexed",
                "batch": "b_pub",
                "files": { f_pub: "a".repeat(64) },
                "gaps": [{"code": "INVALID_SYMBOL", "target": f_pub, "detail": leaky_multiline}],
            },
            {
                "repo": "demo/secret",
                "target": "ts",
                "commit": C1,
                "status": "indexed",
                "batch": "b_priv",
                "files": { f_priv: "b".repeat(64) },
                "gaps": [],
            }
        ]
    });
    store
        .publish(
            "v1",
            &manifest,
            &BTreeMap::from([
                ("b_pub".to_string(), Batch::default()),
                ("b_priv".to_string(), Batch::default()),
            ]),
        )
        .unwrap();
    let scope = AuthorizedScope::from_repos(BTreeSet::from(["demo/public".to_string()]));
    let res = linchpin::engine::filter_view_for_scope(store.view("v1").unwrap(), &scope);
    let dumped = res.to_string();
    assert!(
        !dumped.contains("demo/secret"),
        "B5 leaked denied repo: {dumped}"
    );
    // The caller must still learn that linchpin could not read a symbol in this file.
    let detail = "mentions something outside your grants";
    let gap = json!({"code": "INVALID_SYMBOL", "target": f_pub, "detail": detail});
    assert_eq!(res["targets"][0]["gaps"], json!([gap]));
}

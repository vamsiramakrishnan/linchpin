//! Targeted contract tests killing all 10 surviving mutants in `src/scip.rs` (Phase 3D-1).

use linchpin::scip::{
    read_scip, Diagnostic, Document, Index, Metadata, Occurrence, Signature, SymbolInformation,
    ToolInfo,
};
use prost::Message;
use serde_json::json;
use tempfile::TempDir;

fn write_index(dir: &TempDir, tool_name: &str, occurrences: Vec<Occurrence>) -> std::path::PathBuf {
    let idx = Index {
        metadata: Some(Metadata {
            version: 0,
            tool_info: Some(ToolInfo {
                name: tool_name.to_string(),
                version: "1.0.0".to_string(),
                arguments: Vec::new(),
            }),
            project_root: "file:///ignored".to_string(),
            text_document_encoding: 1,
        }),
        documents: vec![Document {
            relative_path: "index.ts".to_string(),
            occurrences,
            language: "typescript".to_string(),
            text: String::new(),
            position_encoding: 2,
            symbols: Vec::new(),
        }],
        external_symbols: Vec::new(),
    };
    let path = dir.path().join("index.scip");
    std::fs::write(&path, idx.encode_to_vec()).unwrap();
    path
}

#[test]
fn canonical_range_preserves_four_elem_span_and_rejects_negative_or_reversed() {
    let dir = TempDir::new().unwrap();
    let sym = "scip-ts npm @demo/pkg 1.0.0 `index.ts`/fn().";
    let p_ok = write_index(
        &dir,
        "scip-typescript",
        vec![Occurrence {
            range: vec![0, 1, 1, 5],
            symbol: sym.to_string(),
            symbol_roles: 0x1,
            diagnostics: Vec::new(),
            single_line_range: None,
            multi_line_range: None,
        }],
    );
    let ok = read_scip(&p_ok, "demo/pricing").unwrap();
    assert!(ok.gaps.is_empty(), "gaps={:?}", ok.gaps);
    assert_eq!(ok.edges.len(), 1);
    assert_eq!(ok.edges[0].proof["range"], json!([0, 1, 1, 5]));

    for bad in [vec![-1, 0, 0, 1], vec![2, 5, 2, 1]] {
        let p_bad = write_index(
            &dir,
            "scip-typescript",
            vec![Occurrence {
                range: bad,
                symbol: sym.to_string(),
                symbol_roles: 0x1,
                diagnostics: Vec::new(),
                single_line_range: None,
                multi_line_range: None,
            }],
        );
        let res = read_scip(&p_bad, "demo/pricing").unwrap();
        assert!(res.edges.is_empty());
        assert!(
            res.gaps.iter().any(|g| g.code == "INVALID_RANGE"),
            "expected INVALID_RANGE gap, got {:?}",
            res.gaps
        );
    }
}

#[test]
fn identity_problem_enforces_field_count_ctrl_chars_and_cxx_rules() {
    let dir = TempDir::new().unwrap();
    let cases = [
        ("local", Some("INVALID_SYMBOL")),
        ("scip-ts npm pkg 1.0.0 \x01bad", Some("INVALID_SYMBOL")),
        ("scip-ts npm pkg", Some("INVALID_SYMBOL")),
        (" scip-ts npm pkg 1.0.0 foo", Some("INVALID_SYMBOL")),
        ("cxx . mylib 1.0.0$ Foo#bar().", None),
        ("cxx . mylib $ Foo#bar().", Some("UNVERSIONED_SYMBOL")),
        (
            "scip-ts . mylib 1.0.0 Foo#bar().",
            Some("UNVERSIONED_SYMBOL"),
        ),
        ("cxx npm mylib $ Foo#bar().", None),
    ];
    for (sym, want_gap) in cases {
        let path = write_index(
            &dir,
            "scip-typescript",
            vec![Occurrence {
                range: vec![0, 0, 0, 4],
                symbol: sym.to_string(),
                symbol_roles: 0x1,
                diagnostics: Vec::new(),
                single_line_range: None,
                multi_line_range: None,
            }],
        );
        let batch = read_scip(&path, "demo/pricing").unwrap();
        match want_gap {
            None => {
                assert!(batch.gaps.is_empty(), "{sym:?} gaps={:?}", batch.gaps);
                assert_eq!(batch.edges.len(), 1, "{sym:?}");
            }
            Some(code) => {
                assert!(batch.edges.is_empty(), "{sym:?} edges={:?}", batch.edges);
                assert!(
                    batch.gaps.iter().any(|g| g.code == code),
                    "{sym:?} expected {code}, got {:?}",
                    batch.gaps
                );
            }
        }
    }
}

#[test]
fn read_scip_rejects_empty_tool_name_and_filters_only_error_diagnostics() {
    let dir = TempDir::new().unwrap();
    let sym = "scip-ts npm @demo/pkg 1.0.0 `index.ts`/fn().";
    let p_empty_tool = write_index(
        &dir,
        "",
        vec![Occurrence {
            range: vec![0, 0, 0, 4],
            symbol: sym.to_string(),
            symbol_roles: 0x1,
            diagnostics: Vec::new(),
            single_line_range: None,
            multi_line_range: None,
        }],
    );
    let empty_res = read_scip(&p_empty_tool, "demo/pricing").unwrap();
    assert!(empty_res.edges.is_empty());
    assert!(empty_res.gaps.iter().any(|g| g.code == "UNINDEXED"));

    let p_warn = write_index(
        &dir,
        "scip-typescript",
        vec![Occurrence {
            range: vec![0, 0, 0, 4],
            symbol: sym.to_string(),
            symbol_roles: 0x1,
            diagnostics: vec![Diagnostic { severity: 2 }],
            single_line_range: None,
            multi_line_range: None,
        }],
    );
    let warn_res = read_scip(&p_warn, "demo/pricing").unwrap();
    assert!(warn_res.gaps.is_empty(), "gaps={:?}", warn_res.gaps);
    assert_eq!(warn_res.edges.len(), 1);

    let p_err = write_index(
        &dir,
        "scip-typescript",
        vec![Occurrence {
            range: vec![0, 0, 0, 4],
            symbol: sym.to_string(),
            symbol_roles: 0x1,
            diagnostics: vec![Diagnostic { severity: 1 }],
            single_line_range: None,
            multi_line_range: None,
        }],
    );
    let err_res = read_scip(&p_err, "demo/pricing").unwrap();
    assert!(err_res.edges.is_empty());
    assert!(err_res.gaps.iter().any(|g| g.code == "SCIP_DIAGNOSTIC"));
}

/// scip-go gives every blank identifier in a package one symbol and lists them in a different
/// order on each run. The stored row must not depend on that order, or `diff` reports a
/// `signature_changed` that nobody made.
#[test]
fn declarations_sharing_one_symbol_merge_the_same_in_any_order() {
    let blank = "scip-go gomod example.com/app v1.0.0 `example.com/app`/_.";
    let declared = |kind: i32, signature: &str, doc: &str| SymbolInformation {
        symbol: blank.to_string(),
        documentation: vec![doc.to_string()],
        relationships: Vec::new(),
        kind,
        display_name: "_".to_string(),
        signature_documentation: Some(Signature {
            text: signature.to_string(),
            ..Default::default()
        }),
        enclosing_symbol: String::new(),
    };
    let declarations = [
        declared(61, "var _ QueryOpts", "satisfies QueryOpts"),
        declared(8, "const _ untyped bool = true", ""),
        declared(0, "var _ struct{ ... }", "wide struct"),
        declared(61, "var _ struct{ ... }", "other wide struct"),
    ];
    let orders = [[0, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2], [2, 0, 3, 1]];
    for order in orders {
        let dir = TempDir::new().unwrap();
        let path = write_index(&dir, "scip-go", Vec::new());
        let mut index = Index::decode(std::fs::read(&path).unwrap().as_slice()).unwrap();
        index.documents[0].symbols = order.iter().map(|&i| declarations[i].clone()).collect();
        std::fs::write(&path, index.encode_to_vec()).unwrap();

        let meta = read_scip(&path, "example/app").unwrap().symbol_meta;
        assert_eq!(meta.len(), 1, "order {order:?}");
        assert_eq!(meta[0].kind, 8, "order {order:?}");
        assert_eq!(meta[0].signature, "const _ untyped bool = true");
        assert_eq!(meta[0].doc_sig, "other wide struct");
        assert!(meta[0].sig_truncated, "order {order:?}");
    }

    // Dots in a comment say nothing about the signature.
    let dir = TempDir::new().unwrap();
    let path = write_index(&dir, "scip-go", Vec::new());
    let mut index = Index::decode(std::fs::read(&path).unwrap().as_slice()).unwrap();
    index.documents[0].symbols = vec![declared(17, "func New()", "New opens { ... } for you.")];
    std::fs::write(&path, index.encode_to_vec()).unwrap();
    let meta = read_scip(&path, "example/app").unwrap().symbol_meta;
    assert!(!meta[0].sig_truncated);
}

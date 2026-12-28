//! Targeted contract tests killing all 56 surviving mutants in `src/search.rs` (Phase 3D-1).

use linchpin::auth::AuthorizedScope;
use linchpin::engine::Investigation;
use linchpin::model::{Batch, Edge, LinchpinError, Result};
use linchpin::search::{encoding_name, resolve_refs, run_refs, run_search, RefsRequest};
use linchpin::store::{PointerInfo, Store};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const SHA_A: &str = "1111111111111111111111111111111111111111";
const FILE_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct MemSearchStore {
    view_doc: Value,
    edges: Vec<(String, Edge)>,
}

impl MemSearchStore {
    fn single_target(
        files: serde_json::Map<String, Value>,
        gaps: Vec<Value>,
        edges: Vec<Edge>,
    ) -> Self {
        let view_doc = json!({
            "version": 1,
            "view": "v",
            "targets": [{
                "repo": "demo/a",
                "target": "t",
                "status": "indexed",
                "verified": true,
                "commit": SHA_A,
                "batch": "b1",
                "files": files,
                "gaps": gaps,
            }]
        });
        Self {
            view_doc,
            edges: edges.into_iter().map(|e| ("b1".to_string(), e)).collect(),
        }
    }
}

impl Store for MemSearchStore {
    fn facts(&self, _: &str) -> linchpin::model::Result<std::sync::Arc<linchpin::facts::FactFile>> {
        Ok(Default::default())
    }
    fn publish(&self, _: &str, _: &Value, _: &BTreeMap<String, Batch>) -> Result<()> {
        Ok(())
    }
    fn view(&self, name: &str) -> Result<Value> {
        if name == "v" {
            Ok(self.view_doc.clone())
        } else {
            Err(LinchpinError::NotFound(name.to_string()))
        }
    }
    fn repos(&self) -> Result<linchpin::repos::RepoDirectory> {
        Ok(linchpin::repos::RepoDirectory::default())
    }
    fn list_views(&self) -> Result<Vec<String>> {
        Ok(vec!["v".to_string()])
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
        batch_ids: &[String],
        nodes: &[String],
        reverse: bool,
        kinds: Option<&[&str]>,
        limit: usize,
    ) -> Result<Vec<(String, Edge)>> {
        let out = self
            .edges
            .iter()
            .filter(|(b, e)| {
                if !batch_ids.contains(b) {
                    return false;
                }
                if let Some(ks) = kinds {
                    if !ks.contains(&e.kind.as_str()) {
                        return false;
                    }
                }
                let side = if reverse { &e.dst } else { &e.src };
                nodes.iter().any(|n| n == side)
            })
            .take(limit)
            .cloned()
            .collect();
        Ok(out)
    }
}

fn def_edge(sym: &str, file: &str, range: Value, enc: i64) -> Edge {
    Edge::new(
        sym,
        "defined_in",
        file,
        json!({
            "path": "a.ts",
            "range": range,
            "position_encoding": enc,
            "sha256": FILE_SHA,
            "indexer": "scip-typescript",
            "occurrence_role": "definition",
        }),
    )
}

fn ref_edge(file: &str, sym: &str, range: Value, enc: i64) -> Edge {
    Edge::new(
        file,
        "references",
        sym,
        json!({
            "path": "a.ts",
            "range": range,
            "position_encoding": enc,
            "sha256": FILE_SHA,
            "indexer": "scip-typescript",
            "occurrence_role": "reference",
        }),
    )
}

fn has_gap(summary: &Value, code: &str) -> bool {
    summary["gaps"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|g| g["code"] == code))
}

#[test]
fn encoding_name_and_search_refs_input_validation() {
    assert_eq!(encoding_name(1), "utf-8");
    assert_eq!(encoding_name(2), "utf-16");
    assert_eq!(encoding_name(3), "utf-32");
    assert_eq!(encoding_name(0), "unknown");

    let store = MemSearchStore::single_target(serde_json::Map::new(), Vec::new(), Vec::new());
    let scope = AuthorizedScope::unrestricted_local();

    // Direct resolve_refs rejects non-positive line or column (kills 122:17).
    let mut work = Investigation::open(&store, "v", 10, &scope).unwrap();
    let bids = vec!["b1".to_string()];
    assert!(matches!(
        resolve_refs(&mut work, &bids, "demo/a", "a.ts", 0, 1, None),
        Err(LinchpinError::Usage(_))
    ));
    assert!(matches!(
        resolve_refs(&mut work, &bids, "demo/a", "a.ts", 1, 0, None),
        Err(LinchpinError::Usage(_))
    ));

    // prepare_search rejects blank text and >1024 chars, accepts exactly 1024 (kills 401:31, 401:45 x2).
    assert!(matches!(
        run_search(&store, "v", "   ", None, 10, &scope),
        Err(LinchpinError::Usage(_))
    ));
    assert!(run_search(&store, "v", &"a".repeat(1024), None, 10, &scope).is_ok());
    assert!(matches!(
        run_search(&store, "v", &"a".repeat(1025), None, 10, &scope),
        Err(LinchpinError::Usage(_))
    ));

    // run_refs rejects line==0 or col==0 even when repo is absent/unindexed (kills 480:22).
    for (line, column) in [(0, 1), (1, 0)] {
        let req = RefsRequest {
            view: "v",
            repo: "demo/absent",
            file: "a.ts",
            line,
            column,
            encoding: None,
            limit: 10,
            cursor: None,
        };
        assert!(
            matches!(run_refs(&store, &req, &scope), Err(LinchpinError::Usage(_))),
            "expected Usage error for ({line}, {column}) on absent repo"
        );
    }
}

#[test]
fn search_definitions_ranks_suffix_skips_empty_ranges_and_enforces_limits_and_gap_cap() {
    let scope = AuthorizedScope::unrestricted_local();

    // File scan budget boundary: 2 -> false, 10_000 -> false, 10_001 -> true (kills 62:23 x3).
    for (count, expect_trunc) in [(2usize, false), (10_000, false), (10_001, true)] {
        let mut files = serde_json::Map::new();
        for i in 0..count {
            files.insert(format!("file:demo/a//f{i}.ts"), json!(FILE_SHA));
        }
        let store = MemSearchStore::single_target(files, Vec::new(), Vec::new());
        let res = run_search(&store, "v", "foo", None, 10, &scope).unwrap();
        assert_eq!(
            res["truncated"],
            json!(expect_trunc),
            "scan budget mismatch for count={count}"
        );
    }

    let one_file = serde_json::Map::from_iter([("file:demo/a//a.ts".to_string(), json!(FILE_SHA))]);

    // Pair 1 kills 81:40 (- -> +) and 78:60 (empty range skipped).
    let pair1_store = MemSearchStore::single_target(
        one_file.clone(),
        Vec::new(),
        vec![
            def_edge(
                "scip:xxxxxxxxxx/foo",
                "file:demo/a//a.ts",
                json!([0, 0, 0, 3]),
                2,
            ),
            def_edge("scip:foo/yyyy", "file:demo/a//a.ts", json!([1, 0, 1, 3]), 2),
            def_edge(
                "scip:empty/foo",
                "file:demo/a//a.ts",
                json!([2, 0, 2, 0]),
                2,
            ),
        ],
    );
    let r1 = run_search(&pair1_store, "v", "foo", None, 10, &scope).unwrap();
    let syms1: Vec<&str> = r1["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["symbol"].as_str().unwrap())
        .collect();
    assert_eq!(syms1, vec!["scip:xxxxxxxxxx/foo", "scip:foo/yyyy"]);

    // Limit boundary on 2 matches: 1 -> true, 2 -> false, 3 -> false (kills 99:25 x3).
    for (limit, expect_trunc, expect_len) in [(1usize, true, 1usize), (2, false, 2), (3, false, 2)]
    {
        let res = run_search(&pair1_store, "v", "foo", None, limit, &scope).unwrap();
        assert_eq!(res["truncated"], json!(expect_trunc));
        assert_eq!(res["results"].as_array().unwrap().len(), expect_len);
    }

    // Pair 2 kills 81:40 (- -> /): "a/foo/12" (len 8, pos 2, -=6, /=4) before
    // "scip:0123456789/foo/1234" (len 24, pos 16, -=8, /=1).
    let pair2_store = MemSearchStore::single_target(
        one_file.clone(),
        Vec::new(),
        vec![
            def_edge("a/foo/12", "file:demo/a//a.ts", json!([0, 0, 0, 3]), 2),
            def_edge(
                "scip:0123456789/foo/1234",
                "file:demo/a//a.ts",
                json!([1, 0, 1, 3]),
                2,
            ),
        ],
    );
    let r2 = run_search(&pair2_store, "v", "foo", None, 10, &scope).unwrap();
    let syms2: Vec<&str> = r2["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["symbol"].as_str().unwrap())
        .collect();
    assert_eq!(syms2, vec!["a/foo/12", "scip:0123456789/foo/1234"]);

    // Gap cap boundary in finalize_summary: 10 -> no omitted_gaps, 11 -> omitted_gaps == 1 (kills 366:27).
    let make_gaps = |n: usize| -> Vec<Value> {
        (0..n)
            .map(|i| json!({"code": format!("GAP_{i}"), "target": format!("t{i}"), "detail": "d"}))
            .collect()
    };
    let s10 = MemSearchStore::single_target(one_file.clone(), make_gaps(10), Vec::new());
    let g10 = run_search(&s10, "v", "foo", None, 10, &scope).unwrap();
    assert_eq!(g10["gaps"].as_array().unwrap().len(), 10);
    assert!(g10.get("omitted_gaps").is_none());

    let s11 = MemSearchStore::single_target(one_file, make_gaps(11), Vec::new());
    let g11 = run_search(&s11, "v", "foo", None, 10, &scope).unwrap();
    assert_eq!(g11["gaps"].as_array().unwrap().len(), 10);
    assert_eq!(g11["omitted_gaps"], json!(1));
}

#[test]
fn resolve_refs_validates_encodings_cursor_bounds_malformed_ranges_and_ref_limit() {
    let scope = AuthorizedScope::unrestricted_local();
    let files = serde_json::Map::from_iter([("file:demo/a//a.ts".to_string(), json!(FILE_SHA))]);
    let req =
        |line: usize, column: usize, encoding: Option<&'static str>, limit: usize| RefsRequest {
            view: "v",
            repo: "demo/a",
            file: "a.ts",
            line,
            column,
            encoding,
            limit,
            cursor: None,
        };

    // Present file with 0 edges -> NO_INDEXED_OCCURRENCE, not POSITION_ENCODING (kills 175:8).
    let empty_store = MemSearchStore::single_target(files.clone(), Vec::new(), Vec::new());
    let empty_res = run_refs(&empty_store, &req(1, 1, None, 10), &scope).unwrap();
    assert!(has_gap(&empty_res, "NO_INDEXED_OCCURRENCE"));
    assert!(!has_gap(&empty_res, "POSITION_ENCODING"));

    // Unknown encoding (0) -> POSITION_ENCODING (kills 177:13).
    let unk_store = MemSearchStore::single_target(
        files.clone(),
        Vec::new(),
        vec![def_edge(
            "scip:s1",
            "file:demo/a//a.ts",
            json!([0, 0, 0, 5]),
            0,
        )],
    );
    assert!(has_gap(
        &run_refs(&unk_store, &req(1, 1, None, 10), &scope).unwrap(),
        "POSITION_ENCODING"
    ));

    // Conflicting encodings (1 and 2) -> POSITION_ENCODING (kills 177:13).
    let mix_store = MemSearchStore::single_target(
        files.clone(),
        Vec::new(),
        vec![
            def_edge("scip:s1", "file:demo/a//a.ts", json!([0, 0, 0, 5]), 1),
            def_edge("scip:s2", "file:demo/a//a.ts", json!([1, 0, 1, 5]), 2),
        ],
    );
    assert!(has_gap(
        &run_refs(&mix_store, &req(1, 1, None, 10), &scope).unwrap(),
        "POSITION_ENCODING"
    ));

    // Requested encoding mismatch (utf-8 vs utf-16) -> POSITION_ENCODING (kills 178:13).
    let enc_store = MemSearchStore::single_target(
        files.clone(),
        Vec::new(),
        vec![def_edge(
            "scip:s1",
            "file:demo/a//a.ts",
            json!([0, 1, 0, 2]),
            2,
        )],
    );
    assert!(has_gap(
        &run_refs(&enc_store, &req(1, 2, Some("utf-8"), 10), &scope).unwrap(),
        "POSITION_ENCODING"
    ));

    // Exact 1-based cursor conversion and half-open [start, end) range (kills 187:50 x2, 199:38).
    let hit = run_refs(&enc_store, &req(1, 2, Some("utf-16"), 10), &scope).unwrap();
    assert!(hit.get("symbol").is_none());
    assert_eq!(hit["symbols"][0]["symbol"], json!("scip:s1"));
    let past_end = run_refs(&enc_store, &req(1, 3, Some("utf-16"), 10), &scope).unwrap();
    assert!(has_gap(&past_end, "NO_INDEXED_OCCURRENCE"));

    // Malformed range fallbacks at cursor (0, 0) / (line=1, col=1) (kills 197:46/75, 198:44/73).
    for (range, expect_match) in [
        (json!([null, 0, 2, 5]), true),
        (json!([0, null, 0, 5]), true),
        (json!([0, 0, null, 5]), false),
        (json!([0, 0, 0, null]), false),
    ] {
        let s = MemSearchStore::single_target(
            files.clone(),
            Vec::new(),
            vec![def_edge("scip:m", "file:demo/a//a.ts", range.clone(), 2)],
        );
        let r = run_refs(&s, &req(1, 1, None, 10), &scope).unwrap();
        if expect_match {
            assert!(r.get("symbol").is_none());
            assert_eq!(
                r["symbols"][0]["symbol"],
                json!("scip:m"),
                "expected match for {range}"
            );
        } else {
            assert!(
                has_gap(&r, "NO_INDEXED_OCCURRENCE"),
                "expected NO_INDEXED_OCCURRENCE for {range}, got {r}"
            );
        }
    }

    // Ref result limit boundary: 2 refs with limit=2 (false) and limit=1 (true) (kills 242:19 x2).
    let refs_store = MemSearchStore::single_target(
        files,
        Vec::new(),
        vec![
            def_edge("scip:sym", "file:demo/a//a.ts", json!([0, 0, 0, 5]), 2),
            ref_edge("file:demo/a//a.ts", "scip:sym", json!([1, 0, 1, 5]), 2),
            ref_edge("file:demo/a//a.ts", "scip:sym", json!([2, 0, 2, 5]), 2),
        ],
    );
    let r_exact = run_refs(&refs_store, &req(1, 1, None, 2), &scope).unwrap();
    assert_eq!(r_exact["results"].as_array().unwrap().len(), 2);
    assert_eq!(r_exact["truncated"], json!(false));
    assert!(r_exact["next_cursor"].is_null());

    let r_page1 = run_refs(&refs_store, &req(1, 1, None, 1), &scope).unwrap();
    assert_eq!(r_page1["results"].as_array().unwrap().len(), 1);
    assert_eq!(r_page1["truncated"], json!(false));
    let cur1 = r_page1["next_cursor"].as_str().unwrap().to_string();
    let mut page2_req = req(1, 1, None, 1);
    page2_req.cursor = Some(&cur1);
    let r_page2 = run_refs(&refs_store, &page2_req, &scope).unwrap();
    assert_eq!(r_page2["results"].as_array().unwrap().len(), 1);
    assert_eq!(r_page2["truncated"], json!(false));
    assert!(r_page2["next_cursor"].is_null());
}

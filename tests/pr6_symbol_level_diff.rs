use linchpin::auth::AuthorizedScope;
use linchpin::engine::diff;
use linchpin::ingestion::ingest;
use linchpin::model::{sha256_hex, Batch, Edge, SymbolMeta};
use linchpin::store::{SQLiteStore, Store};
use linchpin::syntax::file_ast_hash;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const C1: &str = "6499ea8da0bfb4d16deceb49a3bbe5ad9c1b41bd";
const C2: &str = "7599ea8da0bfb4d16deceb49a3bbe5ad9c1b41be";
const C3: &str = "8699ea8da0bfb4d16deceb49a3bbe5ad9c1b41bf";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn write_varint(buf: &mut Vec<u8>, mut val: u64) {
    loop {
        let byte = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

fn push_len(buf: &mut Vec<u8>, field: u64, data: &[u8]) {
    write_varint(buf, (field << 3) | 2);
    write_varint(buf, data.len() as u64);
    buf.extend_from_slice(data);
}

fn push_varint(buf: &mut Vec<u8>, field: u64, val: u64) {
    write_varint(buf, field << 3);
    write_varint(buf, val);
}

fn enc_sym_info(sym: &str, kind: u64, doc_sig: &str, sig_text: &str) -> Vec<u8> {
    let mut b = Vec::new();
    push_len(&mut b, 1, sym.as_bytes());
    if !doc_sig.is_empty() {
        push_len(&mut b, 3, doc_sig.as_bytes());
    }
    if kind > 0 {
        push_varint(&mut b, 5, kind);
    }
    if !sig_text.is_empty() {
        let mut s = Vec::new();
        push_len(&mut s, 4, b"ts");
        push_len(&mut s, 5, sig_text.as_bytes());
        push_len(&mut b, 7, &s);
    }
    b
}

fn enc_occ(range: &[i32], sym: &str, roles: i32) -> Vec<u8> {
    let mut b = Vec::new();
    let mut packed = Vec::new();
    for &v in range {
        write_varint(&mut packed, v as u64);
    }
    push_len(&mut b, 1, &packed);
    push_len(&mut b, 2, sym.as_bytes());
    if roles != 0 {
        push_varint(&mut b, 3, roles as u64);
    }
    b
}

fn enc_doc(path: &str, lang: &str, occs: &[Vec<u8>], syms: &[Vec<u8>]) -> Vec<u8> {
    let mut d = Vec::new();
    push_len(&mut d, 1, path.as_bytes());
    for o in occs {
        push_len(&mut d, 2, o);
    }
    for s in syms {
        push_len(&mut d, 3, s);
    }
    push_len(&mut d, 4, lang.as_bytes());
    push_varint(&mut d, 6, 1);
    d
}

fn enc_index(tool_name: &str, tool_ver: &str, docs: &[Vec<u8>]) -> Vec<u8> {
    let mut tool = Vec::new();
    push_len(&mut tool, 1, tool_name.as_bytes());
    push_len(&mut tool, 2, tool_ver.as_bytes());
    let mut meta = Vec::new();
    push_len(&mut meta, 2, &tool);
    push_varint(&mut meta, 4, 1);
    let mut idx = Vec::new();
    push_len(&mut idx, 1, &meta);
    for d in docs {
        push_len(&mut idx, 2, d);
    }
    idx
}

fn copy_dir_file(src: &Path, dst: &Path) {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::copy(src, dst).unwrap();
}

#[test]
fn pr6_comment_only_clears_directive_changes_and_param_hits_build_impact() {
    let dir = TempDir::new().unwrap();
    let r = dir.path();
    let p_src = root().join("examples/pricing");
    let s_src = root().join("examples/shop");

    let base_p_dir = r.join("pricing-base");
    let comment_p_dir = r.join("pricing-comment");
    let dir_p_dir = r.join("pricing-directive");
    let param_p_dir = r.join("pricing-param");
    let shop_dir = r.join("shop");

    let base_ts = fs::read_to_string(p_src.join("index.ts")).unwrap();
    let comment_ts = format!("{base_ts}\n// harmless trailing comment\n");
    let directive_ts = format!("/// <reference types=\"node\" />\n{base_ts}");
    let param_ts = base_ts.replace(
        "export function quote(unitCents: number, quantity: number): number",
        "export function quote(unitCents: number, quantity: number, taxRate: number): number",
    );

    fs::create_dir_all(&base_p_dir).unwrap();
    fs::create_dir_all(&comment_p_dir).unwrap();
    fs::create_dir_all(&dir_p_dir).unwrap();
    fs::create_dir_all(&param_p_dir).unwrap();
    fs::write(base_p_dir.join("index.ts"), &base_ts).unwrap();
    fs::write(comment_p_dir.join("index.ts"), &comment_ts).unwrap();
    fs::write(dir_p_dir.join("index.ts"), &directive_ts).unwrap();
    fs::write(param_p_dir.join("index.ts"), &param_ts).unwrap();

    // Verify compiler directive preservation in AST hash directly.
    assert_eq!(
        file_ast_hash("index.ts", &base_ts),
        file_ast_hash("index.ts", &comment_ts),
        "trailing comment must keep AST hash identical"
    );
    assert_ne!(
        file_ast_hash("index.ts", &base_ts),
        file_ast_hash("index.ts", &directive_ts),
        "triple-slash reference directive must change AST hash"
    );
    assert_ne!(
        file_ast_hash("a.go", "package p\nfunc F() {}\n"),
        file_ast_hash("a.go", "//go:build linux\npackage p\nfunc F() {}\n"),
        "Go //go:build directive must change AST hash"
    );

    let orig_scip = fs::read(p_src.join("index.scip")).unwrap();
    fs::write(base_p_dir.join("index.scip"), &orig_scip).unwrap();
    fs::write(comment_p_dir.join("index.scip"), &orig_scip).unwrap();

    let quote_sym = "scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().";
    let param_scip = enc_index(
        "scip-typescript",
        "0.6.2",
        &[enc_doc(
            "index.ts",
            "typescript",
            &[enc_occ(&[1, 16, 1, 21], quote_sym, 1)],
            &[enc_sym_info(
                quote_sym,
                17,
                "```ts\nfunction quote(unitCents: number, quantity: number, taxRate: number): number\n```",
                "",
            )],
        )],
    );
    fs::write(param_p_dir.join("index.scip"), &param_scip).unwrap();

    copy_dir_file(&s_src.join("index.scip"), &shop_dir.join("index.scip"));
    for fnm in ["checkout.ts", "decoy.ts", "preview.ts"] {
        copy_dir_file(&s_src.join(fnm), &shop_dir.join(fnm));
    }
    let shop_scip_sha = sha256_hex(&fs::read(shop_dir.join("index.scip")).unwrap());
    let shop_checksums = json!({
        "checkout.ts": sha256_hex(&fs::read(shop_dir.join("checkout.ts")).unwrap()),
        "decoy.ts": sha256_hex(&fs::read(shop_dir.join("decoy.ts")).unwrap()),
        "preview.ts": sha256_hex(&fs::read(shop_dir.join("preview.ts")).unwrap()),
    });

    let base_m = r.join("base.json");
    let comment_m = r.join("comment.json");
    let param_m = r.join("param.json");
    let write_m =
        |path: &Path, view: &str, commit: &str, src_dir: &str, scip_sha: &str, fsha: &str| {
            fs::write(
                path,
                json!({
                    "view": view,
                    "targets": [
                        {
                            "repo": "demo/pricing",
                            "target": "ts",
                            "commit": commit,
                            "indexer": "scip-typescript",
                            "status": "indexed",
                            "verified": true,
                            "scip": format!("{src_dir}/index.scip"),
                            "sha256": scip_sha,
                            "sources": src_dir,
                            "checksums": { "index.ts": fsha }
                        },
                        {
                            "repo": "demo/shop",
                            "target": "ts",
                            "commit": C1,
                            "indexer": "scip-typescript",
                            "status": "indexed",
                            "verified": true,
                            "scip": "shop/index.scip",
                            "sha256": shop_scip_sha,
                            "sources": "shop",
                            "checksums": shop_checksums,
                            "pins": { "demo/pricing": commit }
                        }
                    ]
                })
                .to_string(),
            )
            .unwrap();
        };
    write_m(
        &base_m,
        "base",
        C1,
        "pricing-base",
        &sha256_hex(&orig_scip),
        &sha256_hex(base_ts.as_bytes()),
    );
    write_m(
        &comment_m,
        "comment",
        C2,
        "pricing-comment",
        &sha256_hex(&orig_scip),
        &sha256_hex(comment_ts.as_bytes()),
    );
    write_m(
        &param_m,
        "param",
        C3,
        "pricing-param",
        &sha256_hex(&param_scip),
        &sha256_hex(param_ts.as_bytes()),
    );

    let store = SQLiteStore::open_memory().unwrap();
    ingest(&store, &base_m, None).unwrap();
    ingest(&store, &comment_m, Some("base")).unwrap();
    ingest(&store, &param_m, Some("base")).unwrap();
    let scope = AuthorizedScope::unrestricted_local();

    let comment_diff = diff(&store, "base", "comment", "demo/pricing", 6, 500, &scope).unwrap();
    assert_eq!(comment_diff["build_impact"], json!([]), "{comment_diff}");
    assert_eq!(
        comment_diff["behavioral_impact"],
        json!([]),
        "{comment_diff}"
    );
    assert_eq!(comment_diff["impacted_repos"], json!([]), "{comment_diff}");

    let param_diff = diff(&store, "base", "param", "demo/pricing", 6, 500, &scope).unwrap();
    assert_eq!(
        param_diff["build_impact"],
        json!(["demo/shop"]),
        "{param_diff}"
    );
    assert_eq!(
        param_diff["impacted_repos"],
        json!(["demo/shop"]),
        "{param_diff}"
    );
}

#[test]
fn pr6_examples_body_only_change_is_behavioral_not_build_impact() {
    let store = SQLiteStore::open_memory().unwrap();
    ingest(&store, &root().join("examples/demo.json"), None).unwrap();
    ingest(&store, &root().join("examples/head.json"), Some("demo")).unwrap();
    let scope = AuthorizedScope::unrestricted_local();

    let impact = diff(&store, "demo", "head", "demo/pricing", 6, 500, &scope).unwrap();
    assert_eq!(impact["build_impact"], json!([]), "{impact}");
    assert_eq!(
        impact["behavioral_impact"],
        json!(["demo/shop"]),
        "{impact}"
    );
    assert_eq!(impact["impacted_repos"], json!(["demo/shop"]), "{impact}");
}

#[test]
fn pr6_interface_member_addition_and_ts_sibling_member_hit_build_impact() {
    let store = SQLiteStore::open_memory().unwrap();
    let f_api = "file:example/api//api.ts";
    let f_web = "file:example/web//web.ts";
    let iface = "scip:scip-typescript npm @example/api 1.0.0 `api.ts`/Options#";
    let iface_jk = "scip-join:scip-typescript npm @example/api `api.ts`/Options#";
    let m_a = "scip:scip-typescript npm @example/api 1.0.0 `api.ts`/Options#a.";
    let m_a_jk = "scip-join:scip-typescript npm @example/api `api.ts`/Options#a.";
    let m_b = "scip:scip-typescript npm @example/api 1.0.0 `api.ts`/Options#b.";
    let m_b_jk = "scip-join:scip-typescript npm @example/api `api.ts`/Options#b.";
    let impl_t = "scip:scip-typescript npm @example/web 1.0.0 `web.ts`/Impl#";

    let base_api = Batch {
        edges: vec![
            Edge::new(
                "repo:example/api",
                "includes",
                f_api,
                json!({"path": "api.ts"}),
            ),
            Edge::new(
                iface,
                "defined_in",
                f_api,
                json!({"path": "api.ts", "range": [0, 0, 0, 7], "position_encoding": 1}),
            ),
            Edge::new(
                m_a,
                "defined_in",
                f_api,
                json!({"path": "api.ts", "range": [1, 2, 1, 3], "position_encoding": 1}),
            ),
        ],
        symbol_meta: vec![
            SymbolMeta {
                symbol: iface.into(),
                join_key: iface_jk.into(),
                kind: 21,
                signature: "interface Options".into(),
                def_file: f_api.into(),
                ast_hash: "h_iface_1".into(),
                ..Default::default()
            },
            SymbolMeta {
                symbol: m_a.into(),
                join_key: m_a_jk.into(),
                kind: 41,
                signature: "a: number".into(),
                enclosing_type: iface_jk.into(),
                def_file: f_api.into(),
                ast_hash: "h_a_1".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let head_api = Batch {
        edges: vec![
            Edge::new(
                "repo:example/api",
                "includes",
                f_api,
                json!({"path": "api.ts"}),
            ),
            Edge::new(
                iface,
                "defined_in",
                f_api,
                json!({"path": "api.ts", "range": [0, 0, 0, 7], "position_encoding": 1}),
            ),
            Edge::new(
                m_a,
                "defined_in",
                f_api,
                json!({"path": "api.ts", "range": [1, 2, 1, 3], "position_encoding": 1}),
            ),
            Edge::new(
                m_b,
                "defined_in",
                f_api,
                json!({"path": "api.ts", "range": [2, 2, 2, 3], "position_encoding": 1}),
            ),
        ],
        symbol_meta: vec![
            SymbolMeta {
                symbol: iface.into(),
                join_key: iface_jk.into(),
                kind: 21,
                signature: "interface Options".into(),
                def_file: f_api.into(),
                ast_hash: "h_iface_2".into(),
                ..Default::default()
            },
            SymbolMeta {
                symbol: m_a.into(),
                join_key: m_a_jk.into(),
                kind: 41,
                signature: "a: number".into(),
                enclosing_type: iface_jk.into(),
                def_file: f_api.into(),
                ast_hash: "h_a_1".into(),
                ..Default::default()
            },
            SymbolMeta {
                symbol: m_b.into(),
                join_key: m_b_jk.into(),
                kind: 41,
                signature: "b: string".into(),
                enclosing_type: iface_jk.into(),
                def_file: f_api.into(),
                ast_hash: "h_b_1".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    // Consumer only references sibling member `Options#a.` (object literal pattern, C-6).
    let web_batch = Batch {
        edges: vec![
            Edge::new(
                "repo:example/web",
                "includes",
                f_web,
                json!({"path": "web.ts"}),
            ),
            Edge::new(
                f_web,
                "references",
                m_a,
                json!({"path": "web.ts", "range": [0, 12, 0, 13], "position_encoding": 1}),
            ),
            Edge::new(impl_t, "implements", iface, json!({"source": "scip"})),
        ],
        ..Default::default()
    };
    let m1 = json!({
        "version": 1, "view": "v1",
        "targets": [
            {"repo": "example/api", "target": "ts", "commit": C1, "status": "indexed", "batch": "b1", "files": {f_api: "a".repeat(64)}, "gaps": []},
            {"repo": "example/web", "target": "ts", "commit": C1, "status": "indexed", "batch": "bw", "pins": {"example/api": C1}, "files": {f_web: "c".repeat(64)}, "gaps": []},
        ]
    });
    let m2 = json!({
        "version": 1, "view": "v2",
        "targets": [
            {"repo": "example/api", "target": "ts", "commit": C2, "status": "indexed", "batch": "b2", "files": {f_api: "b".repeat(64)}, "gaps": []},
            {"repo": "example/web", "target": "ts", "commit": C1, "status": "indexed", "batch": "bw", "pins": {"example/api": C2}, "files": {f_web: "c".repeat(64)}, "gaps": []},
        ]
    });
    store
        .publish(
            "v1",
            &m1,
            &BTreeMap::from([("b1".into(), base_api), ("bw".into(), web_batch)]),
        )
        .unwrap();
    store
        .publish("v2", &m2, &BTreeMap::from([("b2".into(), head_api)]))
        .unwrap();
    let scope = AuthorizedScope::unrestricted_local();

    let res = diff(&store, "v1", "v2", "example/api", 6, 500, &scope).unwrap();
    assert_eq!(res["build_impact"], json!(["example/web"]), "{res}");
}

#[test]
fn pr6_c7_truncated_sig_and_access_modifier_narrowing_promote_to_build_impact() {
    let store = SQLiteStore::open_memory().unwrap();
    let f_api = "file:example/api//api.ts";
    let f_web = "file:example/web//web.ts";
    let trunc_fn = "scip:scip-typescript npm @example/api 1.0.0 `api.ts`/infer().";
    let trunc_jk = "scip-join:scip-typescript npm @example/api `api.ts`/infer().";
    let mod_fn = "scip:scip-typescript npm @example/api 1.0.0 `api.ts`/Cls#foo().";
    let mod_jk = "scip-join:scip-typescript npm @example/api `api.ts`/Cls#foo().";

    let b1 = Batch {
        edges: vec![
            Edge::new(
                "repo:example/api",
                "includes",
                f_api,
                json!({"path": "api.ts"}),
            ),
            Edge::new(
                trunc_fn,
                "defined_in",
                f_api,
                json!({"path": "api.ts", "range": [0, 0, 0, 5]}),
            ),
            Edge::new(
                mod_fn,
                "defined_in",
                f_api,
                json!({"path": "api.ts", "range": [5, 0, 5, 3]}),
            ),
        ],
        symbol_meta: vec![
            SymbolMeta {
                symbol: trunc_fn.into(),
                join_key: trunc_jk.into(),
                kind: 17,
                signature: "function infer(): { a: number; ... }".into(),
                doc_sig: "function infer(): { a: number; ... }".into(),
                def_file: f_api.into(),
                ast_hash: "t1".into(),
                sig_truncated: true,
                ..Default::default()
            },
            SymbolMeta {
                symbol: mod_fn.into(),
                join_key: mod_jk.into(),
                kind: 26,
                signature: "method foo(): void".into(),
                def_file: f_api.into(),
                ast_hash: "m1".into(),
                access_modifier: "public".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let b2 = Batch {
        edges: b1.edges.clone(),
        symbol_meta: vec![
            SymbolMeta {
                symbol: trunc_fn.into(),
                join_key: trunc_jk.into(),
                kind: 17,
                signature: "function infer(): { a: number; ... }".into(),
                doc_sig: "function infer(): { a: number; ... }".into(),
                def_file: f_api.into(),
                ast_hash: "t2".into(), // body changed on truncated sig -> build_impact
                sig_truncated: true,
                ..Default::default()
            },
            SymbolMeta {
                symbol: mod_fn.into(),
                join_key: mod_jk.into(),
                kind: 26,
                signature: "method foo(): void".into(),
                def_file: f_api.into(),
                ast_hash: "m1".into(),
                access_modifier: "public".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let b3 = Batch {
        edges: b1.edges.clone(),
        symbol_meta: vec![
            b1.symbol_meta[0].clone(),
            SymbolMeta {
                symbol: mod_fn.into(),
                join_key: mod_jk.into(),
                kind: 26,
                signature: "method foo(): void".into(), // SCIP sig unchanged!
                def_file: f_api.into(),
                ast_hash: "m2".into(),
                access_modifier: "private".into(), // Tree-sitter narrowed public -> private!
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let bw = Batch {
        edges: vec![
            Edge::new(
                "repo:example/web",
                "includes",
                f_web,
                json!({"path": "web.ts"}),
            ),
            Edge::new(
                f_web,
                "references",
                trunc_fn,
                json!({"path": "web.ts", "range": [0, 0, 0, 5]}),
            ),
            Edge::new(
                f_web,
                "references",
                mod_fn,
                json!({"path": "web.ts", "range": [1, 0, 1, 3]}),
            ),
        ],
        ..Default::default()
    };
    let mk_m = |view: &str, commit: &str, api_b: &str, fsha: &str| {
        json!({
            "version": 1, "view": view,
            "targets": [
                {"repo": "example/api", "target": "ts", "commit": commit, "status": "indexed", "batch": api_b, "files": {f_api: fsha}, "gaps": []},
                {"repo": "example/web", "target": "ts", "commit": C1, "status": "indexed", "batch": "bw", "pins": {"example/api": commit}, "files": {f_web: "w".repeat(64)}, "gaps": []},
            ]
        })
    };
    store
        .publish(
            "v1",
            &mk_m("v1", C1, "b1", &"1".repeat(64)),
            &BTreeMap::from([("b1".into(), b1), ("bw".into(), bw)]),
        )
        .unwrap();
    store
        .publish(
            "v2",
            &mk_m("v2", C2, "b2", &"2".repeat(64)),
            &BTreeMap::from([("b2".into(), b2)]),
        )
        .unwrap();
    store
        .publish(
            "v3",
            &mk_m("v3", C3, "b3", &"3".repeat(64)),
            &BTreeMap::from([("b3".into(), b3)]),
        )
        .unwrap();
    let scope = AuthorizedScope::unrestricted_local();

    let trunc_diff = diff(&store, "v1", "v2", "example/api", 6, 500, &scope).unwrap();
    assert_eq!(
        trunc_diff["build_impact"],
        json!(["example/web"]),
        "{trunc_diff}"
    );

    let mod_diff = diff(&store, "v1", "v3", "example/api", 6, 500, &scope).unwrap();
    assert_eq!(
        mod_diff["build_impact"],
        json!(["example/web"]),
        "{mod_diff}"
    );
}

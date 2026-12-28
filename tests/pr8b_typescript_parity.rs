//! PR 8b contract tests: TypeScript parity with `tsserver` on `scip-typescript` indexes.
//! Covers:
//! 1. `new Class()` constructor refs (explicit & implicit constructors, capsule, pins, B5).
//! 2. Sibling `implements` traversal strictly gated on `is_reference: true` (Go preserved).
//! 3. Tree-sitter `interface extends` emitting `"ts-extends"` `implements` edges & member linkage.
//! 4. `ANONYMOUS_STRUCTURAL_SYMBOL` and 1-hop/2-hop `UNLINKED_OBJECT_LITERAL` gaps (incl. digit-ending props & B5).

use linchpin::auth::AuthorizedScope;
use linchpin::ingestion::ingest;
use linchpin::model::{sha256_hex, symbol_join_key, Batch, Edge, SymbolMeta};
use linchpin::primitives::{capsule, CapsuleOptions};
use linchpin::search::{run_refs, RefsRequest};
use linchpin::store::{SQLiteStore, Store};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Command;
use tempfile::TempDir;

const C1: &str = "1111111111111111111111111111111111111111";
const C2: &str = "2222222222222222222222222222222222222222";
const C3: &str = "3333333333333333333333333333333333333333";
const FSHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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

fn enc_doc(rel: &str, occs: &[Vec<u8>], syms: &[Vec<u8>]) -> Vec<u8> {
    let mut doc = Vec::new();
    push_len(&mut doc, 1, rel.as_bytes());
    for o in occs {
        push_len(&mut doc, 2, o);
    }
    for s in syms {
        push_len(&mut doc, 3, s);
    }
    push_len(&mut doc, 4, b"typescript");
    push_varint(&mut doc, 6, 2); // UTF-16 position encoding
    doc
}

fn enc_ts_index(docs: &[Vec<u8>]) -> Vec<u8> {
    let mut tool = Vec::new();
    push_len(&mut tool, 1, b"scip-typescript");
    push_len(&mut tool, 2, b"0.6.2");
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

fn enc_sym_info_minimal(sym: &str) -> Vec<u8> {
    let mut b = Vec::new();
    push_len(&mut b, 1, sym.as_bytes());
    b
}

fn refs_req<'a>(
    view: &'a str,
    repo: &'a str,
    file: &'a str,
    line: usize,
    column: usize,
) -> RefsRequest<'a> {
    RefsRequest {
        view,
        repo,
        file,
        line,
        column,
        encoding: None,
        limit: 50,
        cursor: None,
    }
}

fn sym_meta(symbol: &str, def_file: &str) -> SymbolMeta {
    SymbolMeta {
        symbol: symbol.to_string(),
        join_key: symbol_join_key(symbol),
        kind: 0,
        signature: String::new(),
        doc_sig: String::new(),
        enclosing_type: String::new(),
        method_name: String::new(),
        embedded_types: Vec::new(),
        def_file: def_file.to_string(),
        ast_hash: String::new(),
        access_modifier: String::new(),
        sig_truncated: false,
    }
}

fn gap_codes(res: &Value) -> BTreeSet<String> {
    res["gaps"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|g| g.get("code").and_then(Value::as_str).map(String::from))
        .collect()
}

#[test]
fn pr8b_ts_class_new_constructor_refs_explicit_and_implicit_and_pins() {
    let store = SQLiteStore::open_memory().unwrap();
    let box_sym = "scip:scip-typescript npm @acme/lib 1.0.0 `lib.ts`/Box#";
    let box_ctor = "scip:scip-typescript npm @acme/lib 1.0.0 `lib.ts`/Box#`<constructor>`().";
    let imp_sym = "scip:scip-typescript npm @acme/lib 1.0.0 `lib.ts`/ImplicitBox#";
    let imp_ctor =
        "scip:scip-typescript npm @acme/lib 1.0.0 `lib.ts`/ImplicitBox#`<constructor>`().";
    let f_lib = "file:acme/lib//lib.ts";
    let f_app = "file:acme/app//app.ts";
    let f_unpinned = "file:acme/unpinned//u.ts";
    let f_secret = "file:acme/secret//s.ts";

    let lib_edges = vec![
        Edge::new(
            "repo:acme/lib",
            "includes",
            f_lib,
            json!({"path": "lib.ts"}),
        ),
        Edge::new(
            box_sym,
            "defined_in",
            f_lib,
            json!({"path": "lib.ts", "range": [0, 13, 0, 16], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            box_ctor,
            "defined_in",
            f_lib,
            json!({"path": "lib.ts", "range": [1, 2, 1, 13], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            imp_sym,
            "defined_in",
            f_lib,
            json!({"path": "lib.ts", "range": [4, 13, 4, 24], "position_encoding": 2, "roles": 1}),
        ),
        // Intentionally NO defined_in edge for imp_ctor (implicit/inherited constructor).
    ];
    let app_edges = vec![
        Edge::new(
            "repo:acme/app",
            "includes",
            f_app,
            json!({"path": "app.ts"}),
        ),
        Edge::new(
            f_app,
            "references",
            box_ctor,
            json!({"path": "app.ts", "range": [2, 12, 2, 15], "position_encoding": 2, "roles": 0}),
        ),
        Edge::new(
            f_app,
            "references",
            imp_ctor,
            json!({"path": "app.ts", "range": [3, 12, 3, 23], "position_encoding": 2, "roles": 0}),
        ),
    ];
    let unpinned_edges = vec![
        Edge::new(
            "repo:acme/unpinned",
            "includes",
            f_unpinned,
            json!({"path": "u.ts"}),
        ),
        Edge::new(
            f_unpinned,
            "references",
            imp_ctor,
            json!({"path": "u.ts", "range": [5, 8, 5, 19], "position_encoding": 2, "roles": 0}),
        ),
    ];
    let secret_edges = vec![
        Edge::new(
            "repo:acme/secret",
            "includes",
            f_secret,
            json!({"path": "s.ts"}),
        ),
        Edge::new(
            f_secret,
            "references",
            box_ctor,
            json!({"path": "s.ts", "range": [8, 4, 8, 7], "position_encoding": 2, "roles": 0}),
        ),
    ];

    let manifest = json!({
        "version": 1,
        "view": "v_ctor",
        "targets": [
            {"repo": "acme/lib", "target": "ts", "commit": C1, "status": "indexed", "verified": true, "batch": "b_lib", "files": {f_lib: FSHA}, "gaps": []},
            {"repo": "acme/app", "target": "ts", "commit": C2, "status": "indexed", "verified": true, "batch": "b_app", "files": {f_app: FSHA}, "pins": {"acme/lib": C1}, "gaps": []},
            {"repo": "acme/secret", "target": "ts", "commit": C3, "status": "indexed", "verified": true, "batch": "b_sec", "files": {f_secret: FSHA}, "pins": {"acme/lib": C1}, "gaps": []}
        ]
    });
    store
        .publish(
            "v_ctor",
            &manifest,
            &BTreeMap::from([
                (
                    "b_lib".into(),
                    Batch {
                        edges: lib_edges.clone(),
                        ..Default::default()
                    },
                ),
                (
                    "b_app".into(),
                    Batch {
                        edges: app_edges.clone(),
                        ..Default::default()
                    },
                ),
                (
                    "b_sec".into(),
                    Batch {
                        edges: secret_edges,
                        ..Default::default()
                    },
                ),
            ]),
        )
        .unwrap();

    // Restricted caller allowed acme/lib and acme/app, NOT acme/secret.
    let scope = AuthorizedScope::from_repos(BTreeSet::from([
        "acme/lib".to_string(),
        "acme/app".to_string(),
    ]));
    let r_box = run_refs(
        &store,
        &refs_req("v_ctor", "acme/lib", "lib.ts", 1, 14),
        &scope,
    )
    .unwrap();
    assert_eq!(r_box["coverage"], "indexed_scope", "{r_box}");
    let rows = r_box["results"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "secret ctor ref must stay hidden: {r_box}");
    assert_eq!(rows[0]["file"], "app.ts");
    assert_eq!(rows[0]["line"], 3);
    assert_eq!(rows[0]["relation"], "constructor");
    assert!(!r_box.to_string().contains("secret"), "B5 leak: {r_box}");

    // Unrestricted sees both acme/app and acme/secret constructor calls for Box.
    let all_scope = AuthorizedScope::unrestricted_local();
    let r_box_all = run_refs(
        &store,
        &refs_req("v_ctor", "acme/lib", "lib.ts", 1, 14),
        &all_scope,
    )
    .unwrap();
    assert_eq!(r_box_all["coverage"], "indexed_scope", "{r_box_all}");
    assert_eq!(
        r_box_all["results"].as_array().unwrap().len(),
        2,
        "{r_box_all}"
    );

    // Implicit constructor (no defined_in for `<constructor>`().) resolves via class owner!
    let r_imp = run_refs(
        &store,
        &refs_req("v_ctor", "acme/lib", "lib.ts", 5, 14),
        &scope,
    )
    .unwrap();
    assert_eq!(r_imp["coverage"], "indexed_scope", "{r_imp}");
    let irows = r_imp["results"].as_array().unwrap();
    assert_eq!(irows.len(), 1, "{r_imp}");
    assert_eq!(irows[0]["file"], "app.ts");
    assert_eq!(irows[0]["line"], 4);
    assert_eq!(irows[0]["relation"], "constructor");

    // Capsule includes constructor callers too.
    let cap = capsule(
        &store,
        &CapsuleOptions {
            view: "v_ctor",
            focus: "acme/lib/lib.ts:5:14",
            radius_hops: 1,
            max_tokens: 4000,
            include: None,
            workspace_root: None,
            presubmit_policy: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(cap["coverage"], "indexed_scope", "{cap}");
    let callers = cap["verified_callers"].as_array().unwrap();
    assert!(
        callers
            .iter()
            .any(|c| c["file"] == "app.ts" && c["relation"] == "constructor"),
        "capsule missing constructor caller: {cap}"
    );

    // Cross-repo unpinned constructor call must emit UNVERIFIED_BINDING (fail closed).
    let manifest_unp = json!({
        "version": 1,
        "view": "v_ctor_unp",
        "targets": [
            {"repo": "acme/lib", "target": "ts", "commit": C1, "status": "indexed", "verified": true, "batch": "b_lib2", "files": {f_lib: FSHA}, "gaps": []},
            {"repo": "acme/unpinned", "target": "ts", "commit": C2, "status": "indexed", "verified": true, "batch": "b_unp", "files": {f_unpinned: FSHA}, "gaps": []}
        ]
    });
    store
        .publish(
            "v_ctor_unp",
            &manifest_unp,
            &BTreeMap::from([
                (
                    "b_lib2".into(),
                    Batch {
                        edges: lib_edges,
                        ..Default::default()
                    },
                ),
                (
                    "b_unp".into(),
                    Batch {
                        edges: unpinned_edges,
                        ..Default::default()
                    },
                ),
            ]),
        )
        .unwrap();
    let r_unp = run_refs(
        &store,
        &refs_req("v_ctor_unp", "acme/lib", "lib.ts", 5, 14),
        &all_scope,
    )
    .unwrap();
    assert_eq!(r_unp["coverage"], "partial", "{r_unp}");
    assert!(gap_codes(&r_unp).contains("UNVERIFIED_BINDING"), "{r_unp}");
}

#[test]
fn pr8b_ts_sibling_implements_only_for_is_reference_true() {
    let store = SQLiteStore::open_memory().unwrap();
    let f_ts = "file:acme/ts//drivers.ts";
    let ts_iface = "scip:scip-typescript npm @acme/ts 1.0.0 `drivers.ts`/Driver#";
    let ts_iface_m = "scip:scip-typescript npm @acme/ts 1.0.0 `drivers.ts`/Driver#run().";
    let ts_a = "scip:scip-typescript npm @acme/ts 1.0.0 `drivers.ts`/ImplA#";
    let ts_a_m = "scip:scip-typescript npm @acme/ts 1.0.0 `drivers.ts`/ImplA#run().";
    let ts_b = "scip:scip-typescript npm @acme/ts 1.0.0 `drivers.ts`/ImplB#";
    let ts_b_m = "scip:scip-typescript npm @acme/ts 1.0.0 `drivers.ts`/ImplB#run().";

    let f_go = "file:acme/go//drivers.go";
    let go_iface_m = "scip:scip-go gomod example.com/g v1.0.0 `example.com/g`/Runner#Run().";
    let go_a_m = "scip:scip-go gomod example.com/g v1.0.0 `example.com/g`/GoA#Run().";
    let go_b_m = "scip:scip-go gomod example.com/g v1.0.0 `example.com/g`/GoB#Run().";

    let ts_edges = vec![
        Edge::new(
            "repo:acme/ts",
            "includes",
            f_ts,
            json!({"path": "drivers.ts"}),
        ),
        Edge::new(
            ts_iface,
            "defined_in",
            f_ts,
            json!({"path": "drivers.ts", "range": [0, 0, 0, 6], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            ts_iface_m,
            "defined_in",
            f_ts,
            json!({"path": "drivers.ts", "range": [1, 2, 1, 5], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            ts_a,
            "defined_in",
            f_ts,
            json!({"path": "drivers.ts", "range": [4, 0, 4, 5], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            ts_a_m,
            "defined_in",
            f_ts,
            json!({"path": "drivers.ts", "range": [5, 2, 5, 5], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            ts_b,
            "defined_in",
            f_ts,
            json!({"path": "drivers.ts", "range": [8, 0, 8, 5], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            ts_b_m,
            "defined_in",
            f_ts,
            json!({"path": "drivers.ts", "range": [9, 2, 9, 5], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            f_ts,
            "references",
            ts_b_m,
            json!({"path": "drivers.ts", "range": [12, 6, 12, 9], "position_encoding": 2, "roles": 0}),
        ),
        // is_reference = true (scip-typescript convention).
        Edge::new(
            ts_a,
            "implements",
            ts_iface,
            json!({"source": "scip", "is_reference": true}),
        ),
        Edge::new(
            ts_b,
            "implements",
            ts_iface,
            json!({"source": "scip", "is_reference": true}),
        ),
        Edge::new(
            ts_a_m,
            "implements",
            ts_iface_m,
            json!({"source": "scip", "is_reference": true}),
        ),
        Edge::new(
            ts_b_m,
            "implements",
            ts_iface_m,
            json!({"source": "scip", "is_reference": true}),
        ),
    ];
    let go_edges = vec![
        Edge::new(
            "repo:acme/go",
            "includes",
            f_go,
            json!({"path": "drivers.go"}),
        ),
        Edge::new(
            go_iface_m,
            "defined_in",
            f_go,
            json!({"path": "drivers.go", "range": [1, 1, 1, 4], "position_encoding": 1, "roles": 1}),
        ),
        Edge::new(
            go_a_m,
            "defined_in",
            f_go,
            json!({"path": "drivers.go", "range": [5, 1, 5, 4], "position_encoding": 1, "roles": 1}),
        ),
        Edge::new(
            go_b_m,
            "defined_in",
            f_go,
            json!({"path": "drivers.go", "range": [9, 1, 9, 4], "position_encoding": 1, "roles": 1}),
        ),
        Edge::new(
            f_go,
            "references",
            go_b_m,
            json!({"path": "drivers.go", "range": [12, 6, 12, 9], "position_encoding": 1, "roles": 0}),
        ),
        // is_reference = false (scip-go convention: must NOT sibling-bounce).
        Edge::new(
            go_a_m,
            "implements",
            go_iface_m,
            json!({"source": "scip", "is_reference": false}),
        ),
        Edge::new(
            go_b_m,
            "implements",
            go_iface_m,
            json!({"source": "scip", "is_reference": false}),
        ),
    ];
    let manifest = json!({
        "version": 1,
        "view": "v_sib",
        "targets": [
            {"repo": "acme/ts", "target": "ts", "commit": C1, "status": "indexed", "verified": true, "batch": "b_ts", "files": {f_ts: FSHA}, "gaps": []},
            {"repo": "acme/go", "target": "go", "commit": C2, "status": "indexed", "verified": true, "batch": "b_go", "files": {f_go: FSHA}, "gaps": []}
        ]
    });
    store
        .publish(
            "v_sib",
            &manifest,
            &BTreeMap::from([
                (
                    "b_ts".into(),
                    Batch {
                        edges: ts_edges,
                        ..Default::default()
                    },
                ),
                (
                    "b_go".into(),
                    Batch {
                        edges: go_edges,
                        ..Default::default()
                    },
                ),
            ]),
        )
        .unwrap();

    let scope = AuthorizedScope::unrestricted_local();
    // TS method query finds interface + sibling method def + sibling method ref.
    let r_ts = run_refs(
        &store,
        &refs_req("v_sib", "acme/ts", "drivers.ts", 6, 3),
        &scope,
    )
    .unwrap();
    assert_eq!(r_ts["coverage"], "indexed_scope", "{r_ts}");
    let ts_syms: BTreeSet<&str> = r_ts["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["symbol"].as_str())
        .collect();
    assert!(ts_syms.contains(ts_iface_m), "missing iface method: {r_ts}");
    assert!(ts_syms.contains(ts_b_m), "missing sibling method: {r_ts}");
    assert!(
        r_ts["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["line"] == 13),
        "missing sibling ref at line 13: {r_ts}"
    );

    // TS type query does NOT bounce to unrelated sibling ImplB#.
    let r_ts_type = run_refs(
        &store,
        &refs_req("v_sib", "acme/ts", "drivers.ts", 5, 1),
        &scope,
    )
    .unwrap();
    let type_syms: BTreeSet<&str> = r_ts_type["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["symbol"].as_str())
        .collect();
    assert!(
        !type_syms.contains(ts_b),
        "type query must not sibling-bounce: {r_ts_type}"
    );

    // Go method query with is_reference: false must NOT sibling-bounce to GoB#Run().
    let r_go = run_refs(
        &store,
        &refs_req("v_sib", "acme/go", "drivers.go", 6, 2),
        &scope,
    )
    .unwrap();
    let go_syms: BTreeSet<&str> = r_go["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["symbol"].as_str())
        .collect();
    assert!(go_syms.contains(go_iface_m), "{r_go}");
    assert!(
        !go_syms.contains(go_b_m),
        "Go is_reference=false must not sibling-bounce: {r_go}"
    );
}

#[test]
fn pr8b_ts_interface_extends_emits_implements_and_links_members() {
    let dir = TempDir::new().unwrap();
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();

    let base_src = "export interface BaseOptions {\n  readonly poolSize?: number\n}\n";
    let sub_src = "import type { BaseOptions } from \"./BaseOptions\"\nexport interface SubOptions extends BaseOptions {\n  readonly poolSize?: never\n}\n";
    let other_src = "import type { BaseOptions } from \"./BaseOptions\"\nexport interface OtherOptions extends BaseOptions {\n  readonly poolSize?: number\n}\n";
    let use_src = "import type { OtherOptions } from \"./OtherOptions\"\nexport function cfg(o: OtherOptions) { return o.poolSize }\n";

    fs::write(src_dir.join("BaseOptions.ts"), base_src).unwrap();
    fs::write(src_dir.join("SubOptions.ts"), sub_src).unwrap();
    fs::write(src_dir.join("OtherOptions.ts"), other_src).unwrap();
    fs::write(src_dir.join("use.ts"), use_src).unwrap();

    let base_t = "scip-typescript npm @acme/opts 1.0.0 `BaseOptions.ts`/BaseOptions#";
    let base_p = "scip-typescript npm @acme/opts 1.0.0 `BaseOptions.ts`/BaseOptions#poolSize.";
    let sub_t = "scip-typescript npm @acme/opts 1.0.0 `SubOptions.ts`/SubOptions#";
    let sub_p = "scip-typescript npm @acme/opts 1.0.0 `SubOptions.ts`/SubOptions#poolSize.";
    let other_t = "scip-typescript npm @acme/opts 1.0.0 `OtherOptions.ts`/OtherOptions#";
    let other_p = "scip-typescript npm @acme/opts 1.0.0 `OtherOptions.ts`/OtherOptions#poolSize.";

    // Note: SymbolInformation has NO relationships and kind == 0 (matching real scip-typescript 0.6.2).
    let d_base = enc_doc(
        "BaseOptions.ts",
        &[
            enc_occ(&[0, 17, 28], base_t, 1),
            enc_occ(&[1, 11, 19], base_p, 1),
        ],
        &[enc_sym_info_minimal(base_t), enc_sym_info_minimal(base_p)],
    );
    let d_sub = enc_doc(
        "SubOptions.ts",
        &[
            enc_occ(&[1, 17, 27], sub_t, 1),
            enc_occ(&[1, 36, 47], base_t, 0),
            enc_occ(&[2, 11, 19], sub_p, 1),
        ],
        &[enc_sym_info_minimal(sub_t), enc_sym_info_minimal(sub_p)],
    );
    let d_other = enc_doc(
        "OtherOptions.ts",
        &[
            enc_occ(&[1, 17, 29], other_t, 1),
            enc_occ(&[1, 38, 49], base_t, 0),
            enc_occ(&[2, 11, 19], other_p, 1),
        ],
        &[enc_sym_info_minimal(other_t), enc_sym_info_minimal(other_p)],
    );
    let d_use = enc_doc(
        "use.ts",
        &[
            enc_occ(&[1, 23, 35], other_t, 0),
            enc_occ(&[1, 48, 56], other_p, 0),
        ],
        &[],
    );
    let scip_bytes = enc_ts_index(&[d_base, d_sub, d_other, d_use]);
    let scip_path = dir.path().join("index.scip");
    fs::write(&scip_path, &scip_bytes).unwrap();

    let manifest = json!({
        "view": "v_ext",
        "targets": [{
            "repo": "acme/opts",
            "commit": C1,
            "target": "ts",
            "indexer": "scip-typescript",
            "status": "indexed",
            "verified": true,
            "scip": "index.scip",
            "sha256": sha256_hex(&scip_bytes),
            "sources": "src",
            "checksums": {
                "BaseOptions.ts": sha256_hex(base_src.as_bytes()),
                "SubOptions.ts": sha256_hex(sub_src.as_bytes()),
                "OtherOptions.ts": sha256_hex(other_src.as_bytes()),
                "use.ts": sha256_hex(use_src.as_bytes()),
            }
        }]
    });
    let manifest_path = dir.path().join("manifest.json");
    fs::write(&manifest_path, manifest.to_string()).unwrap();

    let store = SQLiteStore::open_memory().unwrap();
    let ing = ingest(&store, &manifest_path, None).unwrap();
    assert!(ing["gaps"].as_array().unwrap().is_empty(), "{ing}");

    let scope = AuthorizedScope::unrestricted_local();
    let res = run_refs(
        &store,
        &refs_req("v_ext", "acme/opts", "SubOptions.ts", 3, 12),
        &scope,
    )
    .unwrap();
    assert_eq!(res["coverage"], "indexed_scope", "{res}");
    let syms: BTreeSet<&str> = res["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["symbol"].as_str())
        .collect();
    assert!(
        syms.contains(&format!("scip:{base_p}") as &str),
        "missing base poolSize: {res}"
    );
    assert!(
        syms.contains(&format!("scip:{other_p}") as &str),
        "missing sibling poolSize: {res}"
    );
    assert!(
        res["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["file"] == "use.ts" && r["line"] == 2),
        "missing sibling ref in use.ts: {res}"
    );
}

#[test]
fn pr8b_ts_anonymous_and_unlinked_object_literal_gaps_and_b5() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("pr8b.sqlite");
    let db = db_path.to_str().unwrap();
    let store = SQLiteStore::open(db).unwrap();

    let f_post = "file:acme/app//Post.ts";
    let f_hop1 = "file:acme/app//hop1.ts";
    let f_e2 = "file:acme/app//TestEntity2.ts";
    let f_e1 = "file:acme/app//TestEntity1.ts";
    let f_test = "file:acme/app//test.ts";
    let f_anon = "file:acme/app//anon.ts";
    let f_sec = "file:acme/secret//sec.ts";

    let s_post = "scip:scip-typescript npm @acme/app 1.0.0 `Post.ts`/Post#";
    let s_post_id = "scip:scip-typescript npm @acme/app 1.0.0 `Post.ts`/Post#id.";
    let s_post_clean = "scip:scip-typescript npm @acme/app 1.0.0 `Post.ts`/Post#cleanProp.";
    let s_id0 = "scip:scip-typescript npm @acme/app 1.0.0 `hop1.ts`/id0:";

    let s_e2 = "scip:scip-typescript npm @acme/app 1.0.0 `TestEntity2.ts`/TestEntity2#";
    let s_e2_e3 = "scip:scip-typescript npm @acme/app 1.0.0 `TestEntity2.ts`/TestEntity2#Entity3.";
    let s_e1 = "scip:scip-typescript npm @acme/app 1.0.0 `TestEntity1.ts`/TestEntity1#";
    let s_e30 = "scip:scip-typescript npm @acme/app 1.0.0 `test.ts`/Entity30:";

    let s_anon_key = "scip:scip-typescript npm @acme/app 1.0.0 `anon.ts`/id1:";
    let s_tlit =
        "scip:scip-typescript npm @acme/app 1.0.0 `anon.ts`/buildSqlTag().typeLiteral4:query.";

    let s_sec_clean = "scip:scip-typescript npm @acme/secret 1.0.0 `sec.ts`/cleanProp0:";

    let app_edges = vec![
        Edge::new(
            "repo:acme/app",
            "includes",
            f_post,
            json!({"path": "Post.ts"}),
        ),
        Edge::new(
            "repo:acme/app",
            "includes",
            f_hop1,
            json!({"path": "hop1.ts"}),
        ),
        Edge::new(
            "repo:acme/app",
            "includes",
            f_e2,
            json!({"path": "TestEntity2.ts"}),
        ),
        Edge::new(
            "repo:acme/app",
            "includes",
            f_e1,
            json!({"path": "TestEntity1.ts"}),
        ),
        Edge::new(
            "repo:acme/app",
            "includes",
            f_test,
            json!({"path": "test.ts"}),
        ),
        Edge::new(
            "repo:acme/app",
            "includes",
            f_anon,
            json!({"path": "anon.ts"}),
        ),
        Edge::new(
            s_post,
            "defined_in",
            f_post,
            json!({"path": "Post.ts", "range": [0, 0, 0, 4], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            s_post_id,
            "defined_in",
            f_post,
            json!({"path": "Post.ts", "range": [1, 2, 1, 4], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            s_post_clean,
            "defined_in",
            f_post,
            json!({"path": "Post.ts", "range": [2, 2, 2, 11], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            f_hop1,
            "references",
            s_post,
            json!({"path": "hop1.ts", "range": [0, 0, 0, 4], "position_encoding": 2, "roles": 0}),
        ),
        Edge::new(
            s_id0,
            "defined_in",
            f_hop1,
            json!({"path": "hop1.ts", "range": [1, 2, 1, 4], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            s_e2,
            "defined_in",
            f_e2,
            json!({"path": "TestEntity2.ts", "range": [0, 0, 0, 11], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            s_e2_e3,
            "defined_in",
            f_e2,
            json!({"path": "TestEntity2.ts", "range": [1, 2, 1, 9], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            s_e1,
            "defined_in",
            f_e1,
            json!({"path": "TestEntity1.ts", "range": [0, 0, 0, 11], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            f_e1,
            "references",
            s_e2,
            json!({"path": "TestEntity1.ts", "range": [1, 2, 1, 13], "position_encoding": 2, "roles": 0}),
        ),
        Edge::new(
            f_test,
            "references",
            s_e1,
            json!({"path": "test.ts", "range": [0, 2, 0, 13], "position_encoding": 2, "roles": 0}),
        ),
        Edge::new(
            s_e30,
            "defined_in",
            f_test,
            json!({"path": "test.ts", "range": [2, 4, 2, 11], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            s_anon_key,
            "defined_in",
            f_anon,
            json!({"path": "anon.ts", "range": [0, 0, 0, 2], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            s_tlit,
            "defined_in",
            f_anon,
            json!({"path": "anon.ts", "range": [1, 0, 1, 5], "position_encoding": 2, "roles": 1}),
        ),
    ];
    let app_meta = vec![
        sym_meta(s_post, f_post),
        sym_meta(s_post_id, f_post),
        sym_meta(s_post_clean, f_post),
        sym_meta(s_id0, f_hop1),
        sym_meta(s_e2, f_e2),
        sym_meta(s_e2_e3, f_e2),
        sym_meta(s_e1, f_e1),
        sym_meta(s_e30, f_test),
        sym_meta(s_anon_key, f_anon),
        sym_meta(s_tlit, f_anon),
    ];
    let sec_edges = vec![
        Edge::new(
            "repo:acme/secret",
            "includes",
            f_sec,
            json!({"path": "sec.ts"}),
        ),
        Edge::new(
            f_sec,
            "references",
            s_post,
            json!({"path": "sec.ts", "range": [0, 0, 0, 4], "position_encoding": 2, "roles": 0}),
        ),
        Edge::new(
            s_sec_clean,
            "defined_in",
            f_sec,
            json!({"path": "sec.ts", "range": [1, 2, 1, 11], "position_encoding": 2, "roles": 1}),
        ),
    ];
    let sec_meta = vec![sym_meta(s_sec_clean, f_sec)];
    let manifest = json!({
        "version": 1,
        "view": "v_obj",
        "targets": [
            {"repo": "acme/app", "target": "ts", "commit": C1, "status": "indexed", "verified": true, "batch": "b_app",
             "files": {f_post: FSHA, f_hop1: FSHA, f_e2: FSHA, f_e1: FSHA, f_test: FSHA, f_anon: FSHA}, "gaps": []},
            {"repo": "acme/secret", "target": "ts", "commit": C2, "status": "indexed", "verified": true, "batch": "b_sec",
             "files": {f_sec: FSHA}, "pins": {"acme/app": C1}, "gaps": []}
        ]
    });
    store
        .publish(
            "v_obj",
            &manifest,
            &BTreeMap::from([
                (
                    "b_app".into(),
                    Batch {
                        edges: app_edges,
                        symbol_meta: app_meta,
                        ..Default::default()
                    },
                ),
                (
                    "b_sec".into(),
                    Batch {
                        edges: sec_edges,
                        symbol_meta: sec_meta,
                        ..Default::default()
                    },
                ),
            ]),
        )
        .unwrap();

    let restricted = AuthorizedScope::from_repos(BTreeSet::from(["acme/app".to_string()]));
    let bin = env!("CARGO_BIN_EXE_linchpin");

    // 4A: Direct query on `id1:` -> ANONYMOUS_STRUCTURAL_SYMBOL, exit 3.
    let out_a = Command::new(bin)
        .env("LINCHPIN_DB", db)
        .args([
            "refs",
            "--view",
            "v_obj",
            "--repo",
            "acme/app",
            "--file",
            "anon.ts",
            "--line",
            "1",
            "--column",
            "1",
            "--require-complete",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_a.status.code(),
        Some(3),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out_a.stdout),
        String::from_utf8_lossy(&out_a.stderr)
    );
    let body_a: Value = serde_json::from_slice(&out_a.stdout).unwrap();
    assert!(
        gap_codes(&body_a).contains("ANONYMOUS_STRUCTURAL_SYMBOL"),
        "{body_a}"
    );

    // 4A: Direct query on `typeLiteral4:query.` -> ANONYMOUS_STRUCTURAL_SYMBOL, exit 3.
    let r_tl = run_refs(
        &store,
        &refs_req("v_obj", "acme/app", "anon.ts", 2, 1),
        &restricted,
    )
    .unwrap();
    assert_eq!(r_tl["coverage"], "partial", "{r_tl}");
    assert!(
        gap_codes(&r_tl).contains("ANONYMOUS_STRUCTURAL_SYMBOL"),
        "{r_tl}"
    );

    // 4B (1-hop): Post#id. sees id0: in hop1.ts -> UNLINKED_OBJECT_LITERAL, exit 3.
    let out_1 = Command::new(bin)
        .env("LINCHPIN_DB", db)
        .args([
            "refs",
            "--view",
            "v_obj",
            "--repo",
            "acme/app",
            "--file",
            "Post.ts",
            "--line",
            "2",
            "--column",
            "3",
            "--require-complete",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_1.status.code(),
        Some(3),
        "stdout={}",
        String::from_utf8_lossy(&out_1.stdout)
    );
    let body_1: Value = serde_json::from_slice(&out_1.stdout).unwrap();
    assert!(
        gap_codes(&body_1).contains("UNLINKED_OBJECT_LITERAL"),
        "{body_1}"
    );

    // 4B (2-hop, digit-ending prop name `Entity3` -> `Entity30:`): UNLINKED_OBJECT_LITERAL.
    let r_2 = run_refs(
        &store,
        &refs_req("v_obj", "acme/app", "TestEntity2.ts", 2, 3),
        &restricted,
    )
    .unwrap();
    assert_eq!(r_2["coverage"], "partial", "{r_2}");
    assert!(gap_codes(&r_2).contains("UNLINKED_OBJECT_LITERAL"), "{r_2}");

    // Clean property under restricted scope (denied repo has cleanProp0:) -> indexed_scope, zero B5 leak!
    let r_clean = run_refs(
        &store,
        &refs_req("v_obj", "acme/app", "Post.ts", 3, 3),
        &restricted,
    )
    .unwrap();
    assert_eq!(r_clean["coverage"], "indexed_scope", "{r_clean}");
    assert!(r_clean["gaps"].as_array().unwrap().is_empty(), "{r_clean}");
    assert!(
        !r_clean.to_string().contains("secret") && !r_clean.to_string().contains("sec.ts"),
        "B5 leak: {r_clean}"
    );

    // Unrestricted caller DOES see cleanProp0: in acme/secret -> UNLINKED_OBJECT_LITERAL.
    let all_scope = AuthorizedScope::unrestricted_local();
    let r_clean_all = run_refs(
        &store,
        &refs_req("v_obj", "acme/app", "Post.ts", 3, 3),
        &all_scope,
    )
    .unwrap();
    assert_eq!(r_clean_all["coverage"], "partial", "{r_clean_all}");
    assert!(
        gap_codes(&r_clean_all).contains("UNLINKED_OBJECT_LITERAL"),
        "{r_clean_all}"
    );
}

#[test]
fn pr8b_ts_same_file_overloads_resolve_and_include_sibling_overloads_while_cross_file_stays_ambiguous(
) {
    let store = SQLiteStore::open_memory().unwrap();
    let f_repo = "file:acme/app//Repo.ts";
    let f_app = "file:acme/app//app.ts";
    let f_a = "file:acme/app//a.ts";
    let f_b = "file:acme/app//b.ts";
    let s_save = "scip:scip-typescript npm @acme/app 1.0.0 `Repo.ts`/Repo#save().";
    let s_dup = "scip:scip-typescript npm @acme/app 1.0.0 `a.ts`/dup().";

    let edges = vec![
        Edge::new(
            "repo:acme/app",
            "includes",
            f_repo,
            json!({"path": "Repo.ts"}),
        ),
        Edge::new(
            "repo:acme/app",
            "includes",
            f_app,
            json!({"path": "app.ts"}),
        ),
        Edge::new("repo:acme/app", "includes", f_a, json!({"path": "a.ts"})),
        Edge::new("repo:acme/app", "includes", f_b, json!({"path": "b.ts"})),
        // 3 same-file overload declarations of Repo#save().
        Edge::new(
            s_save,
            "defined_in",
            f_repo,
            json!({"path": "Repo.ts", "range": [0, 0, 0, 4], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            s_save,
            "defined_in",
            f_repo,
            json!({"path": "Repo.ts", "range": [1, 0, 1, 4], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            s_save,
            "defined_in",
            f_repo,
            json!({"path": "Repo.ts", "range": [2, 0, 2, 4], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            f_app,
            "references",
            s_save,
            json!({"path": "app.ts", "range": [4, 2, 4, 6], "position_encoding": 2, "roles": 0}),
        ),
        // Cross-file duplicate definition must STILL be AMBIGUOUS_DEFINITION.
        Edge::new(
            s_dup,
            "defined_in",
            f_a,
            json!({"path": "a.ts", "range": [0, 0, 0, 3], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            s_dup,
            "defined_in",
            f_b,
            json!({"path": "b.ts", "range": [0, 0, 0, 3], "position_encoding": 2, "roles": 1}),
        ),
    ];
    let manifest = json!({
        "version": 1,
        "view": "v_ov",
        "targets": [{
            "repo": "acme/app", "target": "ts", "commit": C1, "status": "indexed",
            "verified": true, "batch": "b_ov",
            "files": {f_repo: FSHA, f_app: FSHA, f_a: FSHA, f_b: FSHA}, "gaps": []
        }]
    });
    store
        .publish(
            "v_ov",
            &manifest,
            &BTreeMap::from([(
                "b_ov".into(),
                Batch {
                    edges,
                    ..Default::default()
                },
            )]),
        )
        .unwrap();

    let scope = AuthorizedScope::unrestricted_local();
    let res = run_refs(
        &store,
        &refs_req("v_ov", "acme/app", "Repo.ts", 1, 1),
        &scope,
    )
    .unwrap();
    assert_eq!(res["coverage"], "indexed_scope", "{res}");
    assert!(res["gaps"].as_array().unwrap().is_empty(), "{res}");
    let rows = res["results"].as_array().unwrap();
    assert!(
        rows.iter().any(|r| r["file"] == "app.ts" && r["line"] == 5),
        "missing app.ts:5 call site: {res}"
    );
    assert!(
        rows.iter()
            .any(|r| r["file"] == "Repo.ts" && r["line"] == 2 && r["relation"] == "overload"),
        "missing overload decl line 2: {res}"
    );
    assert!(
        rows.iter()
            .any(|r| r["file"] == "Repo.ts" && r["line"] == 3 && r["relation"] == "overload"),
        "missing overload decl line 3: {res}"
    );

    let r_dup = run_refs(&store, &refs_req("v_ov", "acme/app", "a.ts", 1, 1), &scope).unwrap();
    assert_eq!(r_dup["coverage"], "partial", "{r_dup}");
    assert!(
        gap_codes(&r_dup).contains("AMBIGUOUS_DEFINITION"),
        "{r_dup}"
    );
}

#[test]
fn pr8b_ts_structural_gaps_does_not_falsely_truncate_high_ref_types() {
    let store = SQLiteStore::open_memory().unwrap();
    let f_big = "file:acme/app//BigType.ts";
    let s_big = "scip:scip-typescript npm @acme/app 1.0.0 `BigType.ts`/BigType#";
    let s_clean = "scip:scip-typescript npm @acme/app 1.0.0 `BigType.ts`/BigType#clean.";
    let mut edges = vec![
        Edge::new(
            "repo:acme/app",
            "includes",
            f_big,
            json!({"path": "BigType.ts"}),
        ),
        Edge::new(
            s_big,
            "defined_in",
            f_big,
            json!({"path": "BigType.ts", "range": [0, 0, 0, 7], "position_encoding": 2, "roles": 1}),
        ),
        Edge::new(
            s_clean,
            "defined_in",
            f_big,
            json!({"path": "BigType.ts", "range": [1, 2, 1, 7], "position_encoding": 2, "roles": 1}),
        ),
    ];
    let mut files = serde_json::Map::new();
    files.insert(f_big.to_string(), json!(FSHA));
    for i in 0..300usize {
        let path = format!("use_{i}.ts");
        let fnode = format!("file:acme/app//{path}");
        files.insert(fnode.clone(), json!(FSHA));
        edges.push(Edge::new(
            "repo:acme/app",
            "includes",
            fnode.clone(),
            json!({"path": path}),
        ));
        edges.push(Edge::new(
            fnode,
            "references",
            s_big,
            json!({"path": path, "range": [0, 0, 0, 7], "position_encoding": 2, "roles": 0}),
        ));
    }
    let manifest = json!({
        "version": 1,
        "view": "v_big",
        "targets": [{
            "repo": "acme/app", "target": "ts", "commit": C1, "status": "indexed",
            "verified": true, "batch": "b_big",
            "files": Value::Object(files), "gaps": []
        }]
    });
    store
        .publish(
            "v_big",
            &manifest,
            &BTreeMap::from([(
                "b_big".into(),
                Batch {
                    edges,
                    ..Default::default()
                },
            )]),
        )
        .unwrap();

    let scope = AuthorizedScope::unrestricted_local();
    let res = run_refs(
        &store,
        &refs_req("v_big", "acme/app", "BigType.ts", 2, 3),
        &scope,
    )
    .unwrap();
    assert_eq!(res["truncated"], json!(false), "{res}");
    assert_eq!(res["coverage"], "indexed_scope", "{res}");
    assert!(res["gaps"].as_array().unwrap().is_empty(), "{res}");
}

#[test]
fn only_other_declarations_of_the_same_symbol_are_listed_as_overloads() {
    let store = SQLiteStore::open_memory().unwrap();
    let file = "file:acme/app//Repo.ts";
    let save = "scip:scip-typescript npm @acme/app 1.0.0 `Repo.ts`/Repo#save().";
    let other_version = "scip:scip-typescript npm @acme/app 2.0.0 `Repo.ts`/Repo#save().";
    let once = "scip:scip-typescript npm @acme/app 1.0.0 `Repo.ts`/once().";
    let init = "scip:scip-go gomod example.org/app v1.0.0 `example.org/app`/init().";
    let define = |symbol: &str, line: u32| {
        Edge::new(
            symbol,
            "defined_in",
            file,
            json!({"path": "Repo.ts", "range": [line, 0, line, 4], "position_encoding": 2, "roles": 1}),
        )
    };
    let edges = vec![
        define(save, 0),
        define(save, 1),
        define(other_version, 2),
        define(once, 3),
        // A Go file may declare `init` several times. Those are not overloads.
        define(init, 5),
        define(init, 6),
        Edge::new(
            file,
            "references",
            once,
            json!({"path": "Repo.ts", "range": [4, 0, 4, 4], "position_encoding": 2, "roles": 0}),
        ),
    ];
    let batch = Batch {
        edges,
        ..Default::default()
    };
    let doc = json!({
        "version": 1,
        "view": "v",
        "targets": [{
            "repo": "acme/app", "target": "ts", "commit": C1, "status": "indexed",
            "verified": true, "batch": "b", "files": {file: FSHA}, "gaps": []
        }]
    });
    let batches = BTreeMap::from([("b".to_string(), batch)]);
    store.publish("v", &doc, &batches).unwrap();

    let overloads = |line: usize| -> Vec<Value> {
        let scope = AuthorizedScope::unrestricted_local();
        let request = refs_req("v", "acme/app", "Repo.ts", line, 1);
        let answer = run_refs(&store, &request, &scope).unwrap();
        assert_eq!(answer["symbols"].as_array().unwrap().len(), 1, "{answer}");
        let rows = answer["results"].as_array().unwrap();
        rows.iter()
            .filter(|r| r["relation"] == "overload")
            .map(|r| r["line"].clone())
            .collect()
    };
    assert_eq!(overloads(1), [json!(2)]);
    assert!(overloads(4).is_empty());
    assert!(
        overloads(5).is_empty(),
        "a call to a function declared once"
    );
    assert!(overloads(6).is_empty(), "a Go init function");
}

use linchpin::auth::AuthorizedScope;
use linchpin::engine::diff;
use linchpin::model::{Batch, Edge};
use linchpin::primitives::{capsule, CapsuleOptions};
use linchpin::scip::read_scip;
use linchpin::search::{run_refs, RefsRequest};
use linchpin::store::{SQLiteStore, Store};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use tempfile::TempDir;

const C1: &str = "6499ea8da0bfb4d16deceb49a3bbe5ad9c1b41bd";
const C2: &str = "7599ea8da0bfb4d16deceb49a3bbe5ad9c1b41bc";
const F_API: &str = "file:example/api//api.go";
const F_IMPL1: &str = "file:example/impl1//db.go";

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

fn enc_rel(sym: &str, is_ref: bool, is_impl: bool) -> Vec<u8> {
    let mut b = Vec::new();
    push_len(&mut b, 1, sym.as_bytes());
    if is_ref {
        push_varint(&mut b, 2, 1);
    }
    if is_impl {
        push_varint(&mut b, 3, 1);
    }
    b
}

fn enc_sym_info(sym: &str, kind: u64, sig: &str, rels: &[Vec<u8>]) -> Vec<u8> {
    let mut b = Vec::new();
    push_len(&mut b, 1, sym.as_bytes());
    for r in rels {
        push_len(&mut b, 4, r);
    }
    if kind > 0 {
        push_varint(&mut b, 5, kind);
    }
    if !sig.is_empty() {
        let mut s = Vec::new();
        push_len(&mut s, 4, b"go");
        push_len(&mut s, 5, sig.as_bytes());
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

fn enc_index(
    doc_path: &str,
    occs: &[Vec<u8>],
    doc_syms: &[Vec<u8>],
    ext_syms: &[Vec<u8>],
) -> Vec<u8> {
    let mut tool = Vec::new();
    push_len(&mut tool, 1, b"scip-go");
    push_len(&mut tool, 2, b"0.2.10");
    let mut meta = Vec::new();
    push_len(&mut meta, 2, &tool);
    push_varint(&mut meta, 4, 1);

    let mut doc = Vec::new();
    push_len(&mut doc, 1, doc_path.as_bytes());
    for o in occs {
        push_len(&mut doc, 2, o);
    }
    for s in doc_syms {
        push_len(&mut doc, 3, s);
    }
    push_len(&mut doc, 4, b"go");
    push_varint(&mut doc, 6, 1);

    let mut idx = Vec::new();
    push_len(&mut idx, 1, &meta);
    push_len(&mut idx, 2, &doc);
    for s in ext_syms {
        push_len(&mut idx, 3, s);
    }
    idx
}

#[test]
fn pr3_read_scip_decodes_doc_and_external_implements_and_skips_self_loops() {
    let iface_m = "scip-go gomod example.org/app v1.0.0 `example.org/app`/Store#Delete.";
    let impl_m = "scip-go gomod example.org/app v1.0.0 `example.org/app`/DB#Delete().";
    let ext_m = "scip-go gomod example.org/ext v1.0.0 `example.org/ext`/Mock#Delete().";
    let ext_iface = "scip-go gomod example.org/app v1.0.0 `example.org/app`/Store#Delete.";
    let dir = TempDir::new().unwrap();
    let scip_path = dir.path().join("index.scip");
    let bytes = enc_index(
        "app.go",
        &[
            enc_occ(&[1, 1, 1, 7], iface_m, 1),
            enc_occ(&[5, 1, 5, 7], impl_m, 1),
        ],
        &[
            // Self-loop must be skipped
            enc_sym_info(
                iface_m,
                67,
                "func (Store).Delete()",
                &[enc_rel(iface_m, false, true)],
            ),
            // scip-go sets is_implementation=true, is_reference=false
            enc_sym_info(
                impl_m,
                26,
                "func (*DB).Delete()",
                &[enc_rel(iface_m, false, true)],
            ),
        ],
        &[enc_sym_info(
            ext_m,
            26,
            "func (*Mock).Delete()",
            &[enc_rel(ext_iface, false, true)],
        )],
    );
    std::fs::write(&scip_path, bytes).unwrap();
    let batch = read_scip(&scip_path, "example/app").unwrap();
    let impl_edges: BTreeSet<(String, String)> = batch
        .edges
        .iter()
        .filter(|e| e.kind == "implements")
        .map(|e| (e.src.clone(), e.dst.clone()))
        .collect();
    assert_eq!(
        impl_edges,
        BTreeSet::from([
            (format!("scip:{impl_m}"), format!("scip:{iface_m}")),
            (format!("scip:{ext_m}"), format!("scip:{ext_iface}")),
        ]),
        "edges={:?}",
        batch.edges
    );
}

fn publish_impl_graph(store: &SQLiteStore) {
    let iface_t = "scip:scip-go gomod example.org/api v1.0.0 `example.org/api`/Store#";
    let iface_m = "scip:scip-go gomod example.org/api v1.0.0 `example.org/api`/Store#Delete.";
    let impl1_t = "scip:scip-go gomod example.org/impl1 v1.0.0 `example.org/impl1`/DB#";
    let impl1_m = "scip:scip-go gomod example.org/impl1 v1.0.0 `example.org/impl1`/DB#Delete().";
    let impl2_t = "scip:scip-go gomod example.org/secret v1.0.0 `example.org/secret`/Fake#";
    let impl2_m =
        "scip:scip-go gomod example.org/secret v1.0.0 `example.org/secret`/Fake#Delete().";

    let f_api = "file:example/api//api.go";
    let f_impl1 = "file:example/impl1//db.go";
    let f_secret = "file:example/secret//fake.go";

    let b_api = Batch {
        edges: vec![
            Edge::new(
                "repo:example/api",
                "includes",
                f_api,
                json!({"path": "api.go"}),
            ),
            Edge::new(
                iface_t,
                "defined_in",
                f_api,
                json!({"path": "api.go", "range": [0, 5, 0, 10], "position_encoding": 1}),
            ),
            Edge::new(
                iface_m,
                "defined_in",
                f_api,
                json!({"path": "api.go", "range": [1, 1, 1, 7], "position_encoding": 1}),
            ),
            Edge::new(
                f_api,
                "references",
                iface_m,
                json!({"path": "api.go", "range": [10, 4, 10, 10], "position_encoding": 1}),
            ),
        ],
        gaps: vec![],
        ..Default::default()
    };
    let b_impl1 = Batch {
        edges: vec![
            Edge::new(
                "repo:example/impl1",
                "includes",
                f_impl1,
                json!({"path": "db.go"}),
            ),
            Edge::new(
                impl1_t,
                "defined_in",
                f_impl1,
                json!({"path": "db.go", "range": [0, 5, 0, 7], "position_encoding": 1}),
            ),
            Edge::new(
                impl1_m,
                "defined_in",
                f_impl1,
                json!({"path": "db.go", "range": [2, 10, 2, 16], "position_encoding": 1}),
            ),
            Edge::new(impl1_t, "implements", iface_t, json!({"source": "scip"})),
            Edge::new(impl1_m, "implements", iface_m, json!({"source": "scip"})),
            Edge::new(
                f_impl1,
                "references",
                impl1_m,
                json!({"path": "db.go", "range": [20, 4, 20, 10], "position_encoding": 1}),
            ),
        ],
        gaps: vec![],
        ..Default::default()
    };
    let b_secret = Batch {
        edges: vec![
            Edge::new(
                "repo:example/secret",
                "includes",
                f_secret,
                json!({"path": "fake.go"}),
            ),
            Edge::new(
                impl2_t,
                "defined_in",
                f_secret,
                json!({"path": "fake.go", "range": [0, 5, 0, 9], "position_encoding": 1}),
            ),
            Edge::new(
                impl2_m,
                "defined_in",
                f_secret,
                json!({"path": "fake.go", "range": [2, 10, 2, 16], "position_encoding": 1}),
            ),
            Edge::new(impl2_t, "implements", iface_t, json!({"source": "scip"})),
            Edge::new(impl2_m, "implements", iface_m, json!({"source": "scip"})),
            Edge::new(
                f_secret,
                "references",
                impl2_m,
                json!({"path": "fake.go", "range": [30, 4, 30, 10], "position_encoding": 1}),
            ),
        ],
        gaps: vec![],
        ..Default::default()
    };

    let manifest = json!({
        "version": 1,
        "view": "v1",
        "targets": [
            {"repo": "example/api", "target": "go", "commit": C1, "status": "indexed", "batch": "b_api", "files": {f_api: "a".repeat(64)}, "gaps": []},
            {"repo": "example/impl1", "target": "go", "commit": C1, "status": "indexed", "batch": "b_impl1", "pins": {"example/api": C1}, "files": {f_impl1: "b".repeat(64)}, "gaps": []},
            {"repo": "example/secret", "target": "go", "commit": C1, "status": "indexed", "batch": "b_secret", "pins": {"example/api": C1}, "files": {f_secret: "c".repeat(64)}, "gaps": []},
        ]
    });
    store
        .publish(
            "v1",
            &manifest,
            &BTreeMap::from([
                ("b_api".to_string(), b_api),
                ("b_impl1".to_string(), b_impl1),
                ("b_secret".to_string(), b_secret),
            ]),
        )
        .unwrap();

    // Head view modifies api.go to test diff follows implements links.
    let manifest_head = json!({
        "version": 1,
        "view": "v2",
        "targets": [
            {"repo": "example/api", "target": "go", "commit": C2, "status": "indexed", "batch": "b_api", "files": {f_api: "d".repeat(64)}, "gaps": []},
            {"repo": "example/impl1", "target": "go", "commit": C1, "status": "indexed", "batch": "b_impl1", "pins": {"example/api": C1}, "files": {f_impl1: "b".repeat(64)}, "gaps": []},
            {"repo": "example/secret", "target": "go", "commit": C1, "status": "indexed", "batch": "b_secret", "pins": {"example/api": C1}, "files": {f_secret: "c".repeat(64)}, "gaps": []},
        ]
    });
    store
        .publish("v2", &manifest_head, &BTreeMap::new())
        .unwrap();
}

#[test]
fn pr3_refs_diff_capsule_traverse_implements_bidirectionally_and_respect_b5() {
    let store = SQLiteStore::open_memory().unwrap();
    publish_impl_graph(&store);
    let full = AuthorizedScope::unrestricted_local();

    // 1. Interface method -> direct caller + implementer defs + implementer callers.
    let iface_refs = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/api",
            file: "api.go",
            line: 2,
            column: 2,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &full,
    )
    .unwrap();
    assert_eq!(iface_refs["coverage"], "indexed_scope", "{iface_refs}");
    let files: BTreeSet<_> = iface_refs["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["file"].as_str().unwrap().to_string(),
                r["line"].as_i64().unwrap(),
            )
        })
        .collect();
    assert!(files.contains(&("api.go".to_string(), 11)), "{files:?}");
    assert!(files.contains(&("db.go".to_string(), 3)), "{files:?}");
    assert!(files.contains(&("db.go".to_string(), 21)), "{files:?}");
    assert!(files.contains(&("fake.go".to_string(), 3)), "{files:?}");
    assert!(files.contains(&("fake.go".to_string(), 31)), "{files:?}");

    // 2. Concrete method -> own caller + interface def + interface caller, NOT sibling fake.go!
    let impl_refs = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/impl1",
            file: "db.go",
            line: 3,
            column: 11,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &full,
    )
    .unwrap();
    let impl_files: BTreeSet<_> = impl_refs["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["file"].as_str().unwrap().to_string(),
                r["line"].as_i64().unwrap(),
            )
        })
        .collect();
    assert!(
        impl_files.contains(&("db.go".to_string(), 21)),
        "{impl_files:?}"
    );
    assert!(
        impl_files.contains(&("api.go".to_string(), 2)),
        "{impl_files:?}"
    );
    assert!(
        impl_files.contains(&("api.go".to_string(), 11)),
        "{impl_files:?}"
    );
    assert!(
        !impl_files.iter().any(|(f, _)| f == "fake.go"),
        "sibling leaked: {impl_files:?}"
    );

    // 3. Interface type -> includes implementing type definitions.
    let type_refs = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/api",
            file: "api.go",
            line: 1,
            column: 6,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &full,
    )
    .unwrap();
    let type_files: BTreeSet<_> = type_refs["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["file"].as_str().unwrap().to_string())
        .collect();
    assert!(
        type_files.contains("db.go") && type_files.contains("fake.go"),
        "{type_files:?}"
    );

    // 4. B5: scoped caller without example/secret never sees fake.go or example/secret.
    let scoped = AuthorizedScope::from_repos(BTreeSet::from([
        "example/api".to_string(),
        "example/impl1".to_string(),
    ]));
    let scoped_refs = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/api",
            file: "api.go",
            line: 2,
            column: 2,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &scoped,
    )
    .unwrap();
    assert!(!scoped_refs.to_string().contains("secret"), "{scoped_refs}");
    assert!(
        !scoped_refs.to_string().contains("fake.go"),
        "{scoped_refs}"
    );

    // 5. diff includes implementer repos.
    let d = diff(&store, "v1", "v2", "example/api", 4, 100, &full).unwrap();
    let impacted: BTreeSet<_> = d["impacted_repos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        impacted.contains("example/impl1") && impacted.contains("example/secret"),
        "{d}"
    );

    // 6. capsule includes implementer caller locations.
    let cap = capsule(
        &store,
        &CapsuleOptions {
            view: "v1",
            focus: "example/api/api.go:2:2",
            radius_hops: 2,
            max_tokens: 4000,
            include: None,
            workspace_root: None,
            presubmit_policy: None,
        },
        &full,
    )
    .unwrap();
    let cap_files: BTreeSet<_> = cap["verified_callers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["file"].as_str().unwrap().to_string())
        .collect();
    assert!(cap_files.contains("db.go"), "{cap}");

    // 7. Cross-repo implements edge without matching pin fails closed with UNVERIFIED_BINDING.
    let unpinned_manifest = json!({
        "version": 1,
        "view": "v_unpinned",
        "targets": [
            {"repo": "example/api", "target": "go", "commit": C1, "status": "indexed", "batch": "b_api", "files": {F_API: "a".repeat(64)}, "gaps": []},
            {"repo": "example/impl1", "target": "go", "commit": C1, "status": "indexed", "batch": "b_impl1", "pins": {}, "files": {F_IMPL1: "b".repeat(64)}, "gaps": []},
        ]
    });
    store
        .publish("v_unpinned", &unpinned_manifest, &BTreeMap::new())
        .unwrap();
    let bad = run_refs(
        &store,
        &RefsRequest {
            view: "v_unpinned",
            repo: "example/api",
            file: "api.go",
            line: 2,
            column: 2,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &full,
    )
    .unwrap();
    assert_eq!(bad["coverage"], "partial", "{bad}");
    assert!(
        bad["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["code"] == "UNVERIFIED_BINDING"),
        "expected UNVERIFIED_BINDING gap: {bad}"
    );
    assert!(
        !bad["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["file"] == "db.go"),
        "unpinned implementer must not appear in results: {bad}"
    );
}

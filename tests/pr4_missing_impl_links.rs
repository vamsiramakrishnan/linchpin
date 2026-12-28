use linchpin::auth::AuthorizedScope;
use linchpin::engine::{query, QueryRequest};
use linchpin::model::{Batch, Edge, Operation};
use linchpin::primitives::{capsule, CapsuleOptions};
use linchpin::search::{run_refs, RefsRequest};
use linchpin::store::{SQLiteStore, Store};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

const C1: &str = "6499ea8da0bfb4d16deceb49a3bbe5ad9c1b41bd";

// Note: tests written before PR 4 lands construct symbol_meta via Batch's JSON/serde or
// direct store tests once implemented; this black-box test verifies run_refs behavior on
// unlinked Go interface/struct pairs encoded directly via SCIP protobufs + ingest.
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

fn enc_sym_info(sym: &str, kind: u64, sig: &str) -> Vec<u8> {
    let mut b = Vec::new();
    push_len(&mut b, 1, sym.as_bytes());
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

fn enc_doc(path: &str, occs: &[Vec<u8>], syms: &[Vec<u8>]) -> Vec<u8> {
    let mut d = Vec::new();
    push_len(&mut d, 1, path.as_bytes());
    for o in occs {
        push_len(&mut d, 2, o);
    }
    for s in syms {
        push_len(&mut d, 3, s);
    }
    push_len(&mut d, 4, b"go");
    push_varint(&mut d, 6, 1);
    d
}

fn build_scip_batch(repo: &str, docs: &[Vec<u8>]) -> Batch {
    let mut tool = Vec::new();
    push_len(&mut tool, 1, b"scip-go");
    push_len(&mut tool, 2, b"0.2.10");
    let mut meta = Vec::new();
    push_len(&mut meta, 2, &tool);
    push_varint(&mut meta, 4, 1);
    let mut idx = Vec::new();
    push_len(&mut idx, 1, &meta);
    for d in docs {
        push_len(&mut idx, 2, d);
    }
    let dir = tempfile::TempDir::new().unwrap();
    let p = dir.path().join("index.scip");
    std::fs::write(&p, idx).unwrap();
    linchpin::scip::read_scip(&p, repo).unwrap()
}

#[test]
fn pr4_missing_impl_link_detected_for_direct_and_promoted_embed_and_respects_visibility() {
    let iface_t = "scip-go gomod example.org/discovery v1.0.0 `example.org/discovery`/Config#";
    let iface_m1 =
        "scip-go gomod example.org/discovery v1.0.0 `example.org/discovery`/Config#Name.";
    let iface_m2 =
        "scip-go gomod example.org/discovery v1.0.0 `example.org/discovery`/Config#NewDiscoverer.";

    let unexp_t = "scip-go gomod example.org/discovery v1.0.0 `example.org/discovery`/internalCfg#";
    let unexp_m =
        "scip-go gomod example.org/discovery v1.0.0 `example.org/discovery`/internalCfg#secret.";

    let mutex_t = "scip-go gomod example.org/sync v1.0.0 `example.org/sync`/Mutex#";
    let mutex_m = "scip-go gomod example.org/sync v1.0.0 `example.org/sync`/Mutex#Lock().";

    let inner_t = "scip-go gomod example.org/nomad v1.0.0 `example.org/nomad`/Base#";
    let inner_m1 = "scip-go gomod example.org/nomad v1.0.0 `example.org/nomad`/Base#Name().";
    let outer_t = "scip-go gomod example.org/nomad v1.0.0 `example.org/nomad`/SDConfig#";
    let outer_embed = "scip-go gomod example.org/nomad v1.0.0 `example.org/nomad`/SDConfig#Base.";
    let outer_m2 =
        "scip-go gomod example.org/nomad v1.0.0 `example.org/nomad`/SDConfig#NewDiscoverer().";
    let outer_unexp =
        "scip-go gomod example.org/nomad v1.0.0 `example.org/nomad`/SDConfig#secret().";
    let outer_mtx = "scip-go gomod example.org/nomad v1.0.0 `example.org/nomad`/SDConfig#Mutex.";

    let safe_t = "scip-go gomod example.org/safe v1.0.0 `example.org/safe`/Worker#";
    let safe_mtx = "scip-go gomod example.org/safe v1.0.0 `example.org/safe`/Worker#Mutex.";
    let safe_m = "scip-go gomod example.org/safe v1.0.0 `example.org/safe`/Worker#Run().";

    let d_disc = enc_doc(
        "discovery/discovery.go",
        &[
            enc_occ(&[0, 5, 0, 11], iface_t, 1),
            enc_occ(&[1, 1, 1, 5], iface_m1, 1),
            enc_occ(&[2, 1, 2, 14], iface_m2, 1),
            enc_occ(&[5, 5, 5, 16], unexp_t, 1),
            enc_occ(&[6, 1, 6, 7], unexp_m, 1),
            enc_occ(&[10, 5, 10, 10], mutex_t, 1),
            enc_occ(&[11, 10, 11, 14], mutex_m, 1),
        ],
        &[
            enc_sym_info(iface_t, 21, "type Config interface"),
            enc_sym_info(iface_m1, 67, "func (Config).Name() string"),
            enc_sym_info(iface_m2, 67, "func (Config).NewDiscoverer() error"),
            enc_sym_info(unexp_t, 21, "type internalCfg interface"),
            enc_sym_info(unexp_m, 67, "func (internalCfg).secret()"),
            enc_sym_info(mutex_t, 49, "type Mutex struct"),
            enc_sym_info(mutex_m, 26, "func (*Mutex).Lock()"),
        ],
    );
    let d_nomad = enc_doc(
        "discovery/nomad/nomad.go",
        &[
            enc_occ(&[0, 5, 0, 9], inner_t, 1),
            enc_occ(&[1, 10, 1, 14], inner_m1, 1),
            enc_occ(&[3, 5, 3, 13], outer_t, 1),
            // Embedded Base field sharing same range as type reference to Base#
            enc_occ(&[4, 1, 4, 5], outer_embed, 1),
            enc_occ(&[4, 1, 4, 5], inner_t, 8),
            // Embedded indexed sync.Mutex
            enc_occ(&[5, 1, 5, 6], outer_mtx, 1),
            enc_occ(&[5, 1, 5, 6], mutex_t, 8),
            enc_occ(&[8, 10, 8, 23], outer_m2, 1),
            // Unexported method with same name as discovery.internalCfg.secret (different pkg!)
            enc_occ(&[9, 10, 9, 16], outer_unexp, 1),
            // Safe struct embedding only indexed sync.Mutex + Run()
            enc_occ(&[15, 5, 15, 11], safe_t, 1),
            enc_occ(&[16, 1, 16, 6], safe_mtx, 1),
            enc_occ(&[16, 1, 16, 6], mutex_t, 8),
            enc_occ(&[17, 10, 17, 13], safe_m, 1),
        ],
        &[
            enc_sym_info(inner_t, 49, "type Base struct"),
            enc_sym_info(inner_m1, 26, "func (*Base).Name() string"),
            enc_sym_info(outer_t, 49, "type SDConfig struct"),
            enc_sym_info(outer_embed, 15, "struct field Base Base"),
            enc_sym_info(outer_mtx, 15, "struct field Mutex Mutex"),
            enc_sym_info(outer_m2, 26, "func (*SDConfig).NewDiscoverer() error"),
            enc_sym_info(outer_unexp, 26, "func (*SDConfig).secret()"),
            enc_sym_info(safe_t, 49, "type Worker struct"),
            enc_sym_info(safe_mtx, 15, "struct field Mutex Mutex"),
            enc_sym_info(safe_m, 26, "func (*Worker).Run()"),
        ],
    );

    let mut batch = build_scip_batch("example/app", &[d_disc, d_nomad]);
    let f_disc = "file:example/app//discovery/discovery.go";
    let f_nomad = "file:example/app//discovery/nomad/nomad.go";
    batch.edges.push(Edge::new(
        "repo:example/app",
        "includes",
        f_disc,
        json!({"path": "discovery/discovery.go"}),
    ));
    batch.edges.push(Edge::new(
        "repo:example/app",
        "includes",
        f_nomad,
        json!({"path": "discovery/nomad/nomad.go"}),
    ));

    let store = SQLiteStore::open_memory().unwrap();
    let manifest = json!({
        "version": 1,
        "view": "v1",
        "targets": [{
            "repo": "example/app",
            "target": "go",
            "commit": C1,
            "status": "indexed",
            "batch": "b1",
            "files": { f_disc: "a".repeat(64), f_nomad: "b".repeat(64) },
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

    // 1. Concrete method SDConfig.NewDiscoverer (promoted Base.Name + own NewDiscoverer)
    //    must emit MISSING_IMPLEMENTATION_LINK naming discovery.Config.
    let res = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/app",
            file: "discovery/nomad/nomad.go",
            line: 9,
            column: 11,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(res["coverage"], "partial", "{res}");
    assert!(
        res["gaps"].as_array().unwrap().iter().any(|g| {
            g["code"] == "MISSING_IMPLEMENTATION_LINK"
                && g["detail"]
                    .as_str()
                    .unwrap_or("")
                    .contains("discovery.Config")
        }),
        "expected MISSING_IMPLEMENTATION_LINK naming discovery.Config: {res}"
    );

    // `query` and `capsule` list the same users, so they must admit the same missing link.
    let node = format!("scip:{outer_m2}");
    let req = QueryRequest {
        view: "v1",
        op: Operation::Blast,
        node: &node,
        to: None,
        depth: 6,
        limit: 100,
        kinds: None,
    };
    let opts = CapsuleOptions {
        view: "v1",
        focus: &node,
        radius_hops: 2,
        max_tokens: 8000,
        include: None,
        workspace_root: None,
        presubmit_policy: None,
    };
    for wider in [
        query(&store, &req, &scope).unwrap(),
        capsule(&store, &opts, &scope).unwrap(),
    ] {
        let gaps = wider["gaps"].to_string();
        assert!(gaps.contains("MISSING_IMPLEMENTATION_LINK"), "{wider}");
    }

    // 2. Unexported method in another package must NOT trigger a false gap.
    let unexp = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/app",
            file: "discovery/nomad/nomad.go",
            line: 10,
            column: 11,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(
        unexp["coverage"], "indexed_scope",
        "cross-pkg unexported false gap: {unexp}"
    );

    // 3. Indexed embed (sync.Mutex) that does not match any interface must NOT trigger a false gap.
    let safe = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/app",
            file: "discovery/nomad/nomad.go",
            line: 18,
            column: 11,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(
        safe["coverage"], "indexed_scope",
        "indexed Mutex false gap: {safe}"
    );

    // 4. B5: denied repo's unlinked implementer must never leak into gaps.
    let denied_batch = build_scip_batch(
        "example/secret",
        &[enc_doc(
            "secret.go",
            &[
                enc_occ(&[0, 5, 0, 14], "scip-go gomod example.org/secret v1.0.0 `example.org/secret`/HiddenCfg#", 1),
                enc_occ(&[1, 10, 1, 14], "scip-go gomod example.org/secret v1.0.0 `example.org/secret`/HiddenCfg#Name().", 1),
                enc_occ(&[2, 10, 2, 23], "scip-go gomod example.org/secret v1.0.0 `example.org/secret`/HiddenCfg#NewDiscoverer().", 1),
            ],
            &[
                enc_sym_info("scip-go gomod example.org/secret v1.0.0 `example.org/secret`/HiddenCfg#", 49, "type HiddenCfg struct"),
                enc_sym_info("scip-go gomod example.org/secret v1.0.0 `example.org/secret`/HiddenCfg#Name().", 26, "func (*HiddenCfg).Name() string"),
                enc_sym_info("scip-go gomod example.org/secret v1.0.0 `example.org/secret`/HiddenCfg#NewDiscoverer().", 26, "func (*HiddenCfg).NewDiscoverer() error"),
            ],
        )],
    );
    let m2 = json!({
        "version": 1,
        "view": "v2",
        "targets": [
            {"repo": "example/app", "target": "go", "commit": C1, "status": "indexed", "batch": "b1", "files": { f_disc: "a".repeat(64), f_nomad: "b".repeat(64) }, "gaps": []},
            {"repo": "example/secret", "target": "go", "commit": C1, "status": "indexed", "batch": "b2", "pins": {"example/app": C1}, "files": {"file:example/secret//secret.go": "c".repeat(64)}, "gaps": []},
        ]
    });
    store
        .publish(
            "v2",
            &m2,
            &BTreeMap::from([("b2".to_string(), denied_batch)]),
        )
        .unwrap();
    let scoped = AuthorizedScope::from_repos(BTreeSet::from(["example/app".to_string()]));
    let scoped_res = run_refs(
        &store,
        &RefsRequest {
            view: "v2",
            repo: "example/app",
            file: "discovery/discovery.go",
            line: 1,
            column: 6,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &scoped,
    )
    .unwrap();
    assert!(
        !scoped_res.to_string().contains("HiddenCfg"),
        "B5 leaked denied unlinked impl: {scoped_res}"
    );
    assert!(
        !scoped_res.to_string().contains("secret"),
        "B5 leaked denied repo: {scoped_res}"
    );
}

#[test]
fn pr4_arity_mismatch_clears_and_go_init_resolves_without_ambiguity() {
    let iface_t = "scip-go gomod example.org/t v1.0.0 `example.org/t`/Runner#";
    let iface_m = "scip-go gomod example.org/t v1.0.0 `example.org/t`/Runner#Run.";
    let mismatch_t = "scip-go gomod example.org/svc v1.0.0 `example.org/svc`/Svc#";
    let mismatch_m = "scip-go gomod example.org/svc v1.0.0 `example.org/svc`/Svc#Run().";
    let init_sym = "scip-go gomod example.org/svc v1.0.0 `example.org/svc`/init().";

    let d1 = enc_doc(
        "t/t.go",
        &[
            enc_occ(&[0, 5, 0, 11], iface_t, 1),
            enc_occ(&[1, 1, 1, 4], iface_m, 1),
        ],
        &[
            enc_sym_info(iface_t, 21, "type Runner interface"),
            enc_sym_info(iface_m, 67, "func (Runner).Run(name string, f func()) bool"),
        ],
    );
    let d2 = enc_doc(
        "svc/a.go",
        &[
            enc_occ(&[0, 5, 0, 8], mismatch_t, 1),
            enc_occ(&[1, 10, 1, 13], mismatch_m, 1),
            enc_occ(&[3, 5, 3, 9], init_sym, 1),
        ],
        &[
            enc_sym_info(mismatch_t, 49, "type Svc struct"),
            enc_sym_info(mismatch_m, 26, "func (*Svc).Run(ctx context.Context)"),
            enc_sym_info(init_sym, 17, "func init()"),
        ],
    );
    let d3 = enc_doc(
        "svc/b.go",
        &[enc_occ(&[3, 5, 3, 9], init_sym, 1)],
        &[enc_sym_info(init_sym, 17, "func init()")],
    );

    let mut batch = build_scip_batch("example/app", &[d1, d2, d3]);
    let f1 = "file:example/app//t/t.go";
    let f2 = "file:example/app//svc/a.go";
    let f3 = "file:example/app//svc/b.go";
    batch.edges.push(Edge::new(
        "repo:example/app",
        "includes",
        f1,
        json!({"path": "t/t.go"}),
    ));
    batch.edges.push(Edge::new(
        "repo:example/app",
        "includes",
        f2,
        json!({"path": "svc/a.go"}),
    ));
    batch.edges.push(Edge::new(
        "repo:example/app",
        "includes",
        f3,
        json!({"path": "svc/b.go"}),
    ));

    let store = SQLiteStore::open_memory().unwrap();
    let manifest = json!({
        "version": 1,
        "view": "v1",
        "targets": [{
            "repo": "example/app",
            "target": "go",
            "commit": C1,
            "status": "indexed",
            "batch": "b1",
            "files": { f1: "a".repeat(64), f2: "b".repeat(64), f3: "c".repeat(64) },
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

    let mismatch = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/app",
            file: "svc/a.go",
            line: 2,
            column: 11,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(
        mismatch["coverage"], "indexed_scope",
        "arity mismatch should clear: {mismatch}"
    );

    let init_res = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/app",
            file: "svc/a.go",
            line: 4,
            column: 6,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(
        init_res["coverage"], "indexed_scope",
        "same-batch Go init() should resolve: {init_res}"
    );
}

#[test]
fn pr4_distinct_defined_return_types_clear_while_aliases_fail_closed() {
    let ss_t = "scip-go gomod example.org/store v1.0.0 `example.org/store`/SeriesSet#";
    let css_t = "scip-go gomod example.org/store v1.0.0 `example.org/store`/ChunkSeriesSet#";
    let alias_t = "scip-go gomod example.org/store v1.0.0 `example.org/store`/SeriesAlias#";

    let chunk_q = "scip-go gomod example.org/store v1.0.0 `example.org/store`/ChunkQuerier#";
    let chunk_sel =
        "scip-go gomod example.org/store v1.0.0 `example.org/store`/ChunkQuerier#Select.";
    let series_q = "scip-go gomod example.org/store v1.0.0 `example.org/store`/SeriesQuerier#";
    let series_sel =
        "scip-go gomod example.org/store v1.0.0 `example.org/store`/SeriesQuerier#Select.";

    let adapter_t = "scip-go gomod example.org/store v1.0.0 `example.org/store`/querierAdapter#";
    let adapter_sel =
        "scip-go gomod example.org/store v1.0.0 `example.org/store`/querierAdapter#Select().";

    let alias_impl_t = "scip-go gomod example.org/store v1.0.0 `example.org/store`/aliasAdapter#";
    let alias_impl_sel =
        "scip-go gomod example.org/store v1.0.0 `example.org/store`/aliasAdapter#Select().";

    let builtin_q = "scip-go gomod example.org/store v1.0.0 `example.org/store`/ByteReader#";
    let builtin_m = "scip-go gomod example.org/store v1.0.0 `example.org/store`/ByteReader#Read.";
    let uint8_t = "scip-go gomod example.org/store v1.0.0 `example.org/store`/u8Impl#";
    let uint8_m = "scip-go gomod example.org/store v1.0.0 `example.org/store`/u8Impl#Read().";

    let err_q = "scip-go gomod example.org/store v1.0.0 `example.org/store`/StrReader#";
    let err_m = "scip-go gomod example.org/store v1.0.0 `example.org/store`/StrReader#Fetch.";
    let err_impl_t = "scip-go gomod example.org/store v1.0.0 `example.org/store`/errImpl#";
    let err_impl_m = "scip-go gomod example.org/store v1.0.0 `example.org/store`/errImpl#Fetch().";

    let doc = enc_doc(
        "store/store.go",
        &[
            enc_occ(&[0, 5, 0, 14], ss_t, 1),
            enc_occ(&[1, 5, 1, 19], css_t, 1),
            enc_occ(&[2, 5, 2, 16], alias_t, 1),
            enc_occ(&[4, 5, 4, 17], chunk_q, 1),
            enc_occ(&[5, 1, 5, 7], chunk_sel, 1),
            enc_occ(&[7, 5, 7, 18], series_q, 1),
            enc_occ(&[8, 1, 8, 7], series_sel, 1),
            enc_occ(&[10, 5, 10, 19], adapter_t, 1),
            enc_occ(&[11, 10, 11, 16], adapter_sel, 1),
            enc_occ(&[13, 5, 13, 17], alias_impl_t, 1),
            enc_occ(&[14, 10, 14, 16], alias_impl_sel, 1),
            enc_occ(&[16, 5, 16, 15], builtin_q, 1),
            enc_occ(&[17, 1, 17, 5], builtin_m, 1),
            enc_occ(&[19, 5, 19, 11], uint8_t, 1),
            enc_occ(&[20, 10, 20, 14], uint8_m, 1),
            enc_occ(&[22, 5, 22, 14], err_q, 1),
            enc_occ(&[23, 1, 23, 6], err_m, 1),
            enc_occ(&[25, 5, 25, 12], err_impl_t, 1),
            enc_occ(&[26, 10, 26, 15], err_impl_m, 1),
        ],
        &[
            enc_sym_info(ss_t, 21, "type SeriesSet interface {}"),
            enc_sym_info(css_t, 21, "type ChunkSeriesSet interface {}"),
            enc_sym_info(alias_t, 21, "type SeriesAlias = SeriesSet"),
            enc_sym_info(chunk_q, 21, "type ChunkQuerier interface"),
            enc_sym_info(
                chunk_sel,
                67,
                "func (ChunkQuerier).Select(id int) ChunkSeriesSet",
            ),
            enc_sym_info(series_q, 21, "type SeriesQuerier interface"),
            enc_sym_info(
                series_sel,
                67,
                "func (SeriesQuerier).Select(id int) SeriesSet",
            ),
            enc_sym_info(adapter_t, 49, "type querierAdapter struct"),
            enc_sym_info(
                adapter_sel,
                26,
                "func (*querierAdapter).Select(id int) SeriesSet",
            ),
            enc_sym_info(alias_impl_t, 49, "type aliasAdapter struct"),
            enc_sym_info(
                alias_impl_sel,
                26,
                "func (*aliasAdapter).Select(id int) SeriesAlias",
            ),
            enc_sym_info(builtin_q, 21, "type ByteReader interface"),
            enc_sym_info(builtin_m, 67, "func (ByteReader).Read() byte"),
            enc_sym_info(uint8_t, 49, "type u8Impl struct"),
            enc_sym_info(uint8_m, 26, "func (*u8Impl).Read() uint8"),
            enc_sym_info(err_q, 21, "type StrReader interface"),
            enc_sym_info(err_m, 67, "func (StrReader).Fetch() string"),
            enc_sym_info(err_impl_t, 49, "type errImpl struct"),
            enc_sym_info(err_impl_m, 26, "func (*errImpl).Fetch() error"),
        ],
    );

    let mut batch = build_scip_batch("example/app", &[doc]);
    let f = "file:example/app//store/store.go";
    batch.edges.push(Edge::new(
        "repo:example/app",
        "includes",
        f,
        json!({"path": "store/store.go"}),
    ));
    let store = SQLiteStore::open_memory().unwrap();
    let manifest = json!({
        "version": 1,
        "view": "v1",
        "targets": [{
            "repo": "example/app",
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

    // 1. ChunkQuerier must NOT flag querierAdapter (distinct nominal defined return types in same pkg),
    //    though it fails closed on aliasAdapter (SeriesAlias is a type alias `=`).
    let cq = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/app",
            file: "store/store.go",
            line: 5,
            column: 6,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    let cq_s = cq.to_string();
    assert!(
        !cq_s.contains("querierAdapter"),
        "distinct defined return type SeriesSet vs ChunkSeriesSet must clear: {cq}"
    );
    assert!(
        cq_s.contains("aliasAdapter"),
        "type alias SeriesAlias must fail closed: {cq}"
    );

    // 2. Builtin alias byte vs uint8 MUST fail closed.
    let br = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/app",
            file: "store/store.go",
            line: 17,
            column: 6,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(
        br["coverage"], "partial",
        "byte vs uint8 must fail closed: {br}"
    );
    assert!(br.to_string().contains("u8Impl"), "{br}");

    // 3. Distinct non-alias builtins string vs error MUST clear.
    let sr = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/app",
            file: "store/store.go",
            line: 23,
            column: 6,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(
        sr["coverage"], "indexed_scope",
        "distinct builtins string vs error must clear: {sr}"
    );
}

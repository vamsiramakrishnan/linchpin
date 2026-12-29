use linchpin::auth::AuthorizedScope;
use linchpin::engine::{query, QueryRequest};
use linchpin::ingestion::ingest;
use linchpin::model::{sha256_hex, Operation};
use linchpin::primitives::{capsule, CapsuleOptions};
use linchpin::search::{run_refs, RefsRequest};
use linchpin::store::{SQLiteStore, Store};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const C1: &str = "6499ea8da0bfb4d16deceb49a3bbe5ad9c1b41bd";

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

fn enc_doc(path: &str, lang: &str, occs: &[Vec<u8>]) -> Vec<u8> {
    let mut d = Vec::new();
    push_len(&mut d, 1, path.as_bytes());
    for o in occs {
        push_len(&mut d, 2, o);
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

fn write_file(root: &Path, rel: &str, content: &str) -> String {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&full, content).unwrap();
    sha256_hex(content.as_bytes())
}

#[test]
fn pr5_go_skipped_files_exclude_nested_gomod_and_enforce_clearance() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let src = root.join("src");
    write_file(&src, "go.mod", "module example.org/app\n\ngo 1.24\n");

    let head_src = "package chunks\n\nconst MaxHeadChunkFileSize = 512\nconst secretLimit = 10\n";
    let head_sha = write_file(&src, "chunks/head.go", head_src);
    let other_src =
        "package other\n\ntype Mutex struct{}\nfunc (*Mutex) Lock() {}\nfunc Delete() {}\n";
    let other_sha = write_file(&src, "other/other.go", other_src);

    // Skipped files.
    write_file(
        &src,
        "chunks/head_windows.go",
        "//go:build windows\n\npackage chunks\n\nvar Prealloc = MaxHeadChunkFileSize\n",
    );
    write_file(
        &src,
        "other/unrelated_windows.go",
        "//go:build windows\n\npackage other\n\ntype Guard struct {\n\tMutex\n}\n",
    );
    write_file(
        &src,
        "gen/gen.go",
        "//go:generate echo hi\n\npackage gen\n\nimport _ \"example.org/app/chunks\"\n",
    );
    write_file(
        &src,
        "external/ext.go",
        "//go:build linux\n\npackage external\n\nvar local = secretLimit\n",
    );
    // Nested module must be excluded from root module's skipped_files inventory.
    write_file(
        &src,
        "submod/go.mod",
        "module example.org/app/submod\n\ngo 1.24\n",
    );
    write_file(
        &src,
        "submod/extra.go",
        "package submod\n\nvar X = MaxHeadChunkFileSize\n",
    );

    let max_sym =
        "scip-go gomod example.org/app v1.0.0 `example.org/app/chunks`/MaxHeadChunkFileSize.";
    let sec_sym = "scip-go gomod example.org/app v1.0.0 `example.org/app/chunks`/secretLimit.";
    let del_sym = "scip-go gomod example.org/app v1.0.0 `example.org/app/other`/Delete().";
    let mtx_sym = "scip-go gomod example.org/app v1.0.0 `example.org/app/other`/Mutex#";

    let idx = enc_index(
        "scip-go",
        "0.2.10",
        &[
            enc_doc(
                "chunks/head.go",
                "go",
                &[
                    enc_occ(&[2, 6, 2, 26], max_sym, 1),
                    enc_occ(&[3, 6, 3, 17], sec_sym, 1),
                ],
            ),
            enc_doc(
                "other/other.go",
                "go",
                &[
                    enc_occ(&[2, 5, 2, 10], mtx_sym, 1),
                    enc_occ(&[4, 5, 4, 11], del_sym, 1),
                ],
            ),
        ],
    );
    let scip_path = root.join("index.scip");
    fs::write(&scip_path, &idx).unwrap();
    let scip_sha = sha256_hex(&idx);

    let manifest_path = root.join("manifest.json");
    fs::write(
        &manifest_path,
        json!({
            "version": 1,
            "view": "v1",
            "targets": [{
                "repo": "example/app",
                "target": "go",
                "commit": C1,
                "indexer": "scip-go",
                "status": "indexed",
                "verified": true,
                "scip": "index.scip",
                "sha256": scip_sha,
                "sources": "src",
                "checksums": {
                    "chunks/head.go": head_sha,
                    "other/other.go": other_sha,
                }
            }]
        })
        .to_string(),
    )
    .unwrap();

    let store = SQLiteStore::open_memory().unwrap();
    ingest(&store, &manifest_path, None).unwrap();

    // 1. Verify skipped_files inventory excludes submod/extra.go.
    let view = store.view("v1").unwrap();
    let skipped: BTreeSet<String> = view["targets"][0]["skipped_files"]
        .as_array()
        .expect("expected target skipped_files array")
        .iter()
        .map(|v| v["path"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        skipped,
        BTreeSet::from([
            "chunks/head_windows.go".to_string(),
            "external/ext.go".to_string(),
            "gen/gen.go".to_string(),
            "other/unrelated_windows.go".to_string(),
        ]),
        "unexpected skipped_files: {view}"
    );

    let scope = AuthorizedScope::unrestricted_local();

    // 2. MaxHeadChunkFileSize -> partial with SKIPPED_FILE_MATCH for head_windows.go and gen.go.
    let max_res = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/app",
            file: "chunks/head.go",
            line: 3,
            column: 7,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(max_res["coverage"], "partial", "{max_res}");
    let gap_targets: BTreeSet<String> = max_res["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|g| g["code"] == "SKIPPED_FILE_MATCH")
        .map(|g| g["target"].as_str().unwrap().to_string())
        .collect();
    assert!(
        gap_targets.contains("file:example/app//chunks/head_windows.go"),
        "missing head_windows.go gap: {max_res}"
    );
    assert!(
        gap_targets.contains("file:example/app//gen/gen.go"),
        "missing gen.go gap (imports chunks + go:generate): {max_res}"
    );
    assert!(
        !gap_targets.contains("file:example/app//other/unrelated_windows.go"),
        "unrelated_windows.go should be cleared: {max_res}"
    );

    // 3. Delete -> cleared (indexed_scope); gen.go doesn't import other, unrelated_windows embeds only Mutex.
    let del_res = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/app",
            file: "other/other.go",
            line: 5,
            column: 6,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(
        del_res["coverage"], "indexed_scope",
        "Delete should clear all skipped files: {del_res}"
    );
    let checked = &del_res["checked"];
    assert_eq!(checked["may_use_it"], 0, "{del_res}");
    let files = checked["files_outside_maps"].as_u64().unwrap();
    assert!(files > 1, "{del_res}");
    let note = checked["note"].as_str().unwrap();
    assert!(
        note.contains(&format!("operating system: {files}.")),
        "{note}"
    );
    assert!(note.ends_with("too, and none of them uses it."), "{note}");
    let checked = &max_res["checked"];
    assert_eq!(checked["files_outside_maps"], files);
    assert_eq!(checked["may_use_it"], gap_targets.len());
    let note = checked["note"].as_str().unwrap();
    assert!(
        note.contains(&format!("may use it: {},", gap_targets.len())),
        "{note}"
    );

    // 4. Unexported secretLimit must NOT trigger SKIPPED_FILE_MATCH from external/ext.go.
    let sec_res = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/app",
            file: "chunks/head.go",
            line: 4,
            column: 7,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &scope,
    )
    .unwrap();
    assert!(
        !sec_res.to_string().contains("external/ext.go"),
        "unexported symbol must clear cross-package skipped file: {sec_res}"
    );
}

#[test]
fn pr5_ts_skipped_files_catch_default_import_and_respect_b5() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    let app_src = root.join("app");
    let pricing_sha = write_file(
        &app_src,
        "pricing/index.ts",
        "export default function quote(n: number): number { return n; }\n",
    );
    // Default import does NOT mention identifier `quote`!
    write_file(
        &app_src,
        "extra/consumer.ts",
        "import calc from '../pricing';\nexport const v = calc(1);\n",
    );
    write_file(
        &app_src,
        "extra/unrelated.ts",
        "export const hello = 'world';\n",
    );

    let quote_sym = "scip-typescript npm @example/app 1.0.0 `pricing/index.ts`/quote().";
    let app_idx = enc_index(
        "scip-typescript",
        "0.6.2",
        &[enc_doc(
            "pricing/index.ts",
            "typescript",
            &[enc_occ(&[0, 24, 0, 29], quote_sym, 1)],
        )],
    );
    fs::write(root.join("app.scip"), &app_idx).unwrap();

    // Second repo (denied to restricted caller) with a skipped file mentioning `quote`.
    let secret_src = root.join("secret");
    let secret_sha = write_file(&secret_src, "main.ts", "export const s = 1;\n");
    write_file(
        &secret_src,
        "hidden_skipped.ts",
        "export function leak() { return quote(1); }\n",
    );
    let secret_sym = "scip-typescript npm @example/secret 1.0.0 `main.ts`/s.";
    let secret_idx = enc_index(
        "scip-typescript",
        "0.6.2",
        &[enc_doc(
            "main.ts",
            "typescript",
            &[enc_occ(&[0, 13, 0, 14], secret_sym, 1)],
        )],
    );
    fs::write(root.join("secret.scip"), &secret_idx).unwrap();

    let manifest_path = root.join("manifest.json");
    fs::write(
        &manifest_path,
        json!({
            "version": 1,
            "view": "v1",
            "targets": [
                {
                    "repo": "example/app",
                    "target": "ts",
                    "commit": C1,
                    "indexer": "scip-typescript",
                    "status": "indexed",
                    "verified": true,
                    "scip": "app.scip",
                    "sha256": sha256_hex(&app_idx),
                    "sources": "app",
                    "checksums": { "pricing/index.ts": pricing_sha }
                },
                {
                    "repo": "example/secret",
                    "target": "ts",
                    "commit": C1,
                    "indexer": "scip-typescript",
                    "status": "indexed",
                    "verified": true,
                    "scip": "secret.scip",
                    "sha256": sha256_hex(&secret_idx),
                    "sources": "secret",
                    "checksums": { "main.ts": secret_sha }
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let store = SQLiteStore::open_memory().unwrap();
    ingest(&store, &manifest_path, None).unwrap();

    let scoped = AuthorizedScope::from_repos(BTreeSet::from(["example/app".to_string()]));
    let res = run_refs(
        &store,
        &RefsRequest {
            view: "v1",
            repo: "example/app",
            file: "pricing/index.ts",
            line: 1,
            column: 25,
            encoding: Some("utf-8"),
            limit: 50,
            cursor: None,
        },
        &scoped,
    )
    .unwrap();
    assert_eq!(res["coverage"], "partial", "{res}");
    let s = res.to_string();
    assert!(
        s.contains("extra/consumer.ts"),
        "TS default import skipped file must emit SKIPPED_FILE_MATCH: {res}"
    );
    assert!(
        !s.contains("extra/unrelated.ts"),
        "unrelated TS skipped file should be cleared: {res}"
    );
    assert!(
        !s.contains("secret") && !s.contains("hidden_skipped"),
        "B5 leaked denied repo skipped file: {res}"
    );
}

/// `query blast` and `capsule` about `symbol`. Both list its users, so both must admit what they
/// can't see, as `refs` does.
fn other_answers(store: &SQLiteStore, view: &str, symbol: &str) -> [Value; 2] {
    let all = AuthorizedScope::unrestricted_local();
    let req = QueryRequest {
        view,
        op: Operation::Blast,
        node: symbol,
        to: None,
        depth: 6,
        limit: 100,
        kinds: None,
    };
    let opts = CapsuleOptions {
        view,
        focus: symbol,
        radius_hops: 2,
        max_tokens: 8000,
        include: None,
        workspace_root: None,
        presubmit_policy: None,
    };
    [
        query(store, &req, &all).unwrap(),
        capsule(store, &opts, &all).unwrap(),
    ]
}

/// Coverage of the uses of `name`, a SCIP descriptor in the package `defined`, and whether a gap
/// names `<other>.<ext>`: a file in the same repository that is not in the index.
fn coverage_next_to(indexer: &str, name: &str, other: &str, bytes: &[u8]) -> (String, bool) {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let (ext, manager) = match indexer {
        "scip-go" => ("go", "gomod"),
        "scip-typescript" => ("ts", "npm"),
        "scip-python" => ("py", "python"),
        _ => ("rs", "cargo"),
    };
    let file = format!("defined/a.{ext}");
    let sha = write_file(&root.join("src"), &file, "name\n");
    let other = format!("{other}.{ext}");
    write_file(&root.join("src"), &other, "");
    fs::write(root.join("src").join(&other), bytes).unwrap();
    let symbol = format!("{indexer} {manager} example.org/app v1 `example.org/app/defined`/{name}");
    let occurrence = enc_occ(&[0, 0, 0, 4], &symbol, 1);
    let index = enc_index(indexer, "1", &[enc_doc(&file, ext, &[occurrence])]);
    fs::write(root.join("index.scip"), &index).unwrap();
    let manifest = json!({
        "version": 1, "view": "v1",
        "targets": [{
            "repo": "example/app", "target": "t", "commit": C1, "indexer": indexer,
            "status": "indexed", "verified": true, "scip": "index.scip",
            "sha256": sha256_hex(&index), "sources": "src", "checksums": {(file.clone()): sha},
        }],
    });
    fs::write(root.join("manifest.json"), manifest.to_string()).unwrap();
    let store = SQLiteStore::open_memory().unwrap();
    ingest(&store, &root.join("manifest.json"), None).unwrap();
    let skipped = &store.view("v1").unwrap()["targets"][0]["skipped_files"];
    assert_eq!(skipped[0]["path"], json!(other), "{skipped}");
    assert_eq!(skipped[0]["reason"], "unindexed_source", "{skipped}");
    let request = RefsRequest {
        view: "v1",
        repo: "example/app",
        file: &file,
        line: 1,
        column: 1,
        encoding: Some("utf-8"),
        limit: 50,
        cursor: None,
    };
    let answer = run_refs(&store, &request, &AuthorizedScope::unrestricted_local()).unwrap();
    let named = answer["gaps"].to_string().contains(&other);
    for wider in other_answers(&store, "v1", &format!("scip:{symbol}")) {
        assert_eq!(wider["coverage"], answer["coverage"], "{name}: {wider}");
        assert_eq!(wider["gaps"].to_string().contains(&other), named, "{wider}");
    }
    (answer["coverage"].as_str().unwrap().to_string(), named)
}

#[test]
fn a_file_that_could_not_be_read_may_use_any_name() {
    let too_large = vec![b' '; 2 * 1024 * 1024 + 1];
    let largest = &too_large[1..];
    let not_text = b"\xff\xfe".to_vec();
    let partial = ("partial".to_string(), true);
    let complete = ("indexed_scope".to_string(), false);
    for indexer in ["scip-go", "scip-typescript", "scip-python", "rust-analyzer"] {
        let coverage = |bytes: &[u8]| coverage_next_to(indexer, "Quote().", "far/big", bytes);
        assert_eq!(coverage(&too_large), partial, "{indexer}, too large");
        assert_eq!(coverage(&not_text), partial, "{indexer}, not text");
        // A file that was read and mentions nothing changes nothing.
        assert_eq!(coverage(largest), complete, "{indexer}, largest");
    }
    // Any Go package can import this one, but only its own files can use its private names.
    let go = |name: &str, other: &str| coverage_next_to("scip-go", name, other, &too_large);
    assert_eq!(go("", "far/big"), partial);
    assert_eq!(go("quote().", "defined/big"), partial);
    assert_eq!(go("quote().", "far/big"), complete);
}

#[test]
fn a_go_file_with_a_syntax_error_may_use_more_than_it_seems_to() {
    let partial = ("partial".to_string(), true);
    let complete = ("indexed_scope".to_string(), false);
    let go = |name: &str, other: &str, import: &str| {
        let broken = format!("package p\n\n{import}\n\nfunc {{\n");
        coverage_next_to("scip-go", name, other, broken.as_bytes())
    };
    assert_eq!(go("Price#Quote().", "far/broken", ""), partial);
    assert_eq!(go("Quote().", "defined/broken", ""), partial);
    let import = "import \"example.org/app/defined\"";
    assert_eq!(go("Quote().", "far/broken", import), partial);
    assert_eq!(go("Quote().", "far/broken", ""), complete);
}

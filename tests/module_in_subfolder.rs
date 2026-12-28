//! A repository can hold several modules. An index names its files from the module's own folder,
//! and `root` in the manifest says where that folder is.

use linchpin::auth::AuthorizedScope;
use linchpin::ingestion::ingest;
use linchpin::model::sha256_hex;
use linchpin::search::{run_refs, RefsRequest};
use linchpin::store::{SQLiteStore, Store};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const COMMIT: &str = "1111111111111111111111111111111111111111";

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

fn module(root: &Path, target: &str, folder: Option<&str>, name: &str, symbol: &str) -> Value {
    let scip = enc_index(
        "scip-go",
        "1",
        &[enc_doc("p/a.go", "go", &[enc_occ(&[2, 5, 9], symbol, 1)])],
    );
    fs::write(root.join(format!("{target}.scip")), &scip).unwrap();
    let at = folder.map_or(String::new(), |f| format!("{f}/"));
    write_file(
        &root.join("src"),
        &format!("{at}go.mod"),
        &format!("module {name}\n"),
    );
    write_file(
        &root.join("src"),
        &format!("{at}p/a.go"),
        "package p\n\nfunc Calc() {}\n",
    );
    let mut row = json!({
        "repo": "t/repo", "target": target, "commit": COMMIT, "indexer": "scip-go",
        "status": "indexed", "verified": true, "scip": format!("{target}.scip"),
        "sha256": sha256_hex(&scip), "sources": "src",
    });
    if let Some(folder) = folder {
        row["root"] = json!(folder);
    }
    row
}

fn publish(root: &Path, targets: &[Value]) -> (SQLiteStore, Value) {
    fs::write(
        root.join("m.json"),
        json!({"view": "v", "targets": targets}).to_string(),
    )
    .unwrap();
    let store = SQLiteStore::open_memory().unwrap();
    let report = ingest(&store, &root.join("m.json"), None).unwrap();
    (store, report)
}

fn refs(store: &SQLiteStore, file: &str) -> Value {
    let request = RefsRequest {
        view: "v",
        repo: "t/repo",
        file,
        line: 3,
        column: 6,
        encoding: None,
        limit: 50,
        cursor: None,
    };
    run_refs(store, &request, &AuthorizedScope::unrestricted_local()).unwrap()
}

const TOP: &str = "scip-go gomod ex.org/top v1 `ex.org/top/p`/Calc().";
const SUB: &str = "scip-go gomod ex.org/sub v1 `ex.org/sub/p`/Calc().";

#[test]
fn files_of_a_module_in_a_folder_keep_their_full_path() {
    let dir = TempDir::new().unwrap();
    let top = module(dir.path(), "top", None, "ex.org/top", TOP);
    let sub = module(dir.path(), "sub", Some("libs/sub"), "ex.org/sub", SUB);
    // Only the module it belongs to may call this file, by a name that is not exported there.
    let windows = "//go:build windows\n\npackage p\n\nfunc w() { Calc() }\n";
    write_file(&dir.path().join("src"), "libs/sub/p/w.go", windows);
    let (store, report) = publish(dir.path(), &[top, sub]);
    assert_eq!(report["unindexed"], json!([]), "{report}");

    let view = store.view("v").unwrap();
    let row = |target: &str| {
        let rows = view["targets"].as_array().unwrap();
        rows.iter().find(|r| r["target"] == target).unwrap().clone()
    };
    assert_eq!(row("sub")["go_module"], "ex.org/sub");
    assert_eq!(row("sub")["skipped_files"][0]["path"], "libs/sub/p/w.go");
    assert_eq!(row("top")["skipped_files"], Value::Null);

    let answer = refs(&store, "libs/sub/p/a.go");
    assert_eq!(
        answer["symbols"][0]["definition"]["file"], "libs/sub/p/a.go",
        "{answer}"
    );
    assert_eq!(answer["gaps"][0]["target"], "file:t/repo//libs/sub/p/w.go");
    let answer = refs(&store, "p/a.go");
    assert_eq!(
        answer["symbols"][0]["definition"]["file"], "p/a.go",
        "{answer}"
    );
}

#[test]
fn a_private_name_is_matched_in_its_own_package() {
    let dir = TempDir::new().unwrap();
    let private = "scip-go gomod ex.org/sub v1 `ex.org/sub/p`/calc().";
    let sub = module(dir.path(), "sub", Some("libs/sub"), "ex.org/sub", private);
    let windows = "//go:build windows\n\npackage p\n\nfunc w() { calc() }\n";
    write_file(&dir.path().join("src"), "libs/sub/p/w.go", windows);
    let (store, _) = publish(dir.path(), &[sub]);
    let answer = refs(&store, "libs/sub/p/a.go");
    assert_eq!(answer["gaps"][0]["code"], "SKIPPED_FILE_MATCH", "{answer}");
}

#[test]
fn a_root_outside_the_repo_is_refused() {
    let dir = TempDir::new().unwrap();
    let store = SQLiteStore::open_memory().unwrap();
    for root in [json!("../other"), json!("/etc"), json!(""), json!(1)] {
        let mut sub = module(dir.path(), "sub", Some("libs/sub"), "ex.org/sub", SUB);
        sub["root"] = root;
        fs::write(
            dir.path().join("m.json"),
            json!({"view": "v", "targets": [sub]}).to_string(),
        )
        .unwrap();
        assert!(ingest(&store, &dir.path().join("m.json"), None).is_err());
    }
}

/// A map can hold only part of a file, such as when a library it imports could not be fetched.
#[test]
fn a_partly_mapped_file_counts_as_unread() {
    let dir = TempDir::new().unwrap();
    let mut sub = module(dir.path(), "sub", Some("libs/sub"), "ex.org/sub", SUB);
    let scip = enc_index(
        "scip-go",
        "1",
        &[
            enc_doc("p/a.go", "go", &[enc_occ(&[2, 5, 9], SUB, 1)]),
            enc_doc("p/b.go", "go", &[]),
        ],
    );
    fs::write(dir.path().join("sub.scip"), &scip).unwrap();
    sub["sha256"] = json!(sha256_hex(&scip));
    let broken = "package p\n\nfunc b() { Calc(missing.X) }\n";
    write_file(&dir.path().join("src"), "libs/sub/p/b.go", broken);
    let (store, _) = publish(dir.path(), std::slice::from_ref(&sub));
    let answer = refs(&store, "libs/sub/p/a.go");
    assert_eq!(answer["coverage"], "indexed_scope", "{answer}");

    sub["partial_files"] = json!(["libs/sub/p/b.go"]);
    let (store, _) = publish(dir.path(), std::slice::from_ref(&sub));
    let answer = refs(&store, "libs/sub/p/a.go");
    assert_eq!(answer["coverage"], "partial", "{answer}");
    let gap = &answer["gaps"][0];
    assert_eq!(gap["code"], "SKIPPED_FILE_MATCH");
    assert_eq!(gap["target"], "file:t/repo//libs/sub/p/b.go");
    // The definition in the other file is still there.
    assert_eq!(answer["symbols"][0]["definition"]["line"], 3);
}

#[test]
fn a_wrong_list_of_partly_mapped_files_is_refused() {
    let dir = TempDir::new().unwrap();
    let lists = [
        json!(["libs/sub/p/none.go"]),
        json!("a.go"),
        json!([1]),
        json!(["../a.go"]),
    ];
    for list in lists {
        let mut sub = module(dir.path(), "sub", Some("libs/sub"), "ex.org/sub", SUB);
        sub["partial_files"] = list;
        let doc = json!({"view": "v", "targets": [sub]});
        fs::write(dir.path().join("m.json"), doc.to_string()).unwrap();
        let store = SQLiteStore::open_memory().unwrap();
        assert!(ingest(&store, &dir.path().join("m.json"), None).is_err());
    }
    // Without the sources, nothing can be said about what such a file holds.
    let mut sub = module(dir.path(), "sub", Some("libs/sub"), "ex.org/sub", SUB);
    sub["partial_files"] = json!(["libs/sub/p/a.go"]);
    sub.as_object_mut().unwrap().remove("sources");
    let doc = json!({"view": "v", "targets": [sub]});
    fs::write(dir.path().join("m.json"), doc.to_string()).unwrap();
    let store = SQLiteStore::open_memory().unwrap();
    assert!(ingest(&store, &dir.path().join("m.json"), None).is_err());
}

const OLD: &str = "2222222222222222222222222222222222222222";

/// `tool` is a module next to `lib`, but it uses a release of `lib` made at `pin`.
fn sibling_answer(pin: Option<&str>, with_old: bool) -> (Value, Value) {
    let dir = TempDir::new().unwrap();
    let mut lib = module(dir.path(), "lib", Some("lib"), "ex.org/lib", LIB);
    let calls = "scip-go gomod ex.org/tool v1 `ex.org/tool/p`/Run().";
    let used = LIB.replace(" v1 ", " v0.9 ");
    let scip = enc_index(
        "scip-go",
        "1",
        &[enc_doc(
            "p/a.go",
            "go",
            &[
                enc_occ(&[2, 5, 9], calls, 1),
                enc_occ(&[4, 0, 4], &used, 0),
                enc_occ(&[5, 0, 3], calls, 0),
            ],
        )],
    );
    let mut tool = module(dir.path(), "tool", Some("tool"), "ex.org/tool", calls);
    fs::write(dir.path().join("tool.scip"), &scip).unwrap();
    tool["sha256"] = json!(sha256_hex(&scip));
    if let Some(pin) = pin {
        tool["pins"] = json!({"t/repo": pin});
    }
    let store = SQLiteStore::open_memory().unwrap();
    let manifest = dir.path().join("m.json");
    let doc = json!({"view": "v", "targets": [lib.clone(), tool]});
    fs::write(&manifest, doc.to_string()).unwrap();
    ingest(&store, &manifest, None).unwrap();
    if with_old {
        lib["commit"] = json!(OLD);
        fs::write(
            &manifest,
            json!({"view": "old", "targets": [lib]}).to_string(),
        )
        .unwrap();
        ingest(&store, &manifest, None).unwrap();
    }
    // The pin is about `lib`. It says nothing about how `tool` uses its own code.
    let own = refs(&store, "tool/p/a.go");
    let absent = |g: &Value| g["detail"].as_str().unwrap().contains("absent");
    assert!(!own["gaps"].as_array().unwrap().iter().any(absent), "{own}");
    assert_eq!(own["results"][0]["target"], "tool", "{own}");

    let answer = refs(&store, "lib/p/a.go");
    let scope = AuthorizedScope::unrestricted_local();
    let change = linchpin::engine::diff(&store, "v", "v", "t/repo", 5, 50, &scope).unwrap();
    (answer, change)
}

const LIB: &str = "scip-go gomod ex.org/lib v1 `ex.org/lib/p`/Calc().";

#[test]
fn a_module_may_use_an_older_release_of_the_one_next_to_it() {
    // Without a pin, modules of one repo use each other as they are now.
    let (answer, change) = sibling_answer(None, false);
    assert_eq!(answer["coverage"], "indexed_scope", "{answer}");
    assert_eq!(change["compatibility"]["may_break"], json!([]), "{change}");

    let (answer, change) = sibling_answer(Some(OLD), true);
    assert_eq!(answer["coverage"], "indexed_scope", "{answer}");
    assert_eq!(
        change["compatibility"]["may_break"][0]["target"], "tool",
        "{change}"
    );

    // The older release isn't loaded, or nobody knows which commit it is.
    let (answer, _) = sibling_answer(Some(OLD), false);
    assert_eq!(answer["coverage"], "partial", "{answer}");
    assert_eq!(answer["gaps"][0]["code"], "PIN_MISMATCH", "{answer}");
    let (answer, _) = sibling_answer(Some("range:v0.9"), false);
    assert_eq!(answer["coverage"], "partial", "{answer}");
    assert_eq!(answer["gaps"][0]["code"], "UNPINNED_RANGE", "{answer}");
}

#[test]
fn an_unread_go_file_may_name_something_in_typescript() {
    let dir = TempDir::new().unwrap();
    let go = module(dir.path(), "go", Some("libs/sub"), "ex.org/sub", SUB);
    let windows = "//go:build windows\n\npackage p\n\nfunc w() { calc() }\n";
    write_file(&dir.path().join("src"), "libs/sub/p/w.go", windows);

    let name = "scip-typescript npm web 1.0.0 src/`box.ts`/calc().";
    let doc = enc_doc(
        "src/box.ts",
        "typescript",
        &[enc_occ(&[0, 16, 20], name, 1)],
    );
    let scip = enc_index("scip-typescript", "1", &[doc]);
    fs::write(dir.path().join("web.scip"), &scip).unwrap();
    let text = "export function calc() {}\n";
    write_file(&dir.path().join("src"), "web/src/box.ts", text);
    let web = json!({
        "repo": "t/repo", "target": "web", "commit": COMMIT, "indexer": "scip-typescript",
        "status": "indexed", "verified": true, "scip": "web.scip", "root": "web",
        "sha256": sha256_hex(&scip), "sources": "src",
    });
    let (store, report) = publish(dir.path(), &[go, web]);
    assert_eq!(report["unindexed"], json!([]), "{report}");

    let request = RefsRequest {
        view: "v",
        repo: "t/repo",
        file: "web/src/box.ts",
        line: 1,
        column: 17,
        encoding: None,
        limit: 50,
        cursor: None,
    };
    let answer = run_refs(&store, &request, &AuthorizedScope::unrestricted_local()).unwrap();
    assert_eq!(answer["symbols"][0]["definition"]["file"], "web/src/box.ts");
    assert_eq!(answer["gaps"][0]["code"], "SKIPPED_FILE_MATCH", "{answer}");
}

/// Go compiles a folder named `build` like any other. It passes over `vendor`, `testdata`, and
/// names that start with `.` or `_`.
#[test]
fn unread_go_files_are_found_where_go_would_look() {
    let dir = TempDir::new().unwrap();
    let sub = module(dir.path(), "sub", None, "ex.org/sub", SUB);
    let text =
        "//go:build windows\n\npackage x\n\nimport \"ex.org/sub/p\"\n\nfunc w() { p.Calc() }\n";
    let folders = ["build", "dist", "target", "vendor", "testdata", "_x", ".x"];
    for folder in folders {
        write_file(&dir.path().join("src"), &format!("{folder}/w.go"), text);
    }
    let (store, _) = publish(dir.path(), &[sub]);
    let answer = refs(&store, "p/a.go");
    let gaps = answer["gaps"].as_array().unwrap().iter();
    let files: Vec<&str> = gaps.map(|g| g["target"].as_str().unwrap()).collect();
    let expected = ["build", "dist", "target"].map(|f| format!("file:t/repo//{f}/w.go"));
    assert_eq!(files, expected);
}

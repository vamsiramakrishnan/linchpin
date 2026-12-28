//! A TypeScript library usually ships compiled files. The library's own index then names
//! `src/index.ts`, and its users' indexes name `dist/index.d.ts`. An answer about the library must
//! not say that nobody uses it.

use linchpin::auth::AuthorizedScope;
use linchpin::engine::{diff, query, QueryRequest};
use linchpin::ingestion::ingest;
use linchpin::model::{sha256_hex, Operation};
use linchpin::primitives::{capsule, CapsuleOptions};
use linchpin::search::{run_refs, RefsRequest};
use linchpin::store::SQLiteStore;
use serde_json::{json, Value};
use std::fs;
use tempfile::TempDir;

const LIB_COMMIT: &str = "1111111111111111111111111111111111111111";
const APP_COMMIT: &str = "2222222222222222222222222222222222222222";
const CALC: &str = "scip-typescript npm @t/lib 1.0.0 src/`index.ts`/calc().";
const OTHER: &str = "scip-typescript npm @t/lib 1.0.0 src/`index.ts`/other().";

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

fn enc_index(tool_name: &str, docs: &[Vec<u8>]) -> Vec<u8> {
    let mut tool = Vec::new();
    push_len(&mut tool, 1, tool_name.as_bytes());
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

struct Repo<'a> {
    name: &'a str,
    commit: &'a str,
    tool: &'a str,
    /// File, then its symbols: `true` marks a definition.
    files: &'a [(&'a str, &'a [(&'a str, bool)])],
    pins: Value,
}

fn load(dir: &TempDir, store: &SQLiteStore, view: &str, repos: &[Repo]) {
    let mut targets = Vec::new();
    for (n, r) in repos.iter().enumerate() {
        let mut docs = Vec::new();
        let mut checksums = serde_json::Map::new();
        for (path, symbols) in r.files {
            let mut occs = Vec::new();
            let mut infos = Vec::new();
            for (line, (sym, defines)) in symbols.iter().enumerate() {
                occs.push(enc_occ(&[line as i32, 0, 4], sym, i32::from(*defines)));
                if *defines {
                    infos.push(enc_sym_info_minimal(sym));
                }
            }
            docs.push(enc_doc(path, &occs, &infos));
            let text = format!("{view}{path}");
            checksums.insert((*path).to_string(), json!(sha256_hex(text.as_bytes())));
        }
        let scip = enc_index(r.tool, &docs);
        let file = format!("{view}-{n}.scip");
        fs::write(dir.path().join(&file), &scip).unwrap();
        targets.push(json!({
            "repo": r.name, "target": "main", "commit": r.commit, "indexer": r.tool,
            "verified": true, "status": "indexed", "scip": file, "sha256": sha256_hex(&scip),
            "checksums": checksums, "pins": r.pins,
        }));
    }
    let manifest = dir.path().join(format!("{view}.json"));
    fs::write(
        &manifest,
        json!({"view": view, "targets": targets}).to_string(),
    )
    .unwrap();
    let report = ingest(store, &manifest, None).unwrap();
    assert_eq!(report["unindexed"], json!([]), "{report}");
}

fn lib<'a>() -> Repo<'a> {
    Repo {
        name: "t/lib",
        commit: LIB_COMMIT,
        tool: "scip-typescript",
        files: &[("src/index.ts", &[(CALC, true), (OTHER, true)])],
        pins: json!({}),
    }
}

fn app<'a>(files: &'a [(&'a str, &'a [(&'a str, bool)])]) -> Repo<'a> {
    Repo {
        name: "t/app",
        commit: APP_COMMIT,
        tool: "scip-typescript",
        files,
        pins: json!({"t/lib": LIB_COMMIT}),
    }
}

/// The app defines one name of its own and uses `calc` from the compiled library.
const USES_CALC: &[(&str, &[(&str, bool)])] = &[(
    "a.ts",
    &[
        ("scip-typescript npm @t/app 1.0.0 `a.ts`/x.", true),
        (
            "scip-typescript npm @t/lib 1.0.0 dist/`index.d.ts`/calc().",
            false,
        ),
    ],
)];

fn setup(repos: &[Repo]) -> (TempDir, SQLiteStore) {
    let dir = TempDir::new().unwrap();
    let store = SQLiteStore::open_memory().unwrap();
    load(&dir, &store, "v", repos);
    (dir, store)
}

fn blast(store: &SQLiteStore, node: &str, scope: &AuthorizedScope) -> Value {
    let req = QueryRequest {
        view: "v",
        op: Operation::Blast,
        node,
        to: None,
        depth: 6,
        limit: 100,
        kinds: None,
    };
    query(store, &req, scope).unwrap()
}

fn unmatched(res: &Value) -> Vec<Value> {
    let gaps = res["gaps"].as_array().unwrap();
    let code = |g: &&Value| g["code"] == "UNMATCHED_PACKAGE_REFERENCE";
    gaps.iter().filter(code).cloned().collect()
}

#[test]
fn a_function_used_through_compiled_files_is_not_reported_as_unused() {
    let (_dir, store) = setup(&[lib(), app(USES_CALC)]);
    let all = AuthorizedScope::unrestricted_local();
    let res = blast(&store, &format!("scip:{CALC}"), &all);
    assert_eq!(res["coverage"], "partial", "{res}");
    let gaps = unmatched(&res);
    assert_eq!(gaps.len(), 1, "{res}");
    assert_eq!(gaps[0]["target"], "file:t/app//a.ts");
    let detail = gaps[0]["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("uses dist/index.d.ts/calc(). from @t/lib once,"),
        "{detail}"
    );
}

#[test]
fn refs_capsule_and_diff_report_the_compiled_use_too() {
    let (dir, store) = setup(&[lib(), app(USES_CALC)]);
    let all = AuthorizedScope::unrestricted_local();
    let req = RefsRequest {
        view: "v",
        repo: "t/lib",
        file: "src/index.ts",
        line: 1,
        column: 1,
        encoding: None,
        limit: 50,
        cursor: None,
    };
    let refs = run_refs(&store, &req, &all).unwrap();
    assert_eq!(unmatched(&refs).len(), 1, "{refs}");

    let node = format!("scip:{CALC}");
    let opts = CapsuleOptions {
        view: "v",
        focus: &node,
        radius_hops: 2,
        max_tokens: 8000,
        include: None,
        workspace_root: None,
        presubmit_policy: None,
    };
    let cap = capsule(&store, &opts, &all).unwrap();
    assert_eq!(cap["coverage"], "partial", "{cap}");

    let next = Repo {
        commit: "3333333333333333333333333333333333333333",
        ..lib()
    };
    load(&dir, &store, "w", &[next, app(USES_CALC)]);
    let changed = diff(&store, "v", "w", "t/lib", 6, 100, &all).unwrap();
    assert!(
        !unmatched(&changed["base"]).is_empty() || !unmatched(&changed["head"]).is_empty(),
        "{changed}"
    );
}

#[test]
fn a_function_nobody_names_is_still_answered_completely() {
    let (_dir, store) = setup(&[lib(), app(USES_CALC)]);
    let res = blast(
        &store,
        &format!("scip:{OTHER}"),
        &AuthorizedScope::unrestricted_local(),
    );
    assert_eq!(res["gaps"], json!([]), "{res}");
    assert_eq!(res["coverage"], "indexed_scope");
}

#[test]
fn a_name_the_bundler_numbered_still_counts() {
    let files: &[(&str, &[(&str, bool)])] = &[(
        "a.ts",
        &[(
            "scip-typescript npm @t/lib 1.0.0 dist/`bundle.d.ts`/calc$1().",
            false,
        )],
    )];
    let (_dir, store) = setup(&[lib(), app(files)]);
    let res = blast(
        &store,
        &format!("scip:{CALC}"),
        &AuthorizedScope::unrestricted_local(),
    );
    assert_eq!(unmatched(&res).len(), 1, "{res}");
}

#[test]
fn a_package_in_the_same_repo_counts_too() {
    let repo = Repo {
        files: &[
            (
                "a/src/index.ts",
                &[(
                    "scip-typescript npm @t/lib 1.0.0 a/src/`index.ts`/calc().",
                    true,
                )],
            ),
            (
                "b/use.ts",
                &[(
                    "scip-typescript npm @t/lib 1.0.0 a/dist/`index.d.ts`/calc().",
                    false,
                )],
            ),
        ],
        ..lib()
    };
    let (_dir, store) = setup(&[repo]);
    let node = "scip:scip-typescript npm @t/lib 1.0.0 a/src/`index.ts`/calc().";
    let res = blast(&store, node, &AuthorizedScope::unrestricted_local());
    assert_eq!(unmatched(&res).len(), 1, "{res}");
    assert_eq!(unmatched(&res)[0]["target"], "file:t/lib//b/use.ts");
    // It does not depend on itself.
    let res = blast(&store, "repo:t/lib", &AuthorizedScope::unrestricted_local());
    assert_eq!(res["edges"], json!([]), "{res}");
}

#[test]
fn repositories_are_linked_by_the_package_they_use() {
    let (_dir, store) = setup(&[lib(), app(USES_CALC)]);
    let res = blast(&store, "repo:t/lib", &AuthorizedScope::unrestricted_local());
    assert_eq!(res["coverage"], "indexed_scope", "{res}");
    assert_eq!(res["impacted_repos"], json!(["t/app"]));
    assert_eq!(res["edges"][0]["kind"], "repo_depends_on");
}

#[test]
fn a_repo_that_uses_a_removed_go_function_is_still_linked() {
    let go = |name: &str| format!("scip-go gomod ex.org/lib v1 `ex.org/lib`/{name}().");
    let (new, old) = (go("New"), go("Old"));
    let provider_files = [("lib.go", &[(new.as_str(), true)][..])];
    let user_files = [("main.go", &[(old.as_str(), false)][..])];
    let provider = Repo {
        tool: "scip-go",
        files: &provider_files,
        ..lib()
    };
    let user = Repo {
        tool: "scip-go",
        files: &user_files,
        ..app(USES_CALC)
    };
    let (_dir, store) = setup(&[provider, user]);
    let res = blast(&store, "repo:t/lib", &AuthorizedScope::unrestricted_local());
    assert_eq!(res["impacted_repos"], json!(["t/app"]), "{res}");
}

#[test]
fn without_a_pin_the_repository_link_is_a_gap() {
    let user = Repo {
        pins: json!({}),
        ..app(USES_CALC)
    };
    let (_dir, store) = setup(&[lib(), user]);
    let res = blast(&store, "repo:t/lib", &AuthorizedScope::unrestricted_local());
    assert_eq!(res["edges"], json!([]));
    assert_eq!(res["gaps"][0]["code"], "UNVERIFIED_BINDING", "{res}");
}

#[test]
fn a_caller_without_access_learns_nothing() {
    let (_dir, store) = setup(&[lib(), app(USES_CALC)]);
    let only_lib = AuthorizedScope::from_repos(["t/lib".to_string()].into());
    for node in [format!("scip:{CALC}"), "repo:t/lib".to_string()] {
        let res = blast(&store, &node, &only_lib);
        assert!(!res.to_string().contains("t/app"), "{res}");
        assert_eq!(res["gaps"], json!([]), "{res}");
    }
}

/// Pairs taken from the real output of `scip-typescript` for a library and its compiled files.
#[test]
fn compiled_names_match_their_source_and_nothing_else() {
    let same = [
        ("src/`index.ts`/E#A.", "dist/`index.d.ts`/E#A."),
        (
            "src/`index.ts`/K#`<get>g`().",
            "dist/`index.d.ts`/K#`<get>g`().",
        ),
        // A constructor parameter that is also a property.
        (
            "src/`index.ts`/K#`<constructor>`().(p)",
            "dist/`index.d.ts`/K#p.",
        ),
        ("src/`index.ts`/N/z.", "dist/`index.d.ts`/N/z."),
        // Unnamed types are counted per file, and can get another owner.
        (
            "src/`index.ts`/T#typeLiteral6:q.",
            "dist/`index.d.ts`/T#typeLiteral3:q.",
        ),
        (
            "src/`index.ts`/Opts#x.",
            "dist/`index.d.ts`/make.typeLiteral1:x.",
        ),
        ("src/`index.ts`/", "dist/`index.d.ts`/"),
        ("src/`index.ts`/calc().", "dist/`bundle.d.mts`/calc_2()."),
    ];
    let other = [
        ("src/`index.ts`/K#m().", "dist/`index.d.ts`/J#m()."),
        ("src/`index.ts`/K#m().", "dist/`index.d.ts`/m()."),
        ("src/`index.ts`/calc().", "dist/`index.d.ts`/calc_x()."),
        ("src/`index.ts`/calc().", "dist/`index.d.ts`/recalc()."),
        (
            "src/`index.ts`/K#`<constructor>`().",
            "dist/`index.d.ts`/K#",
        ),
        // A quoted name can hold any character.
        ("src/`index.ts`/K#`a.b`.", "dist/`index.d.ts`/K#a#b."),
        // The file is loaded, so nothing was compiled.
        ("src/`index.ts`/K#", "src/`index.ts`/K#`<constructor>`()."),
        ("src/`index.ts`/", "src/`data.json`/"),
    ];
    let cases = same
        .iter()
        .map(|c| (c, 1))
        .chain(other.iter().map(|c| (c, 0)));
    for ((source, compiled), expected) in cases {
        let name = |descriptor: &str| format!("scip-typescript npm @t/lib 1.0.0 {descriptor}");
        let (source, compiled) = (name(source), name(compiled));
        let lib_symbols = [(source.as_str(), true)];
        let app_symbols = [(compiled.as_str(), false)];
        let lib_files = [("src/index.ts", &lib_symbols[..])];
        let app_files = [("a.ts", &app_symbols[..])];
        let provider = Repo {
            files: &lib_files,
            ..lib()
        };
        let (_dir, store) = setup(&[provider, app(&app_files)]);
        let res = blast(
            &store,
            &format!("scip:{source}"),
            &AuthorizedScope::unrestricted_local(),
        );
        assert_eq!(
            unmatched(&res).len(),
            expected,
            "{source} and {compiled}: {res}"
        );
    }
}

#[test]
fn several_uses_in_one_file_are_one_gap() {
    let compiled = "scip-typescript npm @t/lib 1.0.0 dist/`index.d.ts`/calc().";
    let (_dir, store) = setup(&[
        lib(),
        app(&[("a.ts", &[(compiled, false), (compiled, false)])]),
    ]);
    let res = blast(
        &store,
        &format!("scip:{CALC}"),
        &AuthorizedScope::unrestricted_local(),
    );
    let gaps = unmatched(&res);
    assert_eq!(gaps.len(), 1, "{res}");
    assert!(
        gaps[0]["detail"].to_string().contains("more than once"),
        "{res}"
    );
}

#[test]
fn only_questions_about_users_look_for_compiled_uses() {
    let (_dir, store) = setup(&[lib(), app(USES_CALC)]);
    let node = format!("scip:{CALC}");
    let ask = |op, kinds| {
        let req = QueryRequest {
            view: "v",
            op,
            node: &node,
            to: None,
            depth: 6,
            limit: 100,
            kinds,
        };
        unmatched(&query(&store, &req, &AuthorizedScope::unrestricted_local()).unwrap()).len()
    };
    assert_eq!(ask(Operation::Deps, None), 0);
    assert_eq!(ask(Operation::Rdeps, Some(&["implements"][..])), 0);
    assert_eq!(ask(Operation::Rdeps, Some(&["references"][..])), 1);
}

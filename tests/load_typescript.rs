//! `linchpin load` with TypeScript code, and stand-ins for the programs that map it.
#![cfg(unix)]

mod world;

use serde_json::{json, Value};
use std::fs;
use world::*;

const PACKAGE: (&str, &str) = ("package.json", r#"{"name": "ui", "version": "1.0.0"}"#);
const LOCK: (&str, &str) = ("pnpm-lock.yaml", "");
const A: (&str, &str) = ("src/a.ts", "function calc() {}\nfunction other() {}\n");
const B: (&str, &str) = ("src/b.ts", "import { calc } from './a'\ncalc()\n");

/// Who uses the function on `line` of `src/a.ts`.
fn refs(world: &World, line: &str) -> Value {
    let at = ["--repo", "a/ui", "--file", "src/a.ts", "--line", line];
    let out = world.linchpin(&[&["refs", "--view", "main", "--column", "11"], &at[..]].concat());
    serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"))
}

#[test]
fn it_maps_typescript_code() {
    let world = World::with_typescript();
    // It needs no Go.
    world.program("go", "#!/bin/sh\nexit 1\n");
    let commit = world.commit_ts("a/ui", &[PACKAGE, LOCK, A, B], A.0);
    let report = world.load(&["./a/ui"]);
    let loaded = json!([{"repo": "a/ui", "commit": commit, "modules": ["ui"]}]);
    assert_eq!(report["loaded"], loaded);
    for empty in ["text_only", "partly_loaded", "unindexed"] {
        assert_eq!(report[empty], json!([]), "{report}");
    }
    let answer = refs(&world, "1");
    assert_eq!(users(&answer), ["a/ui/src/b.ts"], "{answer}");
    assert_eq!(answer["coverage"], "indexed_scope", "{answer}");
    let installs = ["pnpm install --frozen-lockfile --ignore-scripts --ignore-pnpmfile []"];
    assert_eq!(world.said("installs"), installs);
    let maps = ["index --no-progress-bar tsconfig.json"];
    assert_eq!(world.said("ts_maps"), maps);

    // The copy with the packages is gone, and nothing is done twice.
    let build = world.path("db.sqlite.work/build");
    assert_eq!(fs::read_dir(&build).unwrap().count(), 0);
    assert_eq!(world.load(&["./a/ui"])["changed"], false);
    assert_eq!(world.said("ts_maps"), maps);

    // What a stopped run left there goes too.
    fs::create_dir_all(build.join("old")).unwrap();
    world.load(&["./a/ui"]);
    assert!(!build.join("old").exists());
}

#[test]
fn a_file_that_misses_an_import_is_in_doubt_only_for_names_in_it() {
    let world = World::with_typescript();
    let plan = r#"{"projects": ["x.json", "y.json"], "partial": ["src/b.ts"],
                   "problem": "src/b.ts imports z, which isn't there"}"#;
    let files = [PACKAGE, LOCK, A, B, ("plan.json", plan)];
    world.commit_ts("a/ui", &files, A.0);
    let report = world.load(&["./a/ui"]);
    let hole = json!([{"repo": "a/ui", "folder": "", "files": 1,
                       "reason": "src/b.ts imports z, which isn't there"}]);
    assert_eq!(report["partly_loaded"], hole);
    assert_eq!(
        world.said("ts_maps"),
        ["index --no-progress-bar x.json y.json"]
    );
    let used = refs(&world, "1");
    assert_eq!(users(&used), ["a/ui/src/b.ts"]);
    assert_eq!(codes(&used), ["SKIPPED_FILE_MATCH"].into());
    let detail = used["gaps"][0]["detail"].as_str().unwrap();
    assert!(detail.contains("partly mapped TS file mentions"), "{used}");
    // The file imports the module of this one too, but never says its name.
    let unused = refs(&world, "2");
    assert_eq!(unused["results"], json!([]));
    assert_eq!(unused["coverage"], "indexed_scope", "{unused}");
}

#[test]
fn packages_that_cannot_be_fetched_are_tried_again() {
    let world = World::with_typescript();
    write_file(&world.path("bin"), "no_install", "");
    let plan = r#"{"projects": ["x.json"], "partial": ["src/b.ts"],
                   "problem": "src/b.ts imports z, which isn't there"}"#;
    world.commit_ts("a/ui", &[PACKAGE, LOCK, A, B, ("plan.json", plan)], A.0);
    let report = world.load(&["./a/ui"]);
    let why = "src/b.ts imports z, which isn't there. pnpm install failed in .: no such package";
    assert_eq!(report["partly_loaded"][0]["reason"], why);
    fs::remove_file(world.path("bin/no_install")).unwrap();
    let report = world.load(&["./a/ui"]);
    let why = "src/b.ts imports z, which isn't there";
    assert_eq!(report["partly_loaded"][0]["reason"], why);
    world.load(&["./a/ui"]);
    assert_eq!(world.said("installs").len(), 2);
}

#[test]
fn code_that_cannot_be_mapped_is_reported() {
    let world = World::with_typescript();
    world.commit_ts("a/ui", &[PACKAGE, LOCK, A, B, ("broken", "")], A.0);
    let report = world.load(&["./a/ui"]);
    let unindexed = report["unindexed"].to_string();
    assert!(unindexed.contains("cannot map this"), "{report}");
    assert_eq!(codes(&refs(&world, "1")), ["UNINDEXED"].into());

    world.commit_ts("a/ui", &[("plan.json", "?")], A.0);
    let unindexed = world.load(&["./a/ui"])["unindexed"].to_string();
    assert!(unindexed.contains("list of its TypeScript"), "{unindexed}");
}

#[test]
fn go_code_is_loaded_when_the_typescript_tool_is_missing() {
    let world = World::with_typescript();
    world.program("scip-typescript", "#!/bin/sh\necho no node here\nexit 1\n");
    world.commit("a/lib", &[lib(&["Calc"])]);
    write_file(&world.path("a/lib"), "web/a.ts", "function calc() {}\n");
    let commit = world.save("a/lib");
    let report = world.load(&["./a/lib"]);
    assert_eq!(report["loaded"][0]["modules"], json!(["ex.org/lib"]));
    let entry = &report["text_only"][0];
    assert_eq!(entry["commit"], json!(commit));
    let why = entry["reason"].as_str().unwrap();
    assert!(
        why.contains("no node here") && why.contains("npm install -g @sourcegraph/scip-typescript"),
        "{why}"
    );
    // TypeScript code can't use Go code.
    assert_eq!(world.refs("a/lib", "a.go", "3")["gaps"], json!([]));

    // With the tool, both are mapped.
    world.program("ts", "#!/bin/sh\ncp /dev/null \"$5\"; echo 1\n");
    let tool = world.path("bin/ts");
    let args = ["./a/lib", "--scip-typescript", tool.to_str().unwrap()];
    let report = world.load(&args);
    assert_eq!(report["text_only"], json!([]));
    assert_eq!(
        report["loaded"][0]["modules"],
        json!(["ex.org/lib", "a/lib"])
    );
    assert_eq!(world.said("installs"), Vec::<String>::new());
}

#[test]
fn a_file_with_holes_is_in_doubt_wherever_it_can_use_the_name() {
    let world = World::with_typescript();
    let plan = |files: &str| {
        format!(r#"{{"projects": ["x"], "partial": [{files}], "problem": "x imports y"}}"#)
    };
    let own = plan(r#""src/broken.ts""#);
    let broken = ("src/broken.ts", "export const = = {{\n");
    let files = [PACKAGE, LOCK, A, broken, ("plan.json", &own)];
    world.commit_ts("a/ui", &files, A.0);
    let app = plan(r#""src/uses.ts", "src/quiet.ts", "src/apart.ts""#);
    let files = [
        ("package.json", r#"{"name": "app", "version": "1.0.0"}"#),
        LOCK,
        ("src/uses.ts", "import { x } from 'ui'\nx.calc\n"),
        ("src/quiet.ts", "import { x } from 'ui'\nx.y\n"),
        ("src/apart.ts", "import { x } from 'z'\nx.calc\n"),
        ("plan.json", &app),
    ];
    world.commit_ts("a/app", &files, A.0);
    world.load(&["./a/ui", "./a/app"]);
    let answer = refs(&world, "1");
    let gaps = answer["gaps"].as_array().unwrap().iter();
    let places: Vec<&str> = gaps.map(|gap| gap["target"].as_str().unwrap()).collect();
    let expected = ["file:a/app//src/uses.ts", "file:a/ui//src/broken.ts"];
    assert_eq!(places, expected, "{answer}");
}

#[test]
fn of_an_older_version_only_the_go_code_in_use_is_mapped() {
    let world = World::with_typescript();
    let extra = Module {
        folder: "extra",
        name: "ex.org/lib/extra",
        defines: &["Other"],
        ..EMPTY
    };
    world.commit("a/lib", &[lib(&["Calc"]), extra]);
    write_file(&world.path("a/lib"), "web/a.ts", "function calc() {}\n");
    world.program("scip-typescript", "#!/bin/sh\necho no\nexit 1\n");
    let old = world.save("a/lib");
    world.git("a/lib", &["tag", "v1.0.0"]);
    world.commit("a/lib", &[lib(&["Calc", "New"])]);
    world.commit("a/app", &[app(&[("ex.org/lib", "v1.0.0", "Calc")])]);
    let report = world.load(&["./a/lib", "./a/app"]);
    assert_eq!(report["older_versions"][0]["commit"], json!(old));
    let mapped = world.said("maps");
    let mapped = mapped.iter().filter(|folder| folder.contains(&old));
    assert_eq!(mapped.count(), 1, "{report}");
}

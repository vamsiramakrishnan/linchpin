//! `linchpin breaks`: projects that names and signatures leave in doubt are compiled.
#![cfg(unix)]

mod world;

use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::process::{Output, Stdio};
use world::*;

/// `a/app` mentions `Calc` in a way that Linchpin can't read, and the edited library changes its
/// arguments. `compiler` is what the stand-in for Go does when it compiles `a/app`: `$lib` is the
/// library, and `problem <folder> <text>` prints what is wrong.
fn doubt(compiler: &str) -> World {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc(a int)"])]);
    world.git("a/lib", &["tag", "v1.0.0"]);
    world.commit("a/app", &[app(&[("ex.org/lib", "v1.0.0", "Calc")])]);
    finish(&world, compiler);
    world
}

fn finish(world: &World, compiler: &str) {
    world.load(&["./a/lib", "./a/app"]);
    world.write("a/lib", &[lib(&["Calc(a int, b int)"])]);
    fs::write(world.path("bin/compile_ex.org_app"), compiler).unwrap();
}

fn run(world: &World, args: &[&str]) -> Output {
    world.linchpin(&[&["breaks", "a/lib", "--require-complete"], args].concat())
}

fn breaks(world: &World, args: &[&str]) -> Value {
    let out = run(world, args);
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"));
    assert!(!answer.to_string().contains("all_files"), "{answer}");
    answer
}

/// The entry of `a/app`, which is in this list and in no other.
fn only<'a>(answer: &'a Value, list: &str) -> &'a Value {
    let lists = [
        "breaks",
        "may_break",
        "not_checked",
        "no_break_found",
        "already_breaks",
        "may_already_break",
    ];
    for other in lists {
        let count = answer[other].as_array().unwrap().len();
        assert_eq!(count, usize::from(other == list), "{other}: {answer}");
    }
    &answer[list][0]
}

/// The libraries that `a/app` was compiled with.
fn compiled(world: &World) -> Vec<String> {
    let log = fs::read_to_string(world.path("bin/compiled")).unwrap_or_default();
    let library = |line: &str| line.split(' ').nth(1).unwrap().to_string();
    log.lines().map(library).collect()
}

#[test]
fn an_agent_can_skip_the_compiler() {
    let world = doubt(":");
    let ask = |arguments: Value| -> Value {
        let mut command = world.command(env!("CARGO_BIN_EXE_linchpin"));
        command.args(["mcp", "--workspace-root"]);
        command.arg(world.path("a/lib"));
        let mut server = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let call = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "breaks", "arguments": arguments},
        });
        writeln!(server.stdin.take().unwrap(), "{call}").unwrap();
        let out = server.wait_with_output().unwrap();
        let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
        let text = answer["result"]["content"][0]["text"].as_str();
        serde_json::from_str(text.unwrap_or_else(|| panic!("{answer}"))).unwrap()
    };
    only(&ask(json!({"compile": false})), "may_break");
    only(&ask(json!({})), "no_break_found");
}

/// Only the edited library asks for two numbers.
const EDITED: &str = "grep -q 'b int' \"$lib/a.go\"";

#[test]
fn a_project_that_compiles_with_the_change_is_cleared() {
    let world = doubt(":");
    let folder = world.git("a/lib", &["status", "--porcelain"]);
    let out = run(&world, &[]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let answer = breaks(&world, &[]);
    let entry = only(&answer, "no_break_found");
    assert_eq!(entry["compiled"], true);
    assert_eq!(entry["names"], Value::Null);
    assert_eq!(answer["checked"]["compiled"], 1);
    let note = answer["checked"]["note"].as_str().unwrap();
    assert!(note.contains("left a doubt: 1. Settled: 1."), "{note}");
    assert_eq!(answer["coverage"], "indexed_scope");
    // Nothing was wrong, so there was no need to try the loaded library.
    let with = compiled(&world);
    assert_eq!(with.len(), 2);
    assert_eq!(with[0], with[1], "Go can't reuse what it built");
    assert_eq!(world.git("a/lib", &["status", "--porcelain"]), folder);
}

#[test]
fn a_project_without_a_doubt_is_not_compiled() {
    let world = doubt(":");
    world.write("a/lib", &[lib(&["Other"])]);
    let answer = breaks(&world, &[]);
    assert_eq!(only(&answer, "breaks")["errors"], Value::Null);
    assert_eq!(answer["checked"]["compiled"], 0);
    let note = answer["checked"]["note"].as_str().unwrap();
    assert!(note.contains("No compiler was run."), "{note}");
    assert_eq!(compiled(&world), Vec::<String>::new());
}

#[test]
fn new_compile_errors_are_a_certain_break() {
    let errors = (1..=6).map(|n| format!(r"\n./a.go:{n}:7: wrong {n}"));
    let errors: String = errors.collect();
    let old = r##"problem "$PWD/old" '# ex.org/app/old\nold/b.go:1:1: before'"##;
    let world = doubt(&format!(
        "{old}\nif {EDITED}; then problem \"$PWD\" '# ex.org/app{errors}'; fi\n"
    ));
    let answer = breaks(&world, &[]);
    let entry = only(&answer, "breaks");
    assert_eq!(entry["error_count"], 6, "{answer}");
    let shown = entry["errors"].as_array().unwrap();
    assert_eq!(shown.len(), 5);
    let first = json!({"file": "a.go", "line": 1, "message": "wrong 1"});
    assert_eq!(shown[0], first);
    assert_eq!(entry["names"][0]["used_at"][0]["file"], "a.go");
    let note = answer["checked"]["note"].as_str().unwrap();
    assert!(note.contains("left a doubt: 1. Settled: 1."), "{note}");
    let summary = answer["summary"].as_str().unwrap();
    assert!(
        summary.contains("Stops compiling because of this change: a/app"),
        "{summary}"
    );
    // It was compiled with the edited library, and then with the loaded one.
    let with = compiled(&world);
    assert_eq!(with.len(), 2);
    assert_ne!(with[0], with[1]);
}

#[test]
fn trouble_in_the_same_place_before_leaves_the_doubt() {
    let world = doubt(r##"problem "$PWD" '# ex.org/app\n./a.go:9:9: undefined: x'"##);
    let answer = breaks(&world, &[]);
    let why = only(&answer, "may_break")["not_settled"].as_str().unwrap();
    assert!(why.contains("with the loaded version either"), "{why}");
    assert!(why.contains("undefined: x"), "{why}");
    assert_eq!(answer["checked"]["compiled"], 1);
    let note = answer["checked"]["note"].as_str().unwrap();
    assert!(note.contains("left a doubt: 1. Settled: 0."), "{note}");
}

#[test]
fn a_part_that_never_compiles_here_counts_only_if_it_uses_what_changed() {
    let world = doubt(r##"problem "$PWD/gen" '# ex.org/app/gen\ngen/c.go:1:1: no such header'"##);
    let answer = breaks(&world, &[]);
    assert_eq!(only(&answer, "no_break_found")["compiled"], true);

    // Here the same trouble comes with the change, in something that isn't the project's.
    let outside = format!("if {EDITED}; then problem \"$lib\" 'no such package'; fi");
    let world = doubt(&outside);
    let answer = breaks(&world, &[]);
    let why = only(&answer, "may_break")["not_settled"].as_str().unwrap();
    assert!(
        why.contains("something it needs doesn't compile: no such package"),
        "{why}"
    );
}

#[test]
fn code_that_go_leaves_out_on_this_computer_leaves_the_doubt() {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc(a int)"])]);
    world.git("a/lib", &["tag", "v1.0.0"]);
    world.commit("a/app", &[app(&[("ex.org/lib", "v1.0.0", "Calc")])]);
    // The map doesn't have this file, and it may use the name.
    let more = "package x\n\nimport \"ex.org/lib\"\n\nfunc _() { lib.Calc(1) }\n";
    fs::write(world.path("a/app/b_windows.go"), more).unwrap();
    world.save("a/app");
    finish(&world, ":");
    let answer = breaks(&world, &[]);
    assert_eq!(only(&answer, "not_checked")["compiled"], true, "{answer}");
    let note = answer["checked"]["note"].as_str().unwrap();
    assert!(note.contains("Settled: 0."), "{note}");
    assert_eq!(run(&world, &[]).status.code(), Some(3));
}

#[test]
fn a_module_in_a_folder_and_files_made_by_a_build_are_compiled_too() {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc(a int)"])]);
    world.git("a/lib", &["tag", "v1.0.0"]);
    let calls = [("ex.org/lib", "v1.0.0", "Calc")];
    let deep = Module {
        folder: "deep/down",
        ..app(&calls)
    };
    world.commit("a/app", &[deep]);
    fs::write(world.path("bin/embeds_ex.org_app"), "pages/*\n").unwrap();
    finish(&world, ":");
    let answer = breaks(&world, &[]);
    assert_eq!(only(&answer, "no_break_found")["compiled"], true);
    let overlay = fs::read_to_string(world.path("bin/overlay")).unwrap();
    assert!(overlay.contains("deep/down/pages/x"), "{overlay}");
    assert_eq!(compiled(&world).len(), 2, "once without the files");
}

#[test]
fn a_compiler_that_fails_or_takes_too_long_leaves_the_doubt() {
    let world = doubt("echo 'it fell over' >&2; exit 1");
    let answer = breaks(&world, &[]);
    let why = only(&answer, "may_break")["not_settled"].as_str().unwrap();
    assert!(why.contains("it fell over"), "{why}");

    let world = doubt("exec sleep 20");
    let answer = breaks(&world, &["--timeout", "2"]);
    let why = only(&answer, "may_break")["not_settled"].as_str().unwrap();
    assert!(why.contains("stopped after 2 seconds"), "{why}");
}

#[test]
fn nothing_is_compiled_if_you_say_so_or_may_not_read_all_of_it() {
    let world = doubt(":");
    let answer = breaks(&world, &["--no-compile"]);
    assert_eq!(only(&answer, "may_break")["not_settled"], Value::Null);

    let policy = json!({
        "epoch": "e", "hmac_secret": "a-secret-for-this-test",
        "users": {"me": ["a/lib", "a/app"]}, "workloads": {"ide": ["a/lib", "a/app"]},
    });
    fs::write(world.path("policy.json"), policy.to_string()).unwrap();
    let mut command = world.command(env!("CARGO_BIN_EXE_linchpin"));
    command
        .env("LINCHPIN_AUTH_POLICY", world.path("policy.json"))
        .env("LINCHPIN_USER", "me")
        .env("LINCHPIN_WORKLOAD", "ide")
        .args(["breaks", "a/lib"]);
    let out = command.output().unwrap();
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"));
    only(&answer, "may_break");
    assert_eq!(compiled(&world), Vec::<String>::new());
}

/// `a/app` uses only `Keep`, and a library that it uses calls `Calc` like this.
fn through(code: &str, compiler: &str) -> World {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc(a int)", "Keep"])]);
    world.git("a/lib", &["tag", "v1.0.0"]);
    world.commit("a/app", &[app(&[("ex.org/lib", "v1.0.0", "Keep")])]);
    world.wrap(&format!("package x\n\nimport \"ex.org/lib\"\n\n{code}\n"));
    world.load(&["./a/lib", "./a/app"]);
    world.write("a/lib", &[lib(&["Calc(a int, b int)", "Keep"])]);
    fs::write(world.path("bin/compile_ex.org_app"), compiler).unwrap();
    world
}

#[test]
fn a_library_in_between_can_break_a_project_that_never_uses_the_changed_name() {
    let world = through("func w() { x.Calc(1) }", ":");
    let answer = breaks(&world, &["--no-compile"]);
    let entry = only(&answer, "breaks");
    assert_eq!(entry["names"].as_array().unwrap().len(), 1, "{answer}");
    let name = &entry["names"][0];
    assert_eq!(name["name"], "ex.org/lib.Calc");
    assert_eq!(name["certain"], true);
    assert_eq!(
        name["through"],
        json!([{
            "library": "ex.org/wrap", "version": "v1.0.0", "certain": true,
            "used_at": {"file": "a.go", "line": 5},
        }])
    );
    assert_eq!((name.get("uses"), name.get("used_at")), (None, None));
    let summary = answer["summary"].as_str().unwrap();
    let first = "Libraries that need a change first, with how many projects wait for each: \
                 ex.org/wrap (1).";
    assert!(summary.contains(first), "{summary}");

    // An edit that this library doesn't notice is fine.
    world.write("a/lib", &[lib(&["Calc(a int)", "Keep", "More"])]);
    only(&breaks(&world, &["--no-compile"]), "no_break_found");
}

#[test]
fn a_doubt_about_a_library_in_between_is_compiled() {
    let code = "var W = x.Calc";
    let world = through(code, ":");
    let answer = breaks(&world, &["--no-compile"]);
    let name = &only(&answer, "may_break")["names"][0];
    assert_eq!(name["through"][0]["certain"], false);
    let summary = answer["summary"].as_str().unwrap();
    assert!(!summary.contains("need a change first"), "{summary}");
    let answer = breaks(&world, &[]);
    assert_eq!(only(&answer, "no_break_found")["compiled"], true);

    let wrong = r##"if grep -q 'b int' "$lib/a.go"; then
        wrap="$here/gopath/ex.org/!wrap@v1.0.0/deep"
        problem "$PWD" "# ex.org/Wrap/deep\n$wrap/b.go:5:9: not enough arguments"
      fi"##;
    let world = through(code, wrong);
    let answer = breaks(&world, &[]);
    let entry = only(&answer, "breaks");
    assert_eq!(
        entry["errors"],
        json!([{
            "library": "ex.org/Wrap", "version": "v1.0.0", "file": "deep/b.go", "line": 5,
            "message": "not enough arguments",
        }]),
        "{answer}"
    );
    let summary = answer["summary"].as_str().unwrap();
    assert!(summary.contains("ex.org/Wrap (1)."), "{summary}");

    // It never compiled here, so this says nothing about the change.
    let always = wrong.replace("grep -q 'b int' \"$lib/a.go\"", "true");
    let world = through(code, &always);
    only(&breaks(&world, &[]), "may_break");
}

#[test]
fn a_project_whose_libraries_were_not_looked_at_is_never_called_fine() {
    let world = through("func w() { x.Calc(1) }", ":");
    fs::write(world.path("bin/packages_ex.org_app"), "exit 1").unwrap();
    // The first list is kept, because the map is.
    fs::remove_dir_all(world.path("db.sqlite.work")).unwrap();
    world.git("a/lib", &["checkout", "-q", "."]);
    world.load(&["./a/lib", "./a/app"]);
    world.write("a/lib", &[lib(&["Calc(a int, b int)", "Keep"])]);
    let answer = breaks(&world, &["--no-compile"]);
    only(&answer, "not_checked");
    let detail = answer["gaps"][0]["detail"].as_str().unwrap();
    assert!(
        detail.contains("other libraries it uses were not looked at"),
        "{detail}"
    );
}

#[test]
fn a_project_that_never_uses_the_library_itself_is_compared_too() {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc(a int)", "Keep"])]);
    world.git("a/lib", &["tag", "v1.0.0"]);
    world.commit("a/app", &[app(&[])]);
    world.wrap("package x\n\nimport \"ex.org/lib\"\n\nfunc w() { x.Calc(1) }\n");
    world.load(&["./a/lib", "./a/app"]);
    world.write("a/lib", &[lib(&["Calc(a int, b int)", "Keep"])]);
    let answer = breaks(&world, &["--no-compile"]);
    let through = &only(&answer, "breaks")["names"][0]["through"];
    assert_eq!(through[0]["library"], "ex.org/wrap");
    world.write("a/lib", &[lib(&["Calc(a int)"])]);
    only(&breaks(&world, &["--no-compile"]), "no_break_found");
}

#[test]
fn what_a_project_uses_itself_decides_which_version_it_is_compared_with() {
    let world = World::new();
    let one = |defines| Module {
        name: "ex.org/one",
        folder: "one",
        defines,
        ..EMPTY
    };
    world.commit("a/lib", &[lib(&["Calc(a int)"]), one(&["One"])]);
    let first = world.git("a/lib", &["rev-parse", "HEAD"]);
    world.git("a/lib", &["tag", "v1.0.0"]);
    world.commit("a/lib", &[lib(&["Calc(a int)"]), one(&["One", "Two"])]);
    world.git("a/lib", &["tag", "one/v1.1.0"]);
    // `ex.org/lib`, from the older commit, comes only through `ex.org/wrap`.
    world.commit("a/app", &[app(&[("ex.org/one", "v1.1.0", "One")])]);
    world.wrap("package x\n\nimport \"ex.org/lib\"\n\nfunc w() { x.Calc(1) }\n");
    let report = world.load(&["./a/lib", "./a/app"]);
    assert_eq!(report["unknown_versions"], json!([]), "{report}");
    let pins = world.pins("a/app", "go");
    assert!(!pins.to_string().contains(&first), "{pins}");
}

//! `linchpin breaks`: what a change that is not merged yet does to other repositories.
#![cfg(unix)]

mod world;

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use world::*;

fn breaks(world: &World, args: &[&str]) -> Value {
    let out = world.linchpin(&[&["breaks"], args].concat());
    serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"))
}

fn refuses(world: &World, args: &[&str]) -> String {
    let out = world.linchpin(&[&["breaks"], args].concat());
    assert!(!out.status.success() && out.stdout.is_empty(), "{out:?}");
    String::from_utf8(out.stderr).unwrap()
}

fn repos<'a>(answer: &'a Value, list: &str) -> Vec<&'a str> {
    let rows = answer[list].as_array().unwrap().iter();
    let mut repos: Vec<&str> = rows.map(|row| row["repo"].as_str().unwrap()).collect();
    repos.sort_unstable();
    repos
}

/// The names behind the first entry of a list, without their package.
fn names<'a>(answer: &'a Value, list: &str) -> Vec<&'a str> {
    let names = answer[list][0]["names"].as_array().unwrap().iter();
    let short = |n: &'a Value| n["name"].as_str().unwrap().rsplit('.').next().unwrap();
    names.map(short).collect()
}

fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(here) = stack.pop() {
        for entry in fs::read_dir(&here).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                found.insert(path.clone(), fs::read(path).unwrap());
            }
        }
    }
    found
}

fn user<'a>(name: &'a str, calls: &'a [(&'a str, &'a str, &'a str)]) -> Module<'a> {
    Module {
        name,
        calls,
        ..EMPTY
    }
}

/// A library that had `Old` in its first release. `a/app` calls `Calc`, `a/other` calls `Keep`,
/// and `a/behind` still calls `Old`.
fn three_projects() -> World {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc", "Keep", "Old"])]);
    world.git("a/lib", &["tag", "v1.0.0"]);
    world.commit("a/lib", &[lib(&["Calc", "Keep"])]);
    world.git("a/lib", &["tag", "v1.1.0"]);
    let at = |function| [("ex.org/lib", "v1.1.0", function)];
    world.commit("a/app", &[user("ex.org/app", &at("Calc"))]);
    world.commit("a/other", &[user("ex.org/other", &at("Keep"))]);
    let old = [
        ("ex.org/lib", "v1.0.0", "Old"),
        ("ex.org/lib", "v1.0.0", "Keep"),
    ];
    world.commit("a/behind", &[user("ex.org/behind", &old)]);
    world.load(&["./a/lib", "./a/app", "./a/other", "./a/behind"]);
    world
}

#[test]
fn a_folder_can_have_a_name_that_looks_like_a_secret() {
    let world = World::new();
    world.commit("a/token-lib", &[lib(&["Calc"])]);
    world.git("a/token-lib", &["tag", "v1.0.0"]);
    let calls = [("ex.org/lib", "v1.0.0", "Calc")];
    world.commit("a/app", &[user("ex.org/app", &calls)]);
    world.load(&["./a/token-lib", "./a/app"]);
    world.write("a/token-lib", &[lib(&["Other"])]);
    let answer = breaks(&world, &["a/token-lib"]);
    assert_eq!(repos(&answer, "breaks"), ["a/app"], "{answer}");
}

#[test]
fn it_says_who_an_uncommitted_change_breaks_and_leaves_everything_as_it_was() {
    let world = three_projects();
    let same = breaks(&world, &["a/lib"]);
    assert_eq!(repos(&same, "breaks"), Vec::<&str>::new(), "{same}");
    assert_eq!(same["changed_names"], 0);

    world.write("a/lib", &[lib(&["Keep"])]);
    let database = files(&world.path(""))
        .into_iter()
        .filter(|(path, _)| path.to_string_lossy().contains("db.sqlite"));
    let database: Vec<_> = database.collect();
    let folder = files(&world.path("a/lib"));
    let answer = breaks(&world, &["a/lib", "--require-complete"]);
    assert_eq!(repos(&answer, "breaks"), ["a/app"], "{answer}");
    assert_eq!(names(&answer, "breaks"), ["Calc"]);
    let entry = &answer["breaks"][0];
    assert_eq!(
        entry["names"][0]["used_at"],
        json!([{"file": "a.go", "line": 3}])
    );
    assert_eq!(repos(&answer, "no_break_found"), ["a/other"]);
    // This one has trouble with the loaded version already, and the change adds none.
    assert_eq!(repos(&answer, "already_breaks"), ["a/behind"]);
    assert_eq!(
        answer["already_breaks"][0]["changed_before"],
        json!(["ex.org/lib.Old"])
    );
    assert!(answer["already_breaks"][0].get("names").is_none());
    assert_eq!(repos(&answer, "may_break"), Vec::<&str>::new());
    assert_eq!(repos(&answer, "not_checked"), Vec::<&str>::new());
    assert_eq!(answer["repo"], "a/lib");
    assert_eq!(answer["changed_names"], 1);
    assert_eq!(answer["checked"]["compared"], 3);
    assert_eq!(answer["does_not_compile"], json!([]));
    assert_eq!(answer["coverage"], "indexed_scope");
    assert_eq!(
        answer["summary"],
        "Stops compiling because of this change: a/app. Doesn't compile with the loaded \
         version either: a/behind."
    );

    assert_eq!(files(&world.path("a/lib")), folder);
    for (path, before) in database {
        assert_eq!(fs::read(&path).unwrap(), before, "{path:?}");
    }
    let desk = world.path("home/.cache/linchpin/breaks");
    let mode = fs::metadata(&desk).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700, "others can read the copy");
    let left = files(&desk);
    assert!(
        left.values().all(Vec::is_empty) && left.len() == 1,
        "{left:?}"
    );

    // Committing the change makes no difference.
    world.save("a/lib");
    assert_eq!(breaks(&world, &["a/lib"]), answer);
}

#[test]
fn a_project_that_is_behind_is_called_broken_only_if_that_is_certain() {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc", "Keep"])]);
    world.git("a/lib", &["tag", "v1.0.0"]);
    world.commit("a/lib", &[lib(&["Calc", "Keep(n int)"])]);
    // This use isn't a call that Linchpin can read, so it may be fine.
    let old = [("ex.org/lib", "v1.0.0", "Keep")];
    world.commit("a/behind", &[user("ex.org/behind", &old)]);
    world.load(&["./a/lib", "./a/behind"]);
    world.write("a/lib", &[lib(&["Keep(n int)"])]);
    let answer = breaks(&world, &["a/lib"]);
    assert_eq!(
        repos(&answer, "may_already_break"),
        ["a/behind"],
        "{answer}"
    );
    let entry = &answer["may_already_break"][0];
    assert_eq!(entry["changed_before"], json!(["ex.org/lib.Keep"]));
    assert_eq!(repos(&answer, "already_breaks"), Vec::<&str>::new());
    assert_eq!(
        answer["summary"],
        "Nothing is certain to stop compiling because of this change. Uses something that the \
         loaded version has changed, and nothing of your change: a/behind."
    );
}

#[test]
fn it_reads_the_calls_of_a_function_whose_arguments_changed() {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc(a int)"])]);
    world.git("a/lib", &["tag", "v1.0.0"]);
    let call = |code| [("ex.org/lib", "v1.0.0", code)];
    world.commit("a/one", &[user("ex.org/one", &call("Calc(1)"))]);
    world.commit("a/other", &[user("ex.org/other", &call("Calc"))]);
    world.load(&["./a/lib", "./a/one", "./a/other"]);
    world.write("a/lib", &[lib(&["Calc(a int, b int)"])]);
    let answer = breaks(&world, &["a/lib", "--no-compile"]);
    assert_eq!(repos(&answer, "breaks"), ["a/one"], "{answer}");
    assert_eq!(repos(&answer, "may_break"), ["a/other"]);
    world.write("a/lib", &[lib(&["Calc(a int, more ...int)"])]);
    let answer = breaks(&world, &["a/lib", "--no-compile"]);
    assert_eq!(repos(&answer, "no_break_found"), ["a/one"], "{answer}");
    assert_eq!(repos(&answer, "may_break"), ["a/other"]);
}

#[test]
fn a_project_that_is_behind_can_also_be_broken_by_the_change() {
    let world = three_projects();
    world.write("a/lib", &[lib(&["Calc"])]);
    let answer = breaks(&world, &["a/lib"]);
    assert_eq!(
        repos(&answer, "breaks"),
        ["a/behind", "a/other"],
        "{answer}"
    );
    assert_eq!(names(&answer, "breaks"), ["Keep"]);
    let entries = answer["breaks"].as_array().unwrap();
    let behind = entries.iter().find(|e| e["repo"] == "a/behind").unwrap();
    assert_eq!(behind["changed_before"], json!(["ex.org/lib.Old"]));
    assert_eq!(repos(&answer, "no_break_found"), ["a/app"]);
}

#[test]
fn it_reads_the_files_that_git_would_commit() {
    let world = three_projects();
    let lib_dir = world.path("a/lib");
    // Staged one way and then changed again: what is in the folder counts.
    world.write("a/lib", &[lib(&["Calc"])]);
    world.git("a/lib", &["add", "-A"]);
    world.write("a/lib", &[lib(&["Keep"])]);
    let staged = world.git("a/lib", &["diff", "--cached", "--raw"]);
    // A new file, and one that Git is told to ignore. Both hold modules that nobody may miss.
    let more = Module {
        folder: "more",
        name: "ex.org/lib/more",
        defines: &["New"],
        ..EMPTY
    };
    let ignored = Module {
        folder: "ignored",
        name: "ex.org/lib/ignored",
        ..more
    };
    world.write("a/lib", &[more, ignored]);
    fs::write(lib_dir.join(".git/info/exclude"), "ignored/\n").unwrap();
    let _ = fs::remove_file(world.path("bin/maps"));
    let answer = breaks(&world, &["a/lib"]);
    assert_eq!(repos(&answer, "breaks"), ["a/app"], "{answer}");
    let maps = fs::read_to_string(world.path("bin/maps")).unwrap();
    assert!(
        maps.contains("/more\n") && !maps.contains("ignored"),
        "{maps}"
    );
    assert_eq!(world.git("a/lib", &["diff", "--cached", "--raw"]), staged);

    // Every run maps in the same place, so that Go can reuse what it built.
    breaks(&world, &["a/lib"]);
    let maps = fs::read_to_string(world.path("bin/maps")).unwrap();
    let mut places: Vec<&str> = maps.lines().collect();
    assert_eq!(places.len(), 4);
    places.dedup();
    places.sort_unstable();
    places.dedup();
    assert_eq!(places.len(), 2, "{places:?}");
}

#[test]
fn a_file_changed_right_after_it_was_staged_is_read_again() {
    let world = three_projects();
    // Both have the same size, and get the same time as Git's list of staged files. Then only the
    // time of that list tells Git to look again.
    let when = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
    let same_time = |file: &str| {
        let file = fs::File::options()
            .write(true)
            .open(world.path("a/lib").join(file));
        file.unwrap().set_modified(when).unwrap();
    };
    world.git("a/lib", &["config", "core.trustctime", "false"]);
    world.write("a/lib", &[lib(&["Calc"])]);
    same_time("a.go");
    same_time("map.scip");
    world.git("a/lib", &["add", "-A"]);
    world.write("a/lib", &[lib(&["Keep"])]);
    for file in ["a.go", "map.scip", ".git/index"] {
        same_time(file);
    }
    let answer = breaks(&world, &["a/lib"]);
    assert_eq!(repos(&answer, "breaks"), ["a/app"], "{answer}");
}

#[test]
fn a_project_that_follows_a_branch_uses_the_loaded_version() {
    let world = three_projects();
    let work = world.path("db.sqlite.work");
    // `load` writes a manifest for each view, and names them after it.
    let view: Value = serde_json::from_slice(&world.linchpin(&["view", "main"]).stdout).unwrap();
    let manifest = work.join(format!("{}.json", view["view"].as_str().unwrap()));
    let mut doc: Value = serde_json::from_slice(&fs::read(manifest).unwrap()).unwrap();
    doc["view"] = json!("branches");
    for row in doc["targets"].as_array_mut().unwrap() {
        for (_, pin) in row["pins"].as_object_mut().into_iter().flatten() {
            *pin = json!("branch:main");
        }
    }
    fs::write(work.join("branches.json"), doc.to_string()).unwrap();
    let out = world.linchpin(&["ingest", work.join("branches.json").to_str().unwrap()]);
    assert!(out.status.success(), "{out:?}");

    world.write("a/lib", &[lib(&["Keep"])]);
    let answer = breaks(&world, &["a/lib", "--view", "branches"]);
    assert_eq!(repos(&answer, "breaks"), ["a/app"], "{answer}");
    assert_eq!(repos(&answer, "no_break_found"), ["a/other"]);
    // Its map is from a time when the library still had `Old`, so it can't be compared.
    assert_eq!(repos(&answer, "not_checked"), ["a/behind"], "{answer}");
    assert_eq!(answer["gaps"][0]["code"], "UNINDEXED_SYMBOL");
}

#[test]
fn each_module_is_compared_with_its_own_loaded_version() {
    let world = World::new();
    world.commit(
        "a/base",
        &[Module {
            name: "ex.org/base",
            defines: &["Low"],
            ..EMPTY
        }],
    );
    world.git("a/base", &["tag", "v1.0.0"]);
    let one = Module {
        folder: "one",
        name: "ex.org/one",
        defines: &["One"],
        ..EMPTY
    };
    let two = Module {
        folder: "two",
        name: "ex.org/two",
        defines: &["Two"],
        calls: &[("ex.org/base", "v1.0.0", "Low")],
        ..EMPTY
    };
    world.commit("a/lib", &[one, two]);
    world.git("a/lib", &["tag", "one/v1.0.0"]);
    world.git("a/lib", &["tag", "two/v1.0.0"]);
    world.commit("a/app", &[app(&[("ex.org/two", "v1.0.0", "Two")])]);
    world.load(&["./a/base", "./a/lib", "./a/app"]);
    // Neither module moved `a/base`, so there is nothing that couldn't be checked.
    let answer = breaks(&world, &["a/lib"]);
    assert_eq!(repos(&answer, "no_break_found"), ["a/app"], "{answer}");
    assert_eq!(answer["gaps"], json!([]));
}

#[test]
fn a_second_working_copy_and_a_folder_inside_the_repository_work_too() {
    let world = three_projects();
    world.git("a/lib", &["worktree", "add", "-q", "../copy"]);
    world.write("a/copy", &[lib(&["Keep"])]);
    fs::create_dir_all(world.path("a/copy/deep/down")).unwrap();
    for folder in ["a/copy", "a/copy/deep/down"] {
        let answer = breaks(&world, &[folder]);
        assert_eq!(repos(&answer, "breaks"), ["a/app"], "{answer}");
    }
    let answer = breaks(&world, &["a/lib"]);
    assert_eq!(repos(&answer, "breaks"), Vec::<&str>::new(), "{answer}");
}

#[test]
fn code_that_does_not_compile_yet_is_said_and_never_called_fine() {
    let world = three_projects();
    world.write("a/lib", &[lib(&["Keep"])]);
    fs::write(world.path("bin/problem_ex.org_lib"), "undefined: x").unwrap();
    let out = world.linchpin(&["breaks", "a/lib", "--require-complete"]);
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        answer["does_not_compile"],
        json!([{"folder": "", "problem": "undefined: x"}]),
        "{answer}"
    );
    // No code mentions `Calc` any more, so it is gone for certain.
    assert_eq!(repos(&answer, "breaks"), ["a/app"]);

    // Using it doesn't bring it back.
    let mut code = fs::read_to_string(world.path("a/lib/a.go")).unwrap();
    code += "var _ = Calc\n";
    fs::write(world.path("a/lib/a.go"), &code).unwrap();
    let answer = breaks(&world, &["a/lib"]);
    assert_eq!(repos(&answer, "breaks"), ["a/app"], "{answer}");

    // The map may have left out something that the code defines.
    code += "func Calc() {}\n";
    fs::write(world.path("a/lib/a.go"), code).unwrap();
    let answer = breaks(&world, &["a/lib", "--no-compile"]);
    assert_eq!(repos(&answer, "breaks"), Vec::<&str>::new(), "{answer}");
    assert_eq!(repos(&answer, "may_break"), ["a/app"]);

    fs::remove_file(world.path("bin/problem_ex.org_lib")).unwrap();
    fs::write(world.path("a/lib/broken"), "").unwrap();
    let out = world.linchpin(&["breaks", "a/lib", "--require-complete"]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(repos(&answer, "no_break_found"), Vec::<&str>::new());
    assert_eq!(repos(&answer, "breaks"), Vec::<&str>::new());
    let problem = &answer["does_not_compile"][0]["problem"];
    assert!(problem.as_str().unwrap().contains("cannot map this"));
}

#[test]
fn a_change_that_moves_another_library_is_not_called_complete() {
    let world = World::new();
    let base = |defines| Module {
        name: "ex.org/base",
        defines,
        ..EMPTY
    };
    world.commit("a/base", &[base(&["Low"])]);
    world.git("a/base", &["tag", "v1.0.0"]);
    world.commit("a/base", &[base(&["Low", "High"])]);
    world.git("a/base", &["tag", "v1.1.0"]);
    let on = |calls| Module {
        calls,
        ..lib(&["Calc"])
    };
    world.commit("a/lib", &[on(&[("ex.org/base", "v1.0.0", "Low")])]);
    world.git("a/lib", &["tag", "v1.0.0"]);
    world.commit("a/app", &[app(&[("ex.org/lib", "v1.0.0", "Calc")])]);
    world.load(&["./a/base", "./a/lib", "./a/app"]);
    let answer = breaks(&world, &["a/lib"]);
    assert_eq!(repos(&answer, "no_break_found"), ["a/app"], "{answer}");

    world.write("a/lib", &[on(&[("ex.org/base", "v1.1.0", "Low")])]);
    let answer = breaks(&world, &["a/lib"]);
    assert_eq!(repos(&answer, "not_checked"), ["a/app"], "{answer}");
    assert_eq!(answer["coverage"], "partial");
    let gap = &answer["gaps"][0];
    assert_eq!(
        (&gap["code"], &gap["target"]),
        (&json!("UNVERIFIED_BINDING"), &json!("a/base")),
        "{answer}"
    );
    assert!(gap["detail"].as_str().unwrap().contains("v1.1.0"));

    // Being behind doesn't settle it either.
    world.commit("a/lib", &[on(&[("ex.org/base", "v1.0.0", "Low")])]);
    world.commit(
        "a/lib",
        &[Module {
            defines: &["Other"],
            ..on(&[("ex.org/base", "v1.0.0", "Low")])
        }],
    );
    world.load(&["./a/base", "./a/lib", "./a/app"]);
    let answer = breaks(&world, &["a/lib"]);
    assert_eq!(repos(&answer, "already_breaks"), ["a/app"], "{answer}");
    world.write(
        "a/lib",
        &[Module {
            defines: &["Other"],
            ..on(&[("ex.org/base", "v1.1.0", "Low")])
        }],
    );
    let answer = breaks(&world, &["a/lib"]);
    assert_eq!(repos(&answer, "already_breaks"), Vec::<&str>::new());
    assert_eq!(repos(&answer, "not_checked"), ["a/app"], "{answer}");
}

#[test]
fn it_explains_what_it_cannot_do() {
    let world = three_projects();
    fs::create_dir_all(world.path("plain")).unwrap();
    let error = refuses(&world, &["plain"]);
    assert!(
        error.contains("cannot read") && error.contains("with Git"),
        "{error}"
    );
    assert!(refuses(&world, &["nowhere"]).contains("cannot open"));
    world.commit("a/empty", &[]);
    assert!(refuses(&world, &["a/empty"]).contains("no Go code"));
    world.commit("a/new", &[user("ex.org/new", &[])]);
    let error = refuses(&world, &["a/new"]);
    assert!(
        error.contains("no repository in this view has the Go module ex.org/new"),
        "{error}"
    );
    assert!(refuses(&world, &["a/lib", "--view", "none"]).contains("none"));

    world.commit("b/lib", &[lib(&["Calc"])]);
    world.load(&["./a/lib", "./b/lib", "./a/app"]);
    let error = refuses(&world, &["b/lib"]);
    assert!(error.contains("several repositories"), "{error}");
    let answer = breaks(&world, &["b/lib", "--repo", "b/lib"]);
    assert_eq!(answer["repo"], "b/lib");
}

#[test]
fn a_caller_learns_nothing_about_repositories_they_may_not_read() {
    let world = three_projects();
    world.write("a/lib", &[lib(&["Keep"])]);
    let ask = |allowed: Value, args: &[&str]| {
        let policy = json!({
            "epoch": "e", "hmac_secret": "a-secret-for-this-test",
            "users": {"me": allowed}, "workloads": {"ide": allowed},
        });
        fs::write(world.path("policy.json"), policy.to_string()).unwrap();
        let mut command = world.command(env!("CARGO_BIN_EXE_linchpin"));
        command
            .env("LINCHPIN_AUTH_POLICY", world.path("policy.json"))
            .env("LINCHPIN_USER", "me")
            .env("LINCHPIN_WORKLOAD", "ide")
            .args([&["breaks", "a/lib"], args].concat());
        command.output().unwrap()
    };
    let out = ask(json!(["a/lib", "a/other"]), &[]);
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"));
    assert_eq!(repos(&answer, "no_break_found"), ["a/other"], "{answer}");
    let text = answer.to_string();
    assert!(
        !text.contains("a/app") && !text.contains("behind"),
        "{text}"
    );

    // The same words as for a repository that isn't there at all.
    let hidden = ask(json!(["a/other"]), &[]);
    let error = String::from_utf8(hidden.stderr).unwrap();
    assert!(error.contains("no repository in this view has"), "{error}");
    let named = ask(json!(["a/other"]), &["--repo", "a/lib"]);
    let absent = ask(json!(["a/other"]), &["--repo", "a/lab"]);
    let said = |out: std::process::Output| {
        assert!(!out.status.success() && out.stdout.is_empty(), "{out:?}");
        String::from_utf8(out.stderr).unwrap()
    };
    assert_eq!(said(named).replace("a/lib", "a/lab"), said(absent));
}

#[test]
fn an_agent_can_ask_about_its_own_folder_only() {
    let world = three_projects();
    world.write("a/lib", &[lib(&["Keep"])]);
    let ask_tool = |tool: &str, root: Option<&str>, arguments: Value| -> Value {
        let mut command = world.command(env!("CARGO_BIN_EXE_linchpin"));
        command.arg("mcp");
        if let Some(root) = root {
            command.arg("--workspace-root").arg(world.path(root));
        }
        let mut server = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let call = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        });
        writeln!(server.stdin.take().unwrap(), "{call}").unwrap();
        let out = server.wait_with_output().unwrap();
        serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"))
    };
    let ask = |root, arguments| ask_tool("breaks", root, arguments);
    let content = |answer: &Value| -> Value {
        let text = answer["result"]["content"][0]["text"].as_str();
        serde_json::from_str(text.unwrap_or_else(|| panic!("{answer}"))).unwrap()
    };
    for (root, arguments) in [
        ("a/lib", json!({})),
        ("a", json!({"folder": "lib"})),
        ("a", json!({"folder": world.path("a/lib")})),
    ] {
        let answer = content(&ask(Some(root), arguments));
        assert_eq!(repos(&answer, "breaks"), ["a/app"], "{answer}");
    }
    let outside = ask(Some("a/app"), json!({"folder": world.path("a/lib")}));
    assert!(outside.to_string().contains("escapes"), "{outside}");
    let unset = ask(None, json!({}));
    assert!(unset.to_string().contains("--workspace-root"), "{unset}");

    // The other tool that reads the folder follows the same rules.
    let files = json!({"base_view": "main", "workspace_root": "lib", "dirty_paths": ["a.go"], "repo": "a/lib"});
    let answer = content(&ask_tool("linchpin_overlay", Some("a"), files.clone()));
    assert!(answer.to_string().contains("Calc"), "{answer}");
    let outside = ask_tool("linchpin_overlay", Some("a/app"), files);
    assert_eq!(outside["result"]["isError"], true, "{outside}");
}

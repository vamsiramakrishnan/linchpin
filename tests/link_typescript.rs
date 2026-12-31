//! `linchpin load` with TypeScript repositories that use each other's published packages. The map
//! of a user names the compiled files of a package, and the map of its author names the source.
#![cfg(unix)]

mod world;

use serde_json::{json, Value};
use world::*;

const LIB: &str = "@x/lib";
const NO_COMMIT: &str = "no tag or commit in its repository matches this version";

fn symbol(package: &str, version: &str, file: &str, name: &str) -> String {
    ts_symbol(package, file, name).replace(" 1.0.0 ", &format!(" {version} "))
}

fn package(name: &str, version: &str) -> String {
    json!({"name": name, "version": version}).to_string()
}

fn plan(packages: &[(&str, &str, &str)]) -> String {
    let packages = packages.iter().map(|(name, folder, version)| {
        let about = json!({"folder": folder, "version": version});
        (name.to_string(), about)
    });
    let packages: serde_json::Map<String, Value> = packages.collect();
    json!({"projects": ["x.json"], "partial": [], "problem": null, "packages": packages})
        .to_string()
}

/// Commit a version of the library with these files.
fn commit_lib(world: &World, version: &str, files: &[(&str, &str)]) -> String {
    let (package, plan) = (package(LIB, version), plan(&[(LIB, "", version)]));
    let own = [
        ("package.json", package.as_str()),
        ("plan.json", plan.as_str()),
    ];
    world.commit_ts_as("a/lib", &[&own, files].concat(), |file, name| {
        let defines = |text: &str| text.contains(&format!("function {name}("));
        let here = files.iter().find(|(at, text)| *at == file && defines(text));
        let defined = here.or(files.iter().find(|(_, text)| defines(text)));
        symbol(LIB, version, defined.unwrap().0, name)
    })
}

/// Commit an application that uses functions of packages: each with its package and version.
fn commit_app(world: &World, repo: &str, uses: &[(&str, &str, &str)]) {
    let package = package(repo, "1.0.0");
    let plan = plan(&[(repo, "", "1.0.0")]);
    let code: String = uses
        .iter()
        .map(|(name, ..)| format!("{name}()\n"))
        .collect();
    let files = [
        ("package.json", package.as_str()),
        ("plan.json", plan.as_str()),
        ("src/app.ts", code.as_str()),
    ];
    world.commit_ts_as(repo, &files, |_, used| {
        let (_, from, version) = uses.iter().find(|(name, ..)| *name == used).unwrap();
        symbol(from, version, "dist/index.d.ts", used)
    });
}

/// Who uses the function on `line` of a file.
fn refs(world: &World, repo: &str, file: &str, line: &str) -> Value {
    let at = ["--repo", repo, "--file", file, "--line", line];
    let out = world.linchpin(&[&["refs", "--view", "main", "--column", "11"], &at[..]].concat());
    serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"))
}

const CALC: (&str, &str) = ("src/calc.ts", "function calc() {}\nfunction other() {}\n");

#[test]
fn a_use_of_compiled_code_leads_to_its_source() {
    let world = World::with_typescript();
    let own = ("src/own.ts", "calc()\n");
    let commit = commit_lib(&world, "1.0.0", &[CALC, own]);
    world.git("a/lib", &["tag", "v1.0.0"]);
    commit_app(&world, "a/app", &[("calc", LIB, "1.0.0")]);
    let report = world.load(&["./a/lib", "./a/app"]);
    for empty in ["unknown_versions", "older_versions", "unindexed"] {
        assert_eq!(report[empty], json!([]), "{report}");
    }
    assert_eq!(world.pins("a/app", "ts"), json!({"a/lib": commit}));
    let answer = refs(&world, "a/lib", CALC.0, "1");
    assert_eq!(users(&answer), ["a/app/src/app.ts", "a/lib/src/own.ts"]);
    assert_eq!(answer["coverage"], "indexed_scope", "{answer}");
    // Nobody uses the other one, and that is certain too.
    let answer = refs(&world, "a/lib", CALC.0, "2");
    assert_eq!(answer["results"], json!([]));
    assert_eq!(answer["coverage"], "indexed_scope", "{answer}");
    assert_eq!(world.load(&["./a/lib", "./a/app"])["changed"], false);
}

#[test]
fn an_older_release_is_loaded_too() {
    let world = World::with_typescript();
    // The first release has a tag. The second one has only its version in `package.json`, and
    // code changed after it.
    let first = commit_lib(&world, "1.0.0", &[CALC]);
    world.git("a/lib", &["tag", "lib-v1.0.0"]);
    let second = commit_lib(&world, "2.0.0", &[CALC]);
    commit_lib(
        &world,
        "2.0.0",
        &[CALC, ("src/new.ts", "function fresh() {}\n")],
    );
    commit_lib(&world, "3.0.0", &[CALC]);
    commit_app(&world, "a/one", &[("calc", LIB, "1.0.0")]);
    commit_app(&world, "a/two", &[("calc", LIB, "2.0.0")]);
    commit_app(&world, "a/lost", &[("calc", LIB, "9.0.0")]);
    let report = world.load(&["./a/lib", "./a/one", "./a/two", "./a/lost"]);
    let mut older: Vec<(&str, &str)> = report["older_versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| {
            (
                o["version"].as_str().unwrap(),
                o["commit"].as_str().unwrap(),
            )
        })
        .collect();
    older.sort();
    assert_eq!(older, [("1.0.0", &*first), ("2.0.0", &*second)], "{report}");
    assert!(report["older_versions"]
        .as_array()
        .unwrap()
        .iter()
        .all(|o| o["problem"].is_null()));
    let lost = json!([{"repo": "a/lost", "uses": LIB, "version": "9.0.0", "reason": NO_COMMIT}]);
    assert_eq!(report["unknown_versions"], lost);
    assert_eq!(world.pins("a/one", "ts"), json!({"a/lib": first}));
    assert_eq!(world.pins("a/lost", "ts"), Value::Null);
    let answer = refs(&world, "a/lib", CALC.0, "1");
    assert_eq!(users(&answer), ["a/one/src/app.ts", "a/two/src/app.ts"]);
    // The one whose version leads nowhere is a gap, not a silent miss.
    assert_eq!(answer["gaps"].as_array().unwrap().len(), 1, "{answer}");
    assert_eq!(answer["gaps"][0]["target"], "file:a/lost//src/app.ts");
}

#[test]
fn a_release_can_have_its_version_only_in_the_tag() {
    let world = World::with_typescript();
    let commit = commit_lib(&world, "0.0.0", &[CALC]);
    world.git("a/lib", &["tag", "@x/lib@1.0.0"]);
    commit_app(&world, "a/app", &[("calc", LIB, "1.0.0")]);
    world.load(&["./a/lib", "./a/app"]);
    assert_eq!(world.pins("a/app", "ts"), json!({"a/lib": commit}));
}

#[test]
fn a_use_leads_to_the_source_of_its_own_release() {
    let world = World::with_typescript();
    commit_lib(&world, "1.0.0", &[("src/old.ts", "function calc() {}\n")]);
    world.git("a/lib", &["rm", "-q", "src/old.ts"]);
    commit_lib(&world, "2.0.0", &[CALC]);
    commit_app(&world, "a/app", &[("calc", LIB, "1.0.0")]);
    world.load(&["./a/lib", "./a/app"]);
    let answer = refs(&world, "a/lib", CALC.0, "1");
    // The function has moved since, so nobody can tell if this is still the same one.
    assert_eq!(answer["results"], json!([]), "{answer}");
    assert_eq!(codes(&answer), ["UNMATCHED_PACKAGE_REFERENCE"].into());
    let detail = answer["gaps"][0]["detail"].as_str().unwrap();
    assert!(detail.contains("src/old.ts/calc()"), "{answer}");
}

#[test]
fn a_name_with_several_sources_stays_in_doubt() {
    let world = World::with_typescript();
    let twice = ("src/twice.ts", "function calc() {}\n");
    // The one in a test can't be in the package.
    let test = ("src/calc.test.ts", "function other() {}\n");
    commit_lib(&world, "1.0.0", &[CALC, twice, test]);
    let uses = [("calc", LIB, "1.0.0"), ("other", LIB, "1.0.0")];
    commit_app(&world, "a/app", &uses);
    world.load(&["./a/lib", "./a/app"]);
    let answer = refs(&world, "a/lib", CALC.0, "1");
    assert_eq!(answer["results"], json!([]));
    assert_eq!(codes(&answer), ["UNMATCHED_PACKAGE_REFERENCE"].into());
    let answer = refs(&world, "a/lib", CALC.0, "2");
    assert_eq!(users(&answer), ["a/app/src/app.ts"], "{answer}");
    assert_eq!(answer["gaps"], json!([]));
}

/// Commit a repository with the packages `@x/one` and `@x/two`, one file each.
fn commit_both(world: &World, one: &str, two: &str) -> String {
    let (own_one, own_two) = (package("@x/one", one), package("@x/two", two));
    let plan = plan(&[("@x/one", "one", one), ("@x/two", "two", two)]);
    let files = [
        ("one/package.json", own_one.as_str()),
        ("two/package.json", own_two.as_str()),
        ("plan.json", plan.as_str()),
        ("one/src/a.ts", "function first() {}\n"),
        ("two/src/a.ts", "function second() {}\n"),
    ];
    world.commit_ts_as("a/both", &files, |file, name| {
        if file.starts_with("one") {
            symbol("@x/one", one, "src/a.ts", name)
        } else {
            symbol("@x/two", two, "src/a.ts", name)
        }
    })
}

#[test]
fn packages_of_one_repository_lead_to_one_commit() {
    let world = World::with_typescript();
    commit_both(&world, "1.0.0", "1.0.0");
    world.git("a/both", &["tag", "@x/one@1.0.0"]);
    // A tag for something else. The second package gets this version later.
    world.git("a/both", &["tag", "v1.2.0"]);
    // `v1.1.0` is a version of the second package here, and the first is still at 1.0.0.
    let fits = commit_both(&world, "1.0.0", "1.1.0");
    world.git("a/both", &["tag", "v1.1.0"]);
    commit_both(&world, "1.1.0", "1.2.0");
    let uses = |one, two| [("first", "@x/one", one), ("second", "@x/two", two)];
    commit_app(&world, "a/app", &uses("1.0.0", "1.1.0"));
    commit_app(&world, "a/apart", &uses("1.0.0", "1.2.0"));
    commit_app(&world, "a/half", &uses("1.0.0", "7.0.0"));
    commit_app(&world, "a/last", &uses("1.1.0", "1.2.0"));
    let report = world.load(&["./a/both", "./a/app", "./a/apart", "./a/half", "./a/last"]);
    assert_eq!(
        world.pins("a/app", "ts"),
        json!({"a/both": fits}),
        "{report}"
    );
    assert_eq!(
        report["unknown_versions"],
        json!([
            {"repo": "a/apart", "uses": ["@x/one", "@x/two"], "version": "1.0.0",
             "reason": "it uses packages from different commits of one repository"},
            {"repo": "a/half", "uses": "@x/two", "version": "7.0.0", "reason": NO_COMMIT},
        ])
    );
    // One pin would also cover the package that leads nowhere.
    assert_eq!(world.pins("a/apart", "ts"), Value::Null);
    assert_eq!(world.pins("a/half", "ts"), Value::Null);
    let answer = refs(&world, "a/both", "one/src/a.ts", "1");
    assert_eq!(users(&answer), ["a/app/src/app.ts", "a/last/src/app.ts"]);
    let gaps = answer["gaps"].to_string();
    assert!(
        gaps.contains("a/apart/") && gaps.contains("a/half/"),
        "{answer}"
    );
}

#[test]
fn several_versions_of_one_package_lead_nowhere() {
    let world = World::with_typescript();
    commit_lib(&world, "1.0.0", &[CALC]);
    let uses = [("calc", LIB, "1.0.0"), ("other", LIB, "0.9.0")];
    commit_app(&world, "a/app", &uses);
    let report = world.load(&["./a/lib", "./a/app"]);
    let expected = json!([{"repo": "a/app", "uses": LIB, "version": "0.9.0, 1.0.0",
                           "reason": "it uses several versions of this package"}]);
    assert_eq!(report["unknown_versions"], expected);
    assert_eq!(world.pins("a/app", "ts"), Value::Null);
}

#[test]
fn a_package_that_two_repositories_have_leads_nowhere() {
    let world = World::with_typescript();
    commit_lib(&world, "1.0.0", &[CALC]);
    let (package, plan) = (package(LIB, "1.0.0"), plan(&[(LIB, "", "1.0.0")]));
    let files = [
        ("package.json", package.as_str()),
        ("plan.json", plan.as_str()),
        ("src/fork.ts", "function calc() {}\n"),
    ];
    world.commit_ts_as("a/fork", &files, |file, name| {
        symbol(LIB, "1.0.0", file, name)
    });
    commit_app(&world, "a/app", &[("calc", LIB, "1.0.0")]);
    let report = world.load(&["./a/lib", "./a/fork", "./a/app"]);
    let unknown = report["unknown_versions"].as_array().unwrap();
    let why = "two loaded repositories have this package";
    assert!(
        unknown
            .iter()
            .any(|u| u["repo"] == "a/app" && u["reason"] == why),
        "{report}"
    );
    let answer = refs(&world, "a/lib", CALC.0, "1");
    assert_eq!(answer["results"], json!([]));
    assert_eq!(codes(&answer), ["UNMATCHED_PACKAGE_REFERENCE"].into());
}

#[test]
fn a_repository_can_use_a_published_version_of_its_own_package() {
    let world = World::with_typescript();
    // A package that ships its source has the same names in both versions.
    for (file, sure) in [("dist/calc.d.ts", true), (CALC.0, false)] {
        let user = ("src/user.ts", "calc()\n");
        let (package, plan) = (package(LIB, "2.0.0"), plan(&[(LIB, "", "2.0.0")]));
        let files = [
            ("package.json", package.as_str()),
            ("plan.json", plan.as_str()),
            CALC,
            user,
        ];
        world.commit_ts_as("a/lib", &files, |at, name| match at {
            "src/user.ts" => symbol(LIB, "1.0.0", file, name),
            _ => symbol(LIB, "2.0.0", at, name),
        });
        let report = world.load(&["./a/lib"]);
        let why = "it uses a published version of its own package";
        assert_eq!(report["unknown_versions"][0]["reason"], why, "{report}");
        let pinned = world.pins("a/lib", "ts");
        assert_eq!(pinned.is_null(), sure, "{pinned}");
        // Either way, the answer says that this use may be of other code.
        let answer = refs(&world, "a/lib", CALC.0, "1");
        let code = ["UNPINNED_RANGE", "UNMATCHED_PACKAGE_REFERENCE"][usize::from(sure)];
        assert_eq!(codes(&answer), [code].into(), "{answer}");
    }
}

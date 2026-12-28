//! `linchpin load` against real Git repositories. Small stand-ins take the place of `go` and
//! `scip-go`: each module holds its map ready-made, and the stand-in fills in the commit.
#![cfg(unix)]

use linchpin::store::{SQLiteStore, Store};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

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

fn write_file(root: &Path, file: &str, text: &str) {
    let path = root.join(file);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// Stands for the first 12 digits of the commit in a ready-made map.
const HERE: &str = "COMMITCOMMIT";

const GO: &str = r#"#!/bin/sh
here=$(dirname "$0")
case "$1" in
  version) echo "go version stand-in" ;;
  env) echo "$here/gopath" ;;
  list)
    echo "$PWD GOWORK=$GOWORK" >> "$here/log"
    module=$(sed -n 's/^module //p' go.mod | tr / _)
    if [ -f "$here/problem_$module" ]; then
      printf 'problem\t%s\t"%s"\n' "$PWD" "$(cat "$here/problem_$module")"
    fi ;;
esac
"#;

const SCIP_GO: &str = r#"#!/bin/sh
if [ "$1" = --version ]; then echo "stand-in 1"; exit; fi
while [ $# -gt 0 ]; do
  case "$1" in
    --module-version) version=$2 ;;
    --output) output=$2 ;;
  esac
  shift
done
if [ -f broken ]; then echo "cannot map this"; exit 1; fi
echo "$PWD" >> "$(dirname "$0")/maps"
LC_ALL=C sed "s/COMMITCOMMIT/$version/g" map.scip > "$output"
"#;

struct World {
    dir: TempDir,
}

struct Module<'a> {
    folder: &'a str,
    name: &'a str,
    /// The functions it defines, one on each line from line 3.
    defines: &'a [&'a str],
    /// The functions it calls after those, each with its module and version.
    calls: &'a [(&'a str, &'a str, &'a str)],
    go_mod: &'a str,
}

const EMPTY: Module<'static> = Module {
    folder: "",
    name: "",
    defines: &[],
    calls: &[],
    go_mod: "",
};

fn symbol(module: &str, version: &str, function: &str) -> String {
    format!("scip-go gomod {module} {version} `{module}`/{function}().")
}

impl World {
    fn new() -> Self {
        let world = Self {
            dir: TempDir::new().unwrap(),
        };
        for (name, text) in [("go", GO), ("scip-go", SCIP_GO)] {
            let path = world.path("bin").join(name);
            write_file(&world.path("bin"), name, text);
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        world
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().canonicalize().unwrap().join(name)
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        let path = std::env::var("PATH").unwrap();
        command
            .current_dir(self.path(""))
            .env("PATH", format!("{}:{path}", self.path("bin").display()))
            .env("HOME", self.path("home"))
            .env("LINCHPIN_DB", self.path("db.sqlite"));
        for role in ["AUTHOR", "COMMITTER"] {
            command.env(format!("GIT_{role}_NAME"), "t");
            command.env(format!("GIT_{role}_EMAIL"), "t@example.org");
        }
        command
    }

    fn git(&self, repo: &str, args: &[&str]) -> String {
        let mut git = self.command("git");
        let out = git.arg("-C").arg(self.path(repo)).args(args).output();
        let out = out.unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    /// Replace everything in `repo` with these modules. Returns the commit.
    fn commit(&self, repo: &str, modules: &[Module<'_>]) -> String {
        let root = self.path(repo);
        fs::create_dir_all(&root).unwrap();
        if !root.join(".git").exists() {
            self.git(repo, &["init", "-q", "-b", "main"]);
        }
        for module in modules {
            let dir = root.join(module.folder);
            let mut text = "package x\n\n".to_string();
            let mut uses = Vec::new();
            for function in module.defines {
                let line = i32::try_from(text.lines().count()).unwrap();
                let end = 5 + i32::try_from(function.len()).unwrap();
                let name = symbol(module.name, HERE, function);
                uses.push(enc_occ(&[line, 5, end], &name, 1));
                text += &format!("func {function}() {{}}\n");
            }
            for (from, version, function) in module.calls {
                let line = i32::try_from(text.lines().count()).unwrap();
                uses.push(enc_occ(&[line, 0, 1], &symbol(from, version, function), 0));
                text += "// a call\n";
            }
            let scip = enc_index("scip-go", "1", &[enc_doc("a.go", "go", &uses)]);
            write_file(&dir, "a.go", &text);
            write_file(
                &dir,
                "go.mod",
                &format!("module {}\n{}", module.name, module.go_mod),
            );
            fs::write(dir.join("map.scip"), scip).unwrap();
        }
        self.save(repo)
    }

    fn save(&self, repo: &str) -> String {
        self.git(repo, &["add", "-A"]);
        self.git(repo, &["commit", "-q", "--allow-empty", "-m", "x"]);
        self.git(repo, &["rev-parse", "HEAD"])
    }

    fn linchpin(&self, args: &[&str]) -> Output {
        let mut linchpin = self.command(env!("CARGO_BIN_EXE_linchpin"));
        linchpin.args(args).output().unwrap()
    }

    fn load(&self, args: &[&str]) -> Value {
        let out = self.linchpin(&[&["load"], args].concat());
        serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"))
    }

    fn refuses(&self, args: &[&str]) -> String {
        let out = self.linchpin(&[&["load"], args].concat());
        assert!(!out.status.success() && out.stdout.is_empty(), "{out:?}");
        String::from_utf8(out.stderr).unwrap()
    }

    /// Who uses the function on `line`.
    fn refs(&self, repo: &str, file: &str, line: &str) -> Value {
        let at = [
            "--repo", repo, "--file", file, "--line", line, "--column", "6",
        ];
        let out = self.linchpin(&[&["refs", "--view", "main"], &at[..]].concat());
        serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"))
    }

    fn pins(&self, repo: &str, target: &str) -> Value {
        let out = self.linchpin(&["view", "main"]);
        let view: Value = serde_json::from_slice(&out.stdout).unwrap();
        let rows = view["targets"].as_array().unwrap();
        let row = rows
            .iter()
            .find(|r| r["repo"] == repo && r["target"] == target);
        row.unwrap_or_else(|| panic!("{view}"))["pins"].clone()
    }

    fn checkouts(&self) -> BTreeSet<String> {
        let repos = fs::read_dir(self.path("db.sqlite.work/src")).unwrap();
        repos
            .flat_map(|repo| fs::read_dir(repo.unwrap().path()).unwrap())
            .map(|dir| dir.unwrap().file_name().into_string().unwrap())
            .collect()
    }
}

fn users(answer: &Value) -> Vec<String> {
    let results = answer["results"].as_array().unwrap().iter();
    let name = |r: &Value| {
        let (repo, file) = (r["repo"].as_str().unwrap(), r["file"].as_str().unwrap());
        format!("{repo}/{file}")
    };
    let mut users: Vec<String> = results.map(name).collect();
    users.sort();
    users
}

fn codes(answer: &Value) -> BTreeSet<&str> {
    let gaps = answer["gaps"].as_array().unwrap().iter();
    gaps.map(|g| g["code"].as_str().unwrap()).collect()
}

fn lib<'a>(defines: &'a [&'a str]) -> Module<'a> {
    Module {
        name: "ex.org/lib",
        defines,
        ..EMPTY
    }
}

fn app<'a>(calls: &'a [(&'a str, &'a str, &'a str)]) -> Module<'a> {
    Module {
        name: "ex.org/app",
        calls,
        ..EMPTY
    }
}

#[test]
fn it_loads_repositories_with_the_older_versions_they_use() {
    let world = World::new();
    let old = world.commit("a/lib", &[lib(&["Calc"])]);
    world.git("a/lib", &["tag", "-a", "v1.0.0", "-m", "x"]);
    let new = world.commit("a/lib", &[lib(&["Calc", "New"])]);
    world.git("a/lib", &["tag", "v1.1.0"]);
    let app1 = world.commit("a/app", &[app(&[("ex.org/lib", "v1.0.0", "Calc")])]);
    world.commit(
        "a/web",
        &[Module {
            name: "ex.org/web",
            calls: &[
                ("ex.org/lib", "v1.1.0", "Calc"),
                ("other.org/x", "v9.0.0", "Y"),
            ],
            ..EMPTY
        }],
    );
    write_file(&world.path("a/docs"), "readme.md", "No code here\n");
    world.git("a/docs", &["init", "-q", "-b", "main"]);
    world.save("a/docs");
    write_file(
        &world.path(""),
        "repos.txt",
        "# ours\n\n./a/web\n  ./a/docs\n",
    );

    let args = ["./a/lib", "./a/app", "--from", "repos.txt"];
    let report = world.load(&args);
    assert_eq!(report["changed"], true);
    assert_eq!(
        report["loaded"][0],
        json!({"repo": "a/lib", "commit": new, "modules": ["ex.org/lib"]})
    );
    assert_eq!(report["loaded"].as_array().unwrap().len(), 3);
    assert_eq!(
        report["not_loaded"],
        json!([{"repo": "a/docs", "reason": "no Go code"}])
    );
    let older =
        json!([{"repo": "a/lib", "version": "v1.0.0", "commit": old, "used_by": ["a/app"]}]);
    assert_eq!(report["older_versions"], older);
    for empty in ["unknown_versions", "partly_loaded", "unindexed"] {
        assert_eq!(report[empty], json!([]), "{report}");
    }
    assert_eq!(world.pins("a/app", "go"), json!({"a/lib": old}));
    assert_eq!(world.pins("a/web", "go"), json!({"a/lib": new}));
    assert_eq!(world.pins("a/lib", "go"), Value::Null);

    let answer = world.refs("a/lib", "a.go", "3");
    assert_eq!(users(&answer), ["a/app/a.go", "a/web/a.go"], "{answer}");
    assert_eq!(answer["coverage"], "indexed_scope", "{answer}");

    // Nothing new: the same view, and no work done again.
    let log = fs::read(world.path("bin/log")).unwrap();
    let again = world.load(&args);
    assert_eq!(again["changed"], false);
    assert_eq!(again["view"], report["view"]);
    assert_eq!(fs::read(world.path("bin/log")).unwrap(), log);
    assert_eq!(world.checkouts().len(), 5);

    // A new commit moves the name to a new view, and drops the files nothing uses now.
    let app2 = world.commit("a/app", &[app(&[("ex.org/lib", "v1.1.0", "New")])]);
    let moved = world.load(&args);
    assert_eq!(moved["changed"], true);
    assert_ne!(moved["view"], report["view"]);
    assert_eq!(moved["older_versions"], json!([]));
    assert_eq!(users(&world.refs("a/lib", "a.go", "4")), ["a/app/a.go"]);
    assert_eq!(users(&world.refs("a/lib", "a.go", "3")), ["a/web/a.go"]);
    let kept = world.checkouts();
    assert!(kept.contains(&app2) && kept.contains(&new) && kept.len() == 4);
    assert!(!kept.contains(&app1) && !kept.contains(&old));
}

#[test]
fn the_text_of_what_it_loads_can_be_searched() {
    let world = World::new();
    write_file(&world.path("a/lib"), "docs/notes.md", "old notes");
    world.commit("a/lib", &[lib(&["Calc"])]);
    world.git("a/lib", &["tag", "v1.0.0"]);
    write_file(&world.path("a/lib"), "docs/notes.md", "new notes");
    world.save("a/lib");
    world.commit("a/app", &[app(&[("ex.org/lib", "v1.0.0", "Calc")])]);
    world.load(&["./a/lib", "./a/app"]);
    let find = |view: &str| {
        let out = world.linchpin(&["search", "notes", "--view", view, "--mode", "text"]);
        let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(answer["gaps"], json!([]));
        assert_eq!(answer["results"].as_array().unwrap().len(), 1);
        answer["results"][0]["text"].as_str().unwrap().to_string()
    };
    assert_eq!(find("main"), "new notes");
    let store = SQLiteStore::open(world.path("db.sqlite").to_str().unwrap()).unwrap();
    let views = store.list_views().unwrap();
    let older = views.iter().find(|v| v.starts_with("main-used-"));
    assert_eq!(find(older.unwrap()), "old notes");
}

#[test]
fn two_older_versions_of_one_repository_can_be_in_use() {
    let world = World::new();
    let mut commits = Vec::new();
    for version in ["v1.0.0", "v1.1.0", "v1.2.0"] {
        commits.push(world.commit("a/lib", &[lib(&["Calc"])]));
        world.git("a/lib", &["tag", version]);
    }
    world.commit("a/app", &[app(&[("ex.org/lib", "v1.0.0", "Calc")])]);
    let calls = &[("ex.org/lib", "v1.1.0", "Calc")][..];
    let name = "ex.org/web";
    world.commit("a/web", &[Module { name, ..app(calls) }]);
    let report = world.load(&["./a/lib", "./a/app", "./a/web"]);
    let older = report["older_versions"].as_array().unwrap();
    // They are unpacked at the same time, so they must not share files of Git.
    assert!(older.iter().all(|o| o["problem"].is_null()), "{report}");
    for repo in fs::read_dir(world.path("db.sqlite.work/git")).unwrap() {
        assert!(!repo.unwrap().path().join("worktrees").exists());
    }
    let older: Vec<&Value> = older.iter().map(|o| &o["commit"]).collect();
    assert!(older.len() == 2 && commits[..2].iter().all(|c| older.contains(&&json!(c))));
    let answer = world.refs("a/lib", "a.go", "3");
    assert_eq!(users(&answer), ["a/app/a.go", "a/web/a.go"], "{answer}");
    assert_eq!(answer["coverage"], "indexed_scope", "{answer}");
}

#[test]
fn a_program_that_prints_too_much_or_never_ends_is_stopped() {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc"])]);
    let go = world.path("bin/go");
    let with = |command: &str, seconds: &str| {
        let text = GO.replace("  list)", &format!("  list) {command};"));
        fs::write(&go, text).unwrap();
        let report = world.load(&["./a/lib", "--timeout", seconds]);
        report["unindexed"][0]["reason"].to_string()
    };
    let said = with("yes 'a line of ordinary length' | head -c 3000000", "60");
    assert!(said.contains("printed too much"), "{said}");
    let said = with("sleep 60", "2");
    assert!(said.contains("stopped after 2 seconds"), "{said}");
}

#[test]
fn it_loads_the_branch_tag_or_commit_that_was_asked_for() {
    let world = World::new();
    let first = world.commit("a/lib", &[lib(&["Calc"])]);
    world.git("a/lib", &["tag", "v1"]);
    let second = world.commit("a/lib", &[lib(&["Calc", "New"])]);
    world.git("a/lib", &["branch", "fixes", "v1"]);
    for (reference, commit) in [
        ("", &second),
        ("#v1", &first),
        ("#fixes", &first),
        ("#main", &second),
        (&format!("#{first}"), &first),
    ] {
        let report = world.load(&[&format!("./a/lib{reference}")]);
        assert_eq!(&report["loaded"][0]["commit"], commit, "{reference}");
    }
    let why = world.refuses(&["./a/lib#nope"]);
    assert!(why.contains("no branch, tag or commit named nope"), "{why}");

    // The default branch can change its name.
    world.git("a/lib", &["checkout", "-q", "-b", "trunk"]);
    let third = world.commit("a/lib", &[lib(&["Calc", "New", "Third"])]);
    let report = world.load(&["./a/lib"]);
    assert_eq!(report["loaded"][0]["commit"], third);
}

#[test]
fn nothing_changes_when_a_repository_cannot_be_fetched() {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc"])]);
    let before = world.load(&["./a/lib"]);
    world.commit("a/lib", &[lib(&["Calc", "New"])]);
    fs::create_dir_all(world.path("a/empty")).unwrap();
    let why = world.refuses(&["./a/lib", "./a/empty"]);
    assert!(
        why.contains("nothing was loaded, because 1 of 2 repositories"),
        "{why}"
    );
    assert!(why.contains("a/empty: "), "{why}");
    let out = world.linchpin(&["pointer", "get", "main"]);
    let pointer: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(pointer["view"], before["view"], "{pointer}");
}

#[test]
fn modules_of_one_repository_use_each_other_now_or_by_release() {
    let world = World::new();
    let lib = Module {
        folder: "lib",
        ..lib(&["Calc"])
    };
    let old = world.commit("a/mono", &[lib]);
    world.git("a/mono", &["tag", "lib/v1.0.0"]);
    let by = |folder, name, version| Module {
        folder,
        name,
        calls: version,
        ..EMPTY
    };
    write_file(
        &world.path("a/mono"),
        "go.work",
        "go 1.21\n\nuse (\n\t./lib // here\n\t./work/\n)\n",
    );
    world.commit(
        "a/mono",
        &[
            by(
                "released",
                "ex.org/released",
                &[("ex.org/lib", "v1.0.0", "Calc")],
            ),
            by(
                "replaced",
                "ex.org/replaced",
                &[("ex.org/lib", HERE, "Calc")],
            ),
            by("work", "ex.org/work", &[("ex.org/lib", ".", "Calc")]),
            by("lost", "ex.org/lost", &[("ex.org/lib", "v7.0.0", "Calc")]),
        ],
    );
    let report = world.load(&["./a/mono"]);
    assert_eq!(report["older_versions"][0]["commit"], old, "{report}");
    let reason = "no tag or commit in its repository matches this version";
    assert_eq!(
        report["unknown_versions"],
        json!([{"repo": "a/mono", "uses": "ex.org/lib", "version": "v7.0.0", "reason": reason}])
    );
    assert_eq!(world.pins("a/mono", "go/released"), json!({"a/mono": old}));
    assert_eq!(world.pins("a/mono", "go/replaced"), Value::Null);
    assert_eq!(world.pins("a/mono", "go/work"), Value::Null);
    assert_eq!(
        world.pins("a/mono", "go/lost"),
        json!({"a/mono": "range:v7.0.0"})
    );
    let answer = world.refs("a/mono", "lib/a.go", "3");
    let expected = ["released", "replaced", "work"].map(|f| format!("a/mono/{f}/a.go"));
    assert_eq!(users(&answer), expected, "{answer}");
    assert_eq!(
        codes(&answer),
        BTreeSet::from(["UNPINNED_RANGE", "UNVERIFIED_BINDING"]),
        "{answer}"
    );

    // Go would otherwise also use a `go.work` in a folder above ours.
    let log = fs::read_to_string(world.path("bin/log")).unwrap();
    for line in log.lines() {
        let (folder, workspace) = line.split_once(" GOWORK=").unwrap();
        let (top, module) = folder.rsplit_once('/').unwrap();
        let listed = module == "lib" || module == "work";
        let current = Path::new(top).join("go.work");
        let expected = if listed && current.exists() {
            current.to_str().unwrap().to_string()
        } else {
            "off".to_string()
        };
        // The older commit has no `go.work`, and its files are still there.
        assert_eq!(workspace, expected, "{line}");
    }
}

#[test]
fn it_says_which_versions_it_cannot_work_out() {
    let world = World::new();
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
        ..EMPTY
    };
    world.commit("a/lib", &[one]);
    world.git("a/lib", &["tag", "one/v1.0.0"]);
    let both = world.commit("a/lib", &[two]);
    world.git("a/lib", &["tag", "two/v1.0.0"]);
    world.commit(
        "a/lib",
        &[Module {
            defines: &["One", "More"],
            folder: "one",
            name: "ex.org/one",
            ..EMPTY
        }],
    );
    let pseudo = format!("v1.0.1-0.20240102030405-{}", &both[..12]);
    let short = "v0.0.0-20240102030405-000000000000";
    let make = |repo: &str, calls: &[(&str, &str, &str)], go_mod| {
        let name = format!("ex.org/{repo}");
        world.commit(
            &format!("a/{repo}"),
            &[Module {
                name: &name,
                calls,
                go_mod,
                ..EMPTY
            }],
        );
    };
    make(
        "apart",
        &[
            ("ex.org/one", "v1.0.0", "One"),
            ("ex.org/two", "v1.0.0", "Two"),
        ],
        "",
    );
    make(
        "forked",
        &[("ex.org/one", "v1.0.0", "One")],
        "replace (\n\tex.org/one => fork.org/one v1.0.0\n)\n",
    );
    make("gone", &[("ex.org/one", short, "One")], "");
    make("hash", &[("ex.org/two", &pseudo, "Two")], "");
    make(
        "plus",
        &[("ex.org/two", "v1.0.0+incompatible", "Two")],
        "// replace ex.org/two => x\n",
    );
    let report = world.load(&[
        "./a/lib",
        "./a/apart",
        "./a/forked",
        "./a/gone",
        "./a/hash",
        "./a/plus",
    ]);
    let unknown = report["unknown_versions"].as_array().unwrap();
    let said: Vec<(&str, &str)> = unknown
        .iter()
        .map(|u| (u["repo"].as_str().unwrap(), u["reason"].as_str().unwrap()))
        .collect();
    assert_eq!(
        said,
        [
            (
                "a/apart",
                "it uses modules from different commits of one repository"
            ),
            ("a/forked", "a `replace` line swaps it for another"),
            (
                "a/gone",
                "no tag or commit in its repository matches this version"
            ),
        ]
    );
    for repo in ["a/apart", "a/forked", "a/gone"] {
        assert_eq!(world.pins(repo, "go"), Value::Null);
    }
    assert_eq!(world.pins("a/hash", "go"), json!({"a/lib": both}));
    assert_eq!(world.pins("a/plus", "go"), json!({"a/lib": both}));
    let answer = world.refs("a/lib", "one/a.go", "3");
    assert_eq!(
        codes(&answer),
        BTreeSet::from(["UNVERIFIED_BINDING"]),
        "{answer}"
    );
}

#[test]
fn two_repositories_with_the_same_module_are_not_mixed_up() {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc"])]);
    world.git("a/lib", &["tag", "v1.0.0"]);
    world.commit("b/lib", &[lib(&["Calc"])]);
    world.commit("a/app", &[app(&[("ex.org/lib", "v1.0.0", "Calc")])]);
    let report = world.load(&["./a/lib", "./b/lib", "./a/app"]);
    let reason = &report["unknown_versions"][0]["reason"];
    assert_eq!(
        reason, "two loaded repositories have this module",
        "{report}"
    );
    assert_eq!(world.pins("a/app", "go"), Value::Null);
}

#[test]
fn a_problem_that_go_finds_is_reported_and_tried_again() {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc"])]);
    let problem = world.path("bin/problem_ex.org_app");
    fs::write(&problem, "missing module").unwrap();
    let calls = [("ex.org/lib", "v1.0.0", "Calc")];
    world.git("a/lib", &["tag", "v1.0.0"]);
    world.commit("a/app", &[app(&calls)]);
    let text = "package x\n\nimport \"ex.org/lib\"\n\nfunc b() { lib.Calc() }\n";
    write_file(&world.path("a/app"), "a.go", text);
    world.save("a/app");
    let args = ["./a/lib", "./a/app"];
    let report = world.load(&args);
    let expected = json!([{"repo": "a/app", "folder": "", "files": 1, "reason": "missing module"}]);
    assert_eq!(report["partly_loaded"], expected);
    let answer = world.refs("a/lib", "a.go", "3");
    assert_eq!(
        codes(&answer),
        BTreeSet::from(["SKIPPED_FILE_MATCH"]),
        "{answer}"
    );

    // While the problem stays, the map is used again. A new problem needs a new map.
    let maps = || {
        fs::read_to_string(world.path("bin/maps"))
            .unwrap()
            .lines()
            .count()
    };
    let made = maps();
    assert_eq!(world.load(&args)["changed"], false);
    assert_eq!(maps(), made);
    fs::write(&problem, "another missing module").unwrap();
    let report = world.load(&args);
    assert_eq!(
        report["partly_loaded"][0]["reason"],
        "another missing module"
    );
    assert_eq!(maps(), made + 1);

    // The same commit, but now Go finds the module.
    fs::remove_file(problem).unwrap();
    let report = world.load(&args);
    assert_eq!(report["partly_loaded"], json!([]));
    assert_eq!(report["changed"], true);
    let answer = world.refs("a/lib", "a.go", "3");
    assert_eq!(answer["coverage"], "indexed_scope", "{answer}");
}

#[test]
fn a_module_without_a_map_is_reported() {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc"])]);
    let broken = Module {
        folder: "bad",
        name: "ex.org/bad",
        ..EMPTY
    };
    world.commit("a/lib", &[broken]);
    write_file(&world.path("a/lib"), "bad/broken", "");
    write_file(
        &world.path("a/lib"),
        "testdata/x/go.mod",
        "module nothing\n",
    );
    write_file(&world.path("a/lib"), "testdata/x/x.go", "package x\n");
    world.save("a/lib");
    write_file(&world.path("a/old"), "x.go", "package x\n");
    world.git("a/old", &["init", "-q", "-b", "main"]);
    world.save("a/old");
    let out = world.linchpin(&["load", "./a/lib", "./a/old"]);
    assert_eq!(out.status.code(), Some(3));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut unindexed = report["unindexed"].as_array().unwrap().clone();
    unindexed.sort_by_key(|u| u["repo"].to_string());
    assert_eq!(
        json!(unindexed),
        json!([
            {"repo": "a/lib", "folder": "bad", "reason": "cannot map this"},
            {"repo": "a/old", "folder": "", "reason": "this Go code has no go.mod"},
        ])
    );
    assert_eq!(
        world.refs("a/lib", "a.go", "3")["symbols"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn it_explains_what_it_cannot_do() {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc"])]);
    for (args, why) in [
        (
            &["acme/api"][..],
            "needs a host, such as github.com/acme/api",
        ),
        (&[], "name at least one repository"),
        (&["./a/lib", "./a/lib#main"], "a/lib is listed twice"),
        (&["./a/none"], "cannot open ./a/none"),
        (&["/usr"], "cannot name /usr"),
        (&["./a/lib#-x"], "not a branch, tag or commit"),
        (&["./a/lib#a:b"], "not a branch, tag or commit"),
        (&["./a/lib#"], "not a branch, tag or commit"),
        (
            &["ftp://github.com/acme/api"],
            "use an https:// or ssh:// address",
        ),
        (
            &["./a/lib", "--scip-go", "/none/scip-go"],
            "go install github.com/scip-code/scip-go",
        ),
    ] {
        let said = world.refuses(args);
        assert!(said.contains(why), "{args:?}: {said}");
    }
    for address in [
        "https://me:hunter2@github.com/a/b",
        "https://hunter2@github.com/a/b",
    ] {
        let said = world.refuses(&[address]);
        assert!(
            said.contains("credential helper") && !said.contains("hunter2"),
            "{said}"
        );
    }

    let report = world.load(&["./a/lib"]);
    let view = report["view"].as_str().unwrap();
    let said = world.refuses(&["./a/lib", "--name", view]);
    assert!(said.contains("already the name of a view"), "{said}");

    let lock = fs::File::create(world.path("db.sqlite.work/lock")).unwrap();
    lock.lock().unwrap();
    let said = world.refuses(&["./a/lib"]);
    assert!(said.contains("another `linchpin load`"), "{said}");
}

#[test]
fn it_starts_again_after_it_was_stopped_halfway() {
    let world = World::new();
    let commit = world.commit("a/lib", &[lib(&["Calc"])]);
    world.load(&["./a/lib"]);
    let repos = world.path("db.sqlite.work/src");
    let repo = fs::read_dir(repos).unwrap().next().unwrap().unwrap().path();
    let part = repo.join(format!("{commit}.part"));
    fs::rename(repo.join(&commit), &part).unwrap();
    // Neither this file nor half a Git copy may end up in what it loads.
    write_file(&part, "left_over.go", "package x\n");
    let copies = world.path("db.sqlite.work/git");
    let copy = fs::read_dir(&copies).unwrap().next().unwrap().unwrap();
    let half = copy.path().with_extension("part");
    fs::rename(copy.path(), &half).unwrap();
    assert_eq!(world.load(&["./a/lib"])["changed"], false);
    assert!(repo.join(&commit).join("a.go").exists() && !part.exists());
    assert!(!repo.join(&commit).join("left_over.go").exists());
    assert!(copy.path().exists() && !half.exists());
}

#[test]
fn a_scip_go_that_does_not_start_is_explained() {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc"])]);
    // The first one found is the one to explain, not the places tried after it.
    let script = "#!/bin/sh\necho needs a newer system\nexit 1\n";
    write_file(&world.path("bin"), "scip-go", script);
    let said = world.refuses(&["./a/lib"]);
    assert!(said.contains("needs a newer system"), "{said}");
}

#[test]
fn it_finds_scip_go_where_go_installs_it() {
    let world = World::new();
    world.commit("a/lib", &[lib(&["Calc"])]);
    fs::create_dir_all(world.path("bin/gopath/bin")).unwrap();
    let name = "scip-go";
    fs::rename(
        world.path("bin").join(name),
        world.path("bin/gopath/bin").join(name),
    )
    .unwrap();
    // This machine may have one of its own on PATH.
    let own = std::env::var("PATH").unwrap();
    if !own.split(':').any(|dir| Path::new(dir).join(name).exists()) {
        assert_eq!(world.load(&["./a/lib"])["changed"], true);
    }
}

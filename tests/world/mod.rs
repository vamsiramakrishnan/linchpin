//! Real Git repositories, with small stand-ins for `go` and `scip-go`: each module holds its map
//! ready-made, and the stand-in fills in the commit.
#![allow(
    dead_code,
    reason = "each test file that uses this needs only some of it"
)]

use serde_json::Value;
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

/// What a map says about a function: its name, that it is one, and its signature.
fn enc_function(sym: &str, signature: &str) -> Vec<u8> {
    let mut text = Vec::new();
    push_len(&mut text, 4, b"go");
    push_len(&mut text, 5, signature.as_bytes());
    let mut b = Vec::new();
    push_len(&mut b, 1, sym.as_bytes());
    push_varint(&mut b, 5, 17);
    push_len(&mut b, 7, &text);
    b
}

fn enc_doc(path: &str, lang: &str, occs: &[Vec<u8>], functions: &[Vec<u8>]) -> Vec<u8> {
    let mut d = Vec::new();
    push_len(&mut d, 1, path.as_bytes());
    for o in occs {
        push_len(&mut d, 2, o);
    }
    for f in functions {
        push_len(&mut d, 3, f);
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

pub fn write_file(root: &Path, file: &str, text: &str) {
    let path = root.join(file);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// Stands for the first 12 digits of the commit in a ready-made map.
pub const HERE: &str = "COMMITCOMMIT";

pub const GO: &str = r#"#!/bin/sh
here=$(dirname "$0")
case "$1" in
  version) echo "go version stand-in" ;;
  env)
    case "$2" in
      GOFLAGS) echo "$GOFLAGS" ;;
      *) echo "$here/gopath" ;;
    esac ;;
  mod)
    for file; do :; done
    for arg; do
      case "$arg" in -replace=*) echo "replace ${arg#-replace=}" >> "$file" ;; esac
    done ;;
  list)
    module=$(sed -n 's/^module //p' go.mod | tr / _)
    # What a project is built from.
    case "$*" in
      *.Imports*)
        if [ -f "$here/packages_$module" ]; then . "$here/packages_$module"; fi
        exit ;;
    esac
    echo "$PWD GOWORK=$GOWORK" >> "$here/log"
    # With a `go.mod` from elsewhere, a project is compiled with the library that it names.
    for arg in "$@"; do
      case "$arg" in
        -modfile=*)
          lib=$(sed -n 's/^replace ex.org\/lib=//p' "${arg#-modfile=}")
          echo "$module $lib" >> "$here/compiled"
          for file in $(find . -name '*.go' ! -name '*_windows.go' | cut -c3-); do
            printf 'file\t%s\t%s\n' "$PWD" "$file"
          done
          problem() { printf 'problem\t%s\tm\t\t"%s"\n' "$1" "$2"; }
          if [ -f "$here/compile_$module" ]; then . "$here/compile_$module"; fi ;;
      esac
    done
    if [ -f "$here/problem_$module" ]; then
      printf 'problem\t%s\tm\t\t"%s"\n' "$PWD" "$(cat "$here/problem_$module")"
    fi
    if [ -f "$here/test_problem_$module" ]; then
      printf 'problem\t%s\tm.test\t\t"%s"\n' "$PWD" "$(cat "$here/test_problem_$module")"
      printf 'problem\t%s\tm [m.test]\tm\t"%s"\n' "$PWD" "$(cat "$here/test_problem_$module")"
    fi
    case "$GOFLAGS" in
      *-overlay=*)
        overlay=${GOFLAGS##*-overlay=}
        cp "${overlay%\'}" "$here/overlay"
        echo "$GOFLAGS" > "$here/flags"
        if [ -f "$here/refuses_overlay" ]; then exit 1; fi ;;
      *)
        if [ -f "$here/embeds_$module" ]; then
          printf 'problem\t%s\tm\t\t"no matching files found"\n' "$PWD"
          while read -r pattern; do
            printf 'embed\t%s\t"%s"\n' "$PWD" "$pattern"
          done < "$here/embeds_$module"
        fi ;;
    esac ;;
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

/// Stands for npm, pnpm, Yarn and Bun: it writes down what it was asked to do, and where.
const INSTALL: &str = r#"#!/bin/sh
in=$(echo "${PWD#*/build/}/" | cut -d/ -f2-)
echo "${0##*/} $* [$in]" >> "$(dirname "$0")/installs"
if [ -f "$(dirname "$0")/no_install" ]; then echo "no such package"; exit 1; fi
"#;

/// Stands for the script that plans a map. A repository can hold the plan ready-made.
const NODE: &str = r#"#!/bin/sh
if [ -f "$3/plan.json" ]; then cat "$3/plan.json"; exit; fi
echo '{"projects":["tsconfig.json"],"partial":[],"problem":null}'
"#;

const SCIP_TYPESCRIPT: &str = r#"#!/bin/sh
if [ "$1" = --version ]; then echo 1; exit; fi
echo "$*" | sed 's/--output [^ ]* //' >> "$(dirname "$0")/ts_maps"
if [ -f broken ]; then echo "cannot map this"; exit 1; fi
while [ "$1" != --output ]; do shift; done
cp map.scip "$2"
"#;

/// The name of a TypeScript function in a map.
pub fn ts_symbol(package: &str, file: &str, function: &str) -> String {
    let (folder, name) = file.rsplit_once('/').unwrap();
    format!("scip-typescript npm {package} 1.0.0 {folder}/`{name}`/{function}().")
}

pub struct World {
    pub dir: TempDir,
}

pub struct Module<'a> {
    pub folder: &'a str,
    pub name: &'a str,
    /// The functions it defines, one on each line from line 3: `Calc`, or `Calc(n int)`.
    pub defines: &'a [&'a str],
    /// The functions it uses after those, each with its module and version. `Calc` is in a
    /// comment, and `Calc(1)` is a call.
    pub calls: &'a [(&'a str, &'a str, &'a str)],
    pub go_mod: &'a str,
}

pub const EMPTY: Module<'static> = Module {
    folder: "",
    name: "",
    defines: &[],
    calls: &[],
    go_mod: "",
};

pub fn symbol(module: &str, version: &str, function: &str) -> String {
    format!("scip-go gomod {module} {version} `{module}`/{function}().")
}

impl World {
    pub fn new() -> Self {
        let world = Self {
            dir: TempDir::new().unwrap(),
        };
        world.program("go", GO);
        world.program("scip-go", SCIP_GO);
        world
    }

    pub fn with_typescript() -> Self {
        let world = Self::new();
        for name in ["npm", "pnpm", "yarn", "bun"] {
            world.program(name, INSTALL);
        }
        world.program("node", NODE);
        world.program("scip-typescript", SCIP_TYPESCRIPT);
        world
    }

    pub fn program(&self, name: &str, text: &str) {
        write_file(&self.path("bin"), name, text);
        let path = self.path("bin").join(name);
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Commit TypeScript files. A line `function f() {}` defines `f`, and a line `f(` uses it.
    /// `defined_in` says where the functions come from.
    pub fn commit_ts(&self, repo: &str, files: &[(&str, &str)], defined_in: &str) -> String {
        self.commit_ts_as(repo, files, |_, name| ts_symbol("ui", defined_in, name))
    }

    /// The same, but `symbol` gives the name in the map of a function, which a file has.
    pub fn commit_ts_as(
        &self,
        repo: &str,
        files: &[(&str, &str)],
        symbol: impl Fn(&str, &str) -> String,
    ) -> String {
        let root = self.path(repo);
        let mut docs = Vec::new();
        for (file, text) in files {
            write_file(&root, file, text);
            if !file.ends_with(".ts") {
                continue;
            }
            let mut uses = Vec::new();
            for (line, text) in text.lines().enumerate() {
                let line = i32::try_from(line).unwrap();
                let Some((name, _)) = text.trim_start_matches("function ").split_once('(') else {
                    continue;
                };
                let role = i32::from(text.starts_with("function "));
                let from = 9 * role;
                let range = [line, from, from + i32::try_from(name.len()).unwrap()];
                uses.push(enc_occ(&range, &symbol(file, name), role));
            }
            docs.push(enc_doc(file, "typescript", &uses, &[]));
        }
        fs::write(
            root.join("map.scip"),
            enc_index("scip-typescript", "1", &docs),
        )
        .unwrap();
        if !root.join(".git").exists() {
            self.git(repo, &["init", "-q", "-b", "main"]);
        }
        self.save(repo)
    }

    /// What a stand-in wrote down.
    pub fn said(&self, file: &str) -> Vec<String> {
        let text = fs::read_to_string(self.path("bin").join(file)).unwrap_or_default();
        text.lines().map(String::from).collect()
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().canonicalize().unwrap().join(name)
    }

    pub fn command(&self, program: &str) -> Command {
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

    pub fn git(&self, repo: &str, args: &[&str]) -> String {
        let mut git = self.command("git");
        let out = git.arg("-C").arg(self.path(repo)).args(args).output();
        let out = out.unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    /// Replace everything in `repo` with these modules. Returns the commit.
    pub fn commit(&self, repo: &str, modules: &[Module<'_>]) -> String {
        fs::create_dir_all(self.path(repo)).unwrap();
        if !self.path(repo).join(".git").exists() {
            self.git(repo, &["init", "-q", "-b", "main"]);
        }
        self.write(repo, modules);
        self.save(repo)
    }

    /// Add an empty file to the ready-made map of a repository.
    pub fn map_also(&self, repo: &str, file: &str) {
        let map = self.path(repo).join("map.scip");
        let mut scip = fs::read(&map).unwrap();
        push_len(&mut scip, 2, &enc_doc(file, "go", &[], &[]));
        fs::write(map, scip).unwrap();
    }

    /// Write these modules without committing them.
    pub fn write(&self, repo: &str, modules: &[Module<'_>]) {
        let root = self.path(repo);
        for module in modules {
            let dir = root.join(module.folder);
            let mut text = "package x\n\n".to_string();
            let mut uses = Vec::new();
            let mut functions = Vec::new();
            for defined in module.defines {
                let function = defined.split('(').next().unwrap();
                let takes = &defined[function.len()..];
                let takes = if takes.is_empty() { "()" } else { takes };
                let line = i32::try_from(text.lines().count()).unwrap();
                let end = 5 + i32::try_from(function.len()).unwrap();
                let name = symbol(module.name, HERE, function);
                uses.push(enc_occ(&[line, 5, end], &name, 1));
                functions.push(enc_function(&name, &format!("func {function}{takes}")));
                text += &format!("func {function}{takes} {{}}\n");
            }
            for (from, version, function) in module.calls {
                let line = i32::try_from(text.lines().count()).unwrap();
                let name = function.split('(').next().unwrap();
                let (code, column) = if name == *function {
                    ("// a call\n".to_string(), 0)
                } else {
                    (format!("func _() {{ {function} }}\n"), 11)
                };
                let range = [line, column, column + 1];
                uses.push(enc_occ(&range, &symbol(from, version, name), 0));
                text += &code;
            }
            let scip = enc_index("scip-go", "1", &[enc_doc("a.go", "go", &uses, &functions)]);
            write_file(&dir, "a.go", &text);
            write_file(
                &dir,
                "go.mod",
                &format!("module {}\n{}", module.name, module.go_mod),
            );
            fs::write(dir.join("map.scip"), scip).unwrap();
        }
    }

    /// `a/app` uses another library, `ex.org/wrap`, which has this code and uses `ex.org/lib`.
    pub fn wrap(&self, code: &str) {
        let library = |name: &str, code: &str| {
            let dir = self.path(&format!("bin/gopath/ex.org/{name}@v1.0.0"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("a.go"), code).unwrap();
        };
        library("lib", "package x\n\nfunc Calc(a int) {}\n");
        library("wrap", code);
        let packages = r#"
          package() {
            printf 'package\t%s\tx\t%s\t%s\t%s\t%s\nfile\ta.go\n' "$1" "$1" "$2" "$3" "$4"
          }
          package ex.org/app "" true "$PWD"
          printf 'import\tex.org/wrap\nimport\tex.org/lib\n'
          package ex.org/wrap v1.0.0 false "$here/gopath/ex.org/wrap@v1.0.0"
          printf 'import\tex.org/lib\n'
          package ex.org/lib v1.0.0 false "$here/gopath/ex.org/lib@v1.0.0""#;
        fs::write(self.path("bin/packages_ex.org_app"), packages).unwrap();
    }

    pub fn save(&self, repo: &str) -> String {
        self.git(repo, &["add", "-A"]);
        self.git(repo, &["commit", "-q", "--allow-empty", "-m", "x"]);
        self.git(repo, &["rev-parse", "HEAD"])
    }

    pub fn linchpin(&self, args: &[&str]) -> Output {
        let mut linchpin = self.command(env!("CARGO_BIN_EXE_linchpin"));
        linchpin.args(args).output().unwrap()
    }

    pub fn load(&self, args: &[&str]) -> Value {
        let out = self.linchpin(&[&["load"], args].concat());
        serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"))
    }

    pub fn refuses(&self, args: &[&str]) -> String {
        let out = self.linchpin(&[&["load"], args].concat());
        assert!(!out.status.success() && out.stdout.is_empty(), "{out:?}");
        String::from_utf8(out.stderr).unwrap()
    }

    /// Who uses the function on `line`.
    pub fn refs(&self, repo: &str, file: &str, line: &str) -> Value {
        let at = [
            "--repo", repo, "--file", file, "--line", line, "--column", "6",
        ];
        let out = self.linchpin(&[&["refs", "--view", "main"], &at[..]].concat());
        serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"))
    }

    pub fn pins(&self, repo: &str, target: &str) -> Value {
        let out = self.linchpin(&["view", "main"]);
        let view: Value = serde_json::from_slice(&out.stdout).unwrap();
        let rows = view["targets"].as_array().unwrap();
        let row = rows
            .iter()
            .find(|r| r["repo"] == repo && r["target"] == target);
        row.unwrap_or_else(|| panic!("{view}"))["pins"].clone()
    }

    pub fn checkouts(&self) -> BTreeSet<String> {
        let repos = fs::read_dir(self.path("db.sqlite.work/src")).unwrap();
        repos
            .flat_map(|repo| fs::read_dir(repo.unwrap().path()).unwrap())
            .map(|dir| dir.unwrap().file_name().into_string().unwrap())
            .collect()
    }
}

pub fn users(answer: &Value) -> Vec<String> {
    let results = answer["results"].as_array().unwrap().iter();
    let name = |r: &Value| {
        let (repo, file) = (r["repo"].as_str().unwrap(), r["file"].as_str().unwrap());
        format!("{repo}/{file}")
    };
    let mut users: Vec<String> = results.map(name).collect();
    users.sort();
    users
}

pub fn codes(answer: &Value) -> BTreeSet<&str> {
    let gaps = answer["gaps"].as_array().unwrap().iter();
    gaps.map(|g| g["code"].as_str().unwrap()).collect()
}

pub fn lib<'a>(defines: &'a [&'a str]) -> Module<'a> {
    Module {
        name: "ex.org/lib",
        defines,
        ..EMPTY
    }
}

pub fn app<'a>(calls: &'a [(&'a str, &'a str, &'a str)]) -> Module<'a> {
    Module {
        name: "ex.org/app",
        calls,
        ..EMPTY
    }
}

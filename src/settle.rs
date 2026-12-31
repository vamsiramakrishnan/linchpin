//! Asks the Go compiler about the few projects that maps leave in doubt.
//!
//! A project is built with the edited library. If all of it compiles, the change is fine. If not,
//! it is built with the loaded library too, because only an error that wasn't there before is the
//! change's doing. Whatever that doesn't answer stays open, with the reason.

use crate::load::{go_modules, missing_embeds, Workshop};
use crate::model::{sha256_hex, split_file_id, Result};
use crate::parallel::{cores, in_parallel};
use crate::store::Store;
use crate::text::write_files;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{LazyLock, OnceLock};
use std::time::{Duration, Instant};

/// Compile errors listed for each project. `error_count` counts all of them.
const ERRORS: usize = 5;

/// Makes `go list` print a line for each package: its folder and its files. Those of a test build
/// are listed with the package that they test.
const FILES: &str = concat!(
    r#"{{if not .ForTest}}{{"file\t"}}{{.Dir}}"#,
    r#"{{range .GoFiles}}{{"\t"}}{{.}}{{end}}{{range .CgoFiles}}{{"\t"}}{{.}}{{end}}"#,
    r#"{{range .TestGoFiles}}{{"\t"}}{{.}}{{end}}{{range .XTestGoFiles}}{{"\t"}}{{.}}{{end}}"#,
    r#"{{"\n"}}{{end}}"#,
);

#[expect(
    clippy::expect_used,
    reason = "static regex is verified during compilation/test"
)]
static COMPILE_ERROR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([^\s:][^:]*\.go):(\d+):(\d+): (.+)$").expect("valid static regex")
});

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// All of it compiles with the change.
    Compiles,
    /// These errors are new, the first few of `count`.
    Breaks { count: usize, first: Vec<Value> },
    /// The compiler couldn't settle it, and why.
    Open(String),
}

/// A project where the maps leave a doubt.
pub(crate) struct Doubt {
    /// Its row in the view.
    pub(crate) row: Value,
    /// The files that use something that changed. None if that isn't known.
    pub(crate) files: Option<BTreeSet<String>>,
}

/// The library, as it was loaded and as it is in the folder.
pub(crate) struct Library<'a> {
    pub(crate) repo: &'a str,
    pub(crate) loaded_commit: Option<&'a str>,
    pub(crate) edited: PathBuf,
}

/// What one build of a project says.
#[derive(Default)]
struct Build {
    /// Folders with a package that has a problem, or that uses one that has.
    broken: BTreeSet<PathBuf>,
    /// Compile errors by file, line and column.
    errors: BTreeMap<(PathBuf, u64, u64), String>,
    problem: Option<String>,
    files: BTreeSet<PathBuf>,
}

/// The path without `.` and `..`, which Go uses to point to a file from where it runs.
fn tidy(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => drop(out.pop()),
            part => out.push(part),
        }
    }
    out
}

impl Build {
    /// Read what `go list` printed in the folder `cwd`.
    fn read(report: &str, cwd: &Path) -> Self {
        let mut build = Self::default();
        for line in report.lines() {
            let mut fields = line.split('\t');
            match fields.next() {
                Some("file") => {
                    let folder = Path::new(fields.next().unwrap_or_default());
                    build.files.extend(fields.map(|name| folder.join(name)));
                }
                Some("problem") => {
                    build
                        .broken
                        .insert(PathBuf::from(fields.next().unwrap_or_default()));
                    for text in fields.skip(2) {
                        build.add(text, cwd);
                    }
                }
                _ => {}
            }
        }
        build
    }

    fn add(&mut self, quoted: &str, cwd: &Path) {
        // Go quotes the text, and JSON reads the same quotes, but for a few rare signs.
        let text = serde_json::from_str::<String>(quoted).unwrap_or_else(|_| quoted.to_string());
        // Only the compiler starts with the name of the package.
        let compiler = text.starts_with("# ");
        for line in text.lines().filter(|l| !l.starts_with("# ")) {
            if self.problem.is_none() && !line.trim().is_empty() {
                self.problem = Some(line.trim().chars().take(300).collect());
            }
            let Some(found) = COMPILE_ERROR.captures(line).filter(|_| compiler) else {
                continue;
            };
            let (Ok(line), Ok(column)) = (found[2].parse(), found[3].parse()) else {
                continue;
            };
            let place = (tidy(&cwd.join(&found[1])), line, column);
            self.errors
                .entry(place)
                .or_insert_with(|| found[4].to_string());
        }
    }

    /// The compile errors under `root` that `before` doesn't have. A folder that had a problem
    /// before may have hidden them then, so nothing there counts as new.
    fn new_errors(&self, before: &Self, root: &Path) -> Vec<Value> {
        let new = self.errors.iter().filter(|((file, _, _), _)| {
            file.starts_with(root) && file.parent().is_some_and(|f| !before.broken.contains(f))
        });
        new.map(|((file, line, _), message)| {
            let file = file.strip_prefix(root).unwrap_or(file).to_string_lossy();
            json!({"file": file, "line": line, "message": message})
        })
        .collect()
    }

    /// The compile errors in other libraries, which Go keeps under `cache`, that `before` doesn't
    /// have. Again, a folder with an error before says nothing new.
    fn new_library_errors(&self, before: &Self, cache: &Path) -> Vec<Value> {
        let folder = |file: &Path| file.parent().map(Path::to_path_buf);
        let known: BTreeSet<_> = before.errors.keys().map(|(f, _, _)| folder(f)).collect();
        let new = self
            .errors
            .iter()
            .filter(|((file, _, _), _)| !known.contains(&folder(file)));
        new.filter_map(|((file, line, _), message)| {
            let (library, version, file) = in_library(file.strip_prefix(cache).ok()?)?;
            Some(json!({
                "library": library, "version": version,
                "file": file, "line": line, "message": message,
            }))
        })
        .collect()
    }
}

/// The Go module, version and file of `example.org/lib@v1.2.0/a/b.go`. Go writes a capital letter in
/// the path of a module as `!` and the small one.
fn in_library(path: &Path) -> Option<(String, String, String)> {
    let path = path.to_str()?;
    let (library, rest) = path.split_once('@')?;
    let (version, file) = rest.split_once('/')?;
    let mut name = String::new();
    let mut capital = false;
    for c in library.chars() {
        match c {
            '!' => {}
            c => name.push(if capital { c.to_ascii_uppercase() } else { c }),
        }
        capital = c == '!';
    }
    Some((name, version.to_string(), file.to_string()))
}

struct Bench<'a> {
    store: &'a dyn Store,
    shop: &'a Workshop<'a>,
    work: &'a Path,
    library: &'a Library<'a>,
    loaded: OnceLock<std::result::Result<PathBuf, String>>,
}

impl Bench<'_> {
    fn place(&self, repo: &str, commit: &str) -> PathBuf {
        let id = &sha256_hex(repo.as_bytes())[..16];
        self.work.join("users").join(id).join(commit)
    }

    /// Write out the files of a loaded commit.
    fn unpack(&self, repo: &str, commit: &str) -> std::result::Result<PathBuf, String> {
        let dir = self.place(repo, commit);
        match write_files(self.store, repo, commit, &dir) {
            Ok(true) => Ok(dir),
            Ok(false) => Err("its code was not loaded".to_string()),
            Err(e) => Err(format!("its code could not be read: {e}")),
        }
    }

    /// Build a module of a project and its tests with the library in `library`.
    fn build(
        &self,
        root: &Path,
        module: &Path,
        library: &Path,
        name: &str,
    ) -> std::result::Result<Build, String> {
        let failed = |e: std::io::Error| e.to_string();
        let mods = self.work.join("mods");
        fs::create_dir_all(&mods).map_err(failed)?;
        // Go reads this instead of the project's own `go.mod`, which stays as it is.
        let go_mod = mods.join(format!("{name}.mod"));
        fs::copy(module.join("go.mod"), &go_mod).map_err(failed)?;
        let sums = module.join("go.sum");
        if sums.is_file() {
            fs::copy(sums, mods.join(format!("{name}.sum"))).map_err(failed)?;
        }
        let modules = go_modules(library).map_err(|e| e.to_string())?;
        let replace = modules.iter().filter(|(_, path)| !path.is_empty());
        let replace = replace
            .map(|(folder, path)| format!("-replace={path}={}", library.join(folder).display()));
        let replace: Vec<String> = replace.collect();
        let file = go_mod.to_string_lossy();
        let mut edit = vec!["go", "mod", "edit"];
        edit.extend(replace.iter().map(String::as_str));
        edit.push(&file);
        self.shop.run(&edit, None, &[])?;

        let mod_file = format!("-modfile={file}");
        let print = format!("{FILES}{}", crate::load::PROBLEMS);
        let list = [
            "go",
            "list",
            "-e",
            "-test",
            "-export",
            "-mod=mod",
            &mod_file,
            "-gcflags=-e",
            "-f",
            &print,
            "./...",
        ];
        let mut env = vec![("GOWORK", "off")];
        let mut report = self.shop.run(&list, Some(module), &env)?;
        let overlay = self.shop.stand_in(&missing_embeds(&report, root), name)?;
        if let Some((_, flags)) = &overlay {
            env.push(("GOFLAGS", flags));
            report = self.shop.run(&list, Some(module), &env)?;
        }
        Ok(Build::read(&report, module))
    }

    fn ask(&self, doubt: &Doubt, n: usize) -> std::result::Result<Verdict, String> {
        let row = &doubt.row;
        let text = |key: &str| row[key].as_str().unwrap_or("");
        let root = self.place(text("repo"), text("commit"));
        let module = root.join(text("root"));
        if !module.join("go.mod").is_file() {
            return Err("it has no go.mod".to_string());
        }
        let after = self.build(&root, &module, &self.library.edited, &format!("{n}-edited"))?;
        if after.broken.is_empty() {
            return built_all(row, &root, &after);
        }
        let loaded = self.loaded.get_or_init(|| {
            let commit = self.library.loaded_commit;
            self.unpack(self.library.repo, commit.ok_or("its commit is not known")?)
                .map_err(|why| format!("the loaded library: {why}"))
        });
        let before = self.build(&root, &module, loaded.as_ref()?, &format!("{n}-loaded"))?;
        let mut new = after.new_errors(&before, &root);
        if new.is_empty() {
            let cache = self.shop.run(&["go", "env", "GOMODCACHE"], None, &[])?;
            new = after.new_library_errors(&before, Path::new(cache.trim()));
        }
        if !new.is_empty() {
            let count = new.len();
            new.truncate(ERRORS);
            return Ok(Verdict::Breaks { count, first: new });
        }
        // Go may be unable to build a part of the project on any version, for example because a C
        // library is missing. That says nothing against the change if the part doesn't use it.
        let concerns = |folder: &PathBuf| match &doubt.files {
            None => true,
            Some(files) => files.iter().any(|f| root.join(f).parent() == Some(folder)),
        };
        let as_before = after.broken.is_subset(&before.broken);
        if as_before && !after.broken.iter().any(concerns) {
            return built_all(row, &root, &after);
        }
        let why = after.problem.unwrap_or_default();
        Err(if as_before {
            format!("part of it doesn't compile here with the loaded version either: {why}")
        } else {
            format!("something it needs doesn't compile: {why}")
        })
    }
}

/// Go had no complaint about the change. That covers the whole project only if Go saw every file
/// that the map has: a map can come from another kind of computer, where Go builds other files.
fn built_all(row: &Value, root: &Path, build: &Build) -> std::result::Result<Verdict, String> {
    let mapped = row["files"].as_object().into_iter().flatten();
    let paths = mapped.map(|(id, _)| split_file_id(id).map_or_else(|| id.clone(), |(_, p)| p));
    let mut code = paths.filter(|path| path.ends_with(".go")).peekable();
    if code.peek().is_none() {
        return Err("its map has no Go files".to_string());
    }
    match code.find(|path| !build.files.contains(&root.join(path))) {
        None => Ok(Verdict::Compiles),
        Some(path) => Err(format!("Go doesn't build {path} on this computer")),
    }
}

/// What the compiler says about each of these projects. It starts nothing new after `time`.
pub(crate) fn settle(
    store: &dyn Store,
    shop: &Workshop<'_>,
    work: &Path,
    library: &Library<'_>,
    doubts: &[Doubt],
    time: Duration,
) -> Result<Vec<Verdict>> {
    let start = Instant::now();
    let bench = Bench {
        store,
        shop,
        work,
        library,
        loaded: OnceLock::new(),
    };
    let text = |row: &Value, key: &str| row[key].as_str().unwrap_or("").to_string();
    // Several modules can be in one repository, and its files are needed only once.
    let wanted: BTreeSet<(String, String)> = doubts
        .iter()
        .map(|doubt| (text(&doubt.row, "repo"), text(&doubt.row, "commit")))
        .collect();
    let wanted: Vec<(String, String)> = wanted.into_iter().collect();
    let unpacked = in_parallel(&wanted, cores(), |(repo, commit)| {
        bench.unpack(repo, commit).err()
    });
    let problems: BTreeMap<_, _> = wanted.iter().zip(unpacked).collect();
    let doubts: Vec<(usize, &Doubt)> = doubts.iter().enumerate().collect();
    // Go uses several processors by itself.
    Ok(in_parallel(&doubts, cores().div_ceil(2), |(n, doubt)| {
        let key = (text(&doubt.row, "repo"), text(&doubt.row, "commit"));
        if let Some(Some(why)) = problems.get(&key) {
            return Verdict::Open(why.clone());
        }
        if start.elapsed() >= time {
            return Verdict::Open("there was no time left to compile it".to_string());
        }
        bench.ask(doubt, *n).unwrap_or_else(Verdict::Open)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(report: &str) -> Build {
        Build::read(report, Path::new("/w/app"))
    }

    fn lines(errors: &[Value]) -> Vec<String> {
        let line = |e: &Value| format!("{}:{} {}", e["file"], e["line"], e["message"]);
        errors.iter().map(line).collect()
    }

    #[test]
    fn it_reads_the_files_and_problems_of_each_package() {
        let build = read(concat!(
            "file\t/w/app/x\ta.go\ta_test.go\n",
            "file\t/w/app/none\n",
            "\n",
            "problem\t/w/app/x\tapp/x\t\t\"# app/x\\nx/a.go:3:5: undefined: b\\n",
            "x/a.go:4:1: c: d\\n\\tmore\\n../lib/l.go:1:2: e\\nnote.txt:1:1: f\"\n",
            "problem\t/w/app/y\tapp/y\t\n",
        ));
        let files: Vec<_> = build.files.iter().map(|f| f.to_str().unwrap()).collect();
        assert_eq!(files, ["/w/app/x/a.go", "/w/app/x/a_test.go"]);
        let broken: Vec<_> = build.broken.iter().map(|f| f.to_str().unwrap()).collect();
        assert_eq!(broken, ["/w/app/x", "/w/app/y"]);
        let errors: Vec<_> = build.errors.iter().collect();
        let place = |file: &str, line, column| (PathBuf::from(file), line, column);
        assert_eq!(
            errors,
            [
                (&place("/w/app/x/a.go", 3, 5), &"undefined: b".to_string()),
                (&place("/w/app/x/a.go", 4, 1), &"c: d".to_string()),
                (&place("/w/lib/l.go", 1, 2), &"e".to_string()),
            ]
        );
        assert_eq!(build.problem.as_deref(), Some("x/a.go:3:5: undefined: b"));
    }

    #[test]
    fn only_the_compiler_is_believed_about_errors() {
        let build = read("problem\t/w/app\tapp\t\t\"a.go:3:5: no such package\"\n");
        assert!(build.errors.is_empty() && build.broken.len() == 1);
        assert_eq!(build.problem.as_deref(), Some("a.go:3:5: no such package"));
        let long = format!("problem\t/w/app\tapp\t\t\"\\n{}\"\n", "é".repeat(400));
        assert_eq!(read(&long).problem.unwrap().chars().count(), 300);
    }

    #[test]
    fn an_error_is_new_only_where_nothing_was_wrong_before() {
        let after = read(concat!(
            "problem\t/w/app/x\tx\t\t\"# x\\nx/a.go:3:5: new\"\n",
            "problem\t/w/app/y\ty\t\t\"# y\\ny/a.go:3:5: hidden before\"\n",
            "problem\t/w/lib\tl\t\t\"# l\\n../lib/a.go:3:5: not ours\"\n",
        ));
        let before = read("problem\t/w/app/y\ty\t\t\"# y\\ny/a.go:9:9: old\"\n");
        let new = after.new_errors(&before, Path::new("/w/app"));
        assert_eq!(lines(&new), ["\"x/a.go\":3 \"new\""]);
    }

    #[test]
    fn a_project_is_fine_only_if_go_saw_all_of_its_code() {
        let build = read("file\t/w/app\ta.go\n");
        let ask = |files: Value| built_all(&json!({"files": files}), Path::new("/w/app"), &build);
        assert_eq!(ask(json!({"a.go": "", "c.ts": ""})), Ok(Verdict::Compiles));
        let id = crate::model::file_id("a/app", "a.go").unwrap();
        assert_eq!(ask(json!({ id: "" })), Ok(Verdict::Compiles));
        let error = ask(json!({"a.go": "", "b_windows.go": ""})).unwrap_err();
        assert!(error.contains("b_windows.go"), "{error}");
        for none in [json!({}), json!({"c.ts": ""}), Value::Null] {
            assert!(ask(none).unwrap_err().contains("no Go files"));
        }
    }
}

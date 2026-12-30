//! The libraries between a project and a repository that it shares with others.
//!
//! A project can stop compiling because of a change that its own code never touches: it uses a
//! library, and that library uses what changed. A map covers only the project's own code, so this
//! reads the code of such libraries where Go keeps it, and notes which names they use.

use crate::go_use::Source;
use crate::model::{Between, NamedUse, Place};
use crate::parallel::in_parallel;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

/// Makes `go list` print the packages that a project is built from: a line for each, then one for
/// each of its files and for each package it imports.
pub(crate) const PACKAGES: &str = concat!(
    r#"{{if not .Standard}}{{"package\t"}}{{.ImportPath}}{{"\t"}}{{.Name}}{{"\t"}}"#,
    r#"{{with .Module}}{{.Path}}{{"\t"}}{{.Version}}{{"\t"}}{{.Main}}{{else}}{{"\t\t"}}{{end}}"#,
    r#"{{"\t"}}{{.Dir}}{{"\n"}}"#,
    r#"{{range .GoFiles}}{{"file\t"}}{{.}}{{"\n"}}{{end}}"#,
    r#"{{range .CgoFiles}}{{"file\t"}}{{.}}{{"\n"}}{{end}}"#,
    r#"{{range .Imports}}{{"import\t"}}{{.}}{{"\n"}}{{end}}{{end}}"#,
);

#[expect(
    clippy::expect_used,
    reason = "static regex is verified during compilation/test"
)]
static EXPORTED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\p{Lu}\w*").expect("valid static regex"));

#[derive(Default)]
struct Package {
    name: String,
    module: String,
    version: String,
    /// Whether it belongs to the project itself.
    own: bool,
    dir: PathBuf,
    files: BTreeSet<String>,
    imports: BTreeSet<String>,
}

/// Read what `go list` printed. A package that is built again for a test counts as the same one.
fn packages(report: &str) -> BTreeMap<String, Package> {
    let plain = |name: &str| name.split(' ').next().unwrap_or_default().to_string();
    let mut all: BTreeMap<String, Package> = BTreeMap::new();
    let mut at = String::new();
    for line in report.lines() {
        let mut fields = line.split('\t');
        let kind = fields.next();
        let mut next = || fields.next().unwrap_or_default();
        match kind {
            Some("package") => {
                at = plain(next());
                let package = all.entry(at.clone()).or_default();
                package.name = next().to_string();
                package.module = next().to_string();
                package.version = next().to_string();
                package.own = next() == "true";
                package.dir = PathBuf::from(next());
            }
            Some("file") => {
                all.entry(at.clone())
                    .or_default()
                    .files
                    .insert(next().to_string());
            }
            Some("import") => {
                all.entry(at.clone())
                    .or_default()
                    .imports
                    .insert(plain(next()));
            }
            _ => {}
        }
    }
    all
}

/// The version of each Go module in this build, other than the project's own.
pub(crate) fn versions(report: &str) -> BTreeMap<String, String> {
    let others = packages(report).into_values().filter(|p| !p.own);
    others.map(|p| (p.module, p.version)).collect()
}

/// What the code of one package uses.
#[derive(Default)]
struct Uses {
    named: BTreeSet<NamedUse>,
    members: BTreeMap<String, Place>,
    loose: BTreeMap<String, Place>,
    unread: BTreeSet<String>,
}

impl Uses {
    /// `shared` has the packages of the loaded repositories, each with the name that code gives it.
    fn read(package: &Package, shared: &BTreeMap<String, String>) -> Self {
        let mut uses = Self::default();
        let mut sources = Vec::new();
        for file in &package.files {
            let Ok(text) = fs::read_to_string(package.dir.join(file)) else {
                uses.unread.insert(file.clone());
                continue;
            };
            match Source::read(text.clone()) {
                Some(source) => sources.push((file, text, source)),
                None => uses.add_loose(file, &text),
            }
        }
        let variables: BTreeSet<String> =
            sources.iter().flat_map(|(_, _, s)| s.globals()).collect();
        for (file, text, source) in &sources {
            match source.named(file, shared, &variables) {
                Some(named) => uses.named.extend(named),
                None => uses.add_loose(file, text),
            }
            for (name, line) in source.members_at(&variables) {
                let place = Place {
                    file: (*file).clone(),
                    line,
                };
                uses.members.entry(name.to_string()).or_insert(place);
            }
        }
        // One place is enough to show how a name is used.
        let mut seen = BTreeSet::new();
        uses.named
            .retain(|n| seen.insert((n.package.clone(), n.name.clone(), n.sure, n.call.clone())));
        uses
    }

    fn add_loose(&mut self, file: &str, text: &str) {
        for (line, text) in (1..).zip(text.lines()) {
            for word in EXPORTED.find_iter(text) {
                let place = || Place {
                    file: file.to_string(),
                    line,
                };
                let name = word.as_str().to_string();
                self.loose.entry(name).or_insert_with(place);
            }
        }
    }
}

/// Reads libraries. Many projects use the same ones, so each is read once.
pub(crate) struct Libraries {
    /// The Go modules of the loaded repositories.
    shared: BTreeSet<String>,
    read: Mutex<BTreeMap<PathBuf, Arc<Uses>>>,
    exported: Mutex<BTreeMap<PathBuf, Arc<BTreeSet<String>>>>,
}

/// The value for `dir`, made by `make` the first time.
fn once<T>(
    known: &Mutex<BTreeMap<PathBuf, Arc<T>>>,
    dir: &PathBuf,
    make: impl FnOnce() -> T,
) -> Arc<T> {
    let lock = || known.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(found) = lock().get(dir) {
        return found.clone();
    }
    let made = Arc::new(make());
    lock().insert(dir.clone(), made.clone());
    made
}

impl Libraries {
    pub(crate) fn new(shared: BTreeSet<String>) -> Self {
        Self {
            shared,
            read: Mutex::default(),
            exported: Mutex::default(),
        }
    }

    /// The packages in this build, other than the project's own, that use a loaded repository
    /// themselves or through others.
    pub(crate) fn between(&self, report: &str, jobs: usize) -> Vec<Between> {
        let all = packages(report);
        let is_shared = |p: &Package| self.shared.contains(&p.module);
        let mut reaches: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (path, _) in all.iter().filter(|(_, p)| is_shared(p)) {
            reaches.entry(path).or_default().insert(path);
        }
        let mut importers: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (path, package) in &all {
            for import in &package.imports {
                importers.entry(import).or_default().push(path);
            }
        }
        // Pass on what a package reaches to those that import it, until nothing is new.
        let mut open: Vec<&str> = reaches.keys().copied().collect();
        while let Some(path) = open.pop() {
            let passed = reaches.get(path).cloned().unwrap_or_default();
            for importer in importers.get(path).into_iter().flatten() {
                let known = reaches.entry(importer).or_default();
                let before = known.len();
                known.extend(&passed);
                if known.len() > before {
                    open.push(importer);
                }
            }
        }

        let names: BTreeMap<String, String> = all
            .iter()
            .filter(|(_, p)| is_shared(p))
            .map(|(path, p)| (path.clone(), p.name.clone()))
            .collect();
        let mut exported: BTreeMap<&str, Arc<BTreeSet<String>>> = BTreeMap::new();
        for (path, package) in all.iter().filter(|(_, p)| is_shared(p)) {
            let words = once(&self.exported, &package.dir, || {
                let files = package.files.iter();
                let texts = files.filter_map(|f| fs::read_to_string(package.dir.join(f)).ok());
                let words = |text: String| -> BTreeSet<String> {
                    let found = EXPORTED.find_iter(&text);
                    found.map(|word| word.as_str().to_string()).collect()
                };
                texts.flat_map(words).collect()
            });
            exported.insert(path, words);
        }

        let wanted: Vec<(&&str, &BTreeSet<&str>, &Package)> = reaches
            .iter()
            .filter_map(|(path, shared)| Some((path, shared, all.get(*path)?)))
            .filter(|(_, _, package)| !package.own)
            .collect();
        in_parallel(&wanted, jobs, |(path, shared, package)| {
            let uses = once(&self.read, &package.dir, || Uses::read(package, &names));
            // Only a name that a loaded repository has can be one that changes there.
            let known = |name: &String| {
                let mut words = shared.iter().filter_map(|path| exported.get(path));
                words.any(|words| words.contains(name))
            };
            let only_known = |names: &BTreeMap<String, Place>| {
                let names = names.iter().filter(|(name, _)| known(name));
                names.map(|(name, at)| (name.clone(), at.clone())).collect()
            };
            Between {
                library: package.module.clone(),
                version: package.version.clone(),
                package: (**path).to_string(),
                reaches: shared.iter().map(|path| (*path).to_string()).collect(),
                named: uses.named.iter().cloned().collect(),
                members: only_known(&uses.members),
                loose: only_known(&uses.loose),
                unread: uses.unread.iter().cloned().collect(),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Build {
        dir: tempfile::TempDir,
        report: String,
    }

    impl Build {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
                report: String::new(),
            }
        }

        fn add(mut self, path: &str, version: &str, code: &str, imports: &[&str]) -> Self {
            let module: String = path.split('/').take(2).collect::<Vec<_>>().join("/");
            let own = version.is_empty();
            let folder = path.split(' ').next().unwrap();
            let dir = self.dir.path().join(folder);
            fs::create_dir_all(&dir).unwrap();
            if !code.is_empty() {
                fs::write(dir.join("a.go"), code).unwrap();
            }
            let dir = dir.display();
            self.report +=
                &format!("package\t{path}\tx\t{module}\t{version}\t{own}\t{dir}\nfile\ta.go\n");
            for import in imports {
                self.report += &format!("import\t{import}\n");
            }
            self
        }

        fn between(&self) -> Vec<Between> {
            let libraries = Libraries::new(BTreeSet::from(["ex/lib".to_string()]));
            let found = libraries.between(&self.report, 2);
            assert_eq!(found, libraries.between(&self.report, 1), "the second time");
            found
        }
    }

    const LIB: &str = "package x\nfunc New() {}\nfunc small() {}\ntype Box struct { Size int }\n";

    #[test]
    fn it_finds_libraries_that_use_a_shared_one_themselves_or_through_others() {
        let near = "package x\nimport x \"ex/lib/p\"\nfunc f() { x.New(); b.Size = b.Other }";
        let far = "package x\nfunc f() { y.Make().Size = 1 }";
        let found = Build::new()
            .add("ex/app", "", "package x", &["ex/far/p", "ex/none/p"])
            .add(
                "ex/none/p",
                "v1",
                "package x\nfunc f() { b.Size = 1 }",
                &["fmt"],
            )
            .add("ex/far/p", "v2", far, &["ex/near/p"])
            .add("ex/near/p", "v3", near, &["ex/lib/p"])
            .add("ex/lib/p", "v4", LIB, &[])
            .between();
        let seen = |b: &Between| (b.library.clone(), b.version.clone(), b.package.clone());
        let expect = |l: &str, v: &str| (l.to_string(), v.to_string(), format!("{l}/p"));
        let libraries: Vec<_> = found.iter().map(seen).collect();
        // A loaded repository can sit between a project and another one, so it is listed as well.
        let expected = [("ex/far", "v2"), ("ex/lib", "v4"), ("ex/near", "v3")];
        assert_eq!(libraries, expected.map(|(l, v)| expect(l, v)));
        for library in &found {
            assert_eq!(library.reaches, ["ex/lib/p"]);
            assert_eq!(library.unread, Vec::<String>::new());
        }
        let members = |b: &Between| b.members.keys().cloned().collect::<Vec<_>>();
        assert_eq!(members(&found[0]), ["Size"]);
        assert_eq!(members(&found[2]), ["Size"], "nothing shared has `Other`");
        assert_eq!(found[0].named, []);
        let named: Vec<_> = found[2].named.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(named, ["", "New"]);
        assert_eq!(found[2].named[1].at.line, 3);
    }

    #[test]
    fn a_package_built_again_for_a_test_counts_once_with_everything_it_imports() {
        let found = Build::new()
            .add("ex/near/p", "v3", "package x", &["fmt"])
            .add(
                "ex/near/p [ex/app.test]",
                "v3",
                "package x",
                &["ex/lib/p [ex/app.test]"],
            )
            .add("ex/lib/p", "v4", LIB, &[])
            .between();
        assert_eq!(found.len(), 2);
        assert_eq!(found[1].package, "ex/near/p");
    }

    #[test]
    fn a_file_that_cannot_be_read_is_said() {
        let loose = |code: &str| {
            let found = Build::new()
                .add("ex/near/p", "v3", code, &["ex/lib/p"])
                .add("ex/lib/p", "v4", LIB, &[])
                .between();
            let lines = found[1].loose.iter();
            let lines: Vec<_> = lines.map(|(n, at)| (n.clone(), at.line)).collect();
            (found[1].unread.clone(), lines)
        };
        let new = |line| (vec![], vec![("New".to_string(), line)]);
        assert_eq!(loose(""), (vec!["a.go".to_string()], vec![]));
        assert_eq!(loose("package x\nfunc {\nNew()\nNew() Other"), new(3));
        assert_eq!(
            loose("package x\nimport . \"ex/lib/p\"\n\nvar a = New()"),
            new(4)
        );
    }

    #[test]
    fn a_name_used_twice_in_the_same_way_is_kept_once() {
        let code = "package x\nimport \"ex/lib/p\"\nfunc f() { x.New(); x.New()\nx.New(1) }";
        let found = Build::new()
            .add("ex/near/p", "v3", code, &["ex/lib/p"])
            .add("ex/lib/p", "v4", LIB, &[])
            .between();
        let named = found[1].named.iter();
        let lines: Vec<_> = named.map(|n| (n.name.as_str(), n.at.line)).collect();
        assert_eq!(lines, [("", 2), ("New", 3), ("New", 4)]);
    }
}

//! The TypeScript part of `linchpin load`: get the packages that a repository uses, and make one
//! map of all its TypeScript code.
//!
//! This happens in a copy that is thrown away afterwards. Install scripts are turned off, and the
//! repository's own code is read but not run.

use crate::ingestion::skips_folder;
use crate::load::{clear, Map, Source, Workshop};
use crate::model::digest;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const INSTALL: &str = "npm install -g @sourcegraph/scip-typescript@0.6.2";

/// Works out which project files to map, and which source files miss something they import.
const PLAN: &str = include_str!("ts_projects.mjs");

/// Each package manager by the file it writes, and how to get exactly what that file lists.
/// Yarn has two generations that share a file name.
const LOCK_FILES: &[(&str, &[&str])] = &[
    (
        "pnpm-lock.yaml",
        &[
            "pnpm",
            "install",
            "--frozen-lockfile",
            "--ignore-scripts",
            "--ignore-pnpmfile",
        ],
    ),
    ("package-lock.json", NPM_CI),
    ("npm-shrinkwrap.json", NPM_CI),
    ("yarn.lock", YARN),
    ("bun.lock", BUN),
    ("bun.lockb", BUN),
];
const NPM_CI: &[&str] = &["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"];
/// Without a lock file, packages that don't go together by their own account are common.
const NPM_INSTALL: &[&str] = &[
    "npm",
    "install",
    "--force",
    "--ignore-scripts",
    "--no-audit",
    "--no-fund",
    "--no-package-lock",
];
const YARN: &[&str] = &[
    "yarn",
    "install",
    "--frozen-lockfile",
    "--ignore-scripts",
    "--non-interactive",
];
const YARN_2: &[&str] = &["yarn", "install", "--immutable"];
const BUN: &[&str] = &["bun", "install", "--frozen-lockfile", "--ignore-scripts"];

const ENV: &[(&str, &str)] = &[
    ("CI", "1"),
    ("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0"),
    // A project may ask for another version of Node.js, but nothing of it runs here.
    ("NPM_CONFIG_ENGINE_STRICT", "false"),
    // TypeScript looks for packages in `node_modules`, which newer versions of Yarn don't make.
    ("YARN_NODE_LINKER", "node-modules"),
    ("YARN_ENABLE_SCRIPTS", "false"),
    // Node.js stops at 2 to 4 GB otherwise, which large projects need.
    ("NODE_OPTIONS", "--max-old-space-size=8192"),
];

pub(crate) struct TypeScriptTools {
    indexer: String,
    version: String,
}

/// What the script prints.
#[derive(Deserialize)]
struct Plan {
    projects: Vec<String>,
    partial: Vec<String>,
    problem: Option<String>,
    #[serde(default)]
    packages: Packages,
}

/// The packages in a repository, by name.
pub(crate) type Packages = BTreeMap<String, Package>;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Package {
    pub(crate) folder: String,
    pub(crate) version: String,
}

/// What is known about a map, kept next to it.
#[derive(Deserialize, Serialize)]
struct About {
    npm: Packages,
    partial_files: Vec<String>,
    problem: Option<String>,
}

impl TypeScriptTools {
    pub(crate) fn find(shop: &Workshop<'_>) -> Result<Self, String> {
        let chosen = shop.opts.scip_typescript.as_ref();
        let indexer = chosen.map_or("scip-typescript".into(), |p| p.to_string_lossy());
        let version = shop
            .run(&[&indexer, "--version"], None, &[])
            .map_err(|why| {
                format!(
                    "its TypeScript code has no map, because scip-typescript doesn't start: {why}. \
                     To get it: {INSTALL}"
                )
            })?;
        Ok(Self {
            indexer: indexer.into_owned(),
            version: version.trim().to_string(),
        })
    }

    pub(crate) fn make_map(
        &self,
        shop: &Workshop<'_>,
        source: &Source,
        commit: &str,
    ) -> Result<Map, String> {
        let key = digest(&json!([PLAN, source.name, commit, self.version]));
        let file = format!("maps/{key}.scip");
        let about = shop.work.join(format!("maps/{key}.about.json"));
        if let Ok(known) = fs::read(&about) {
            let known: About = serde_json::from_slice(&known).map_err(|e| e.to_string())?;
            return Ok(known.of(file));
        }
        let copy = shop.work.join("build").join(&key);
        clear(&copy)?;
        fs::create_dir_all(shop.work.join("build")).map_err(|e| e.to_string())?;
        shop.write_out(source, commit, &copy)?;
        // Several maps can be made at once, so each has its own copy of the script.
        let script = copy.with_extension("mjs");
        fs::write(&script, PLAN).map_err(|e| e.to_string())?;
        let made = self.map_copy(shop, &source.name, &script, &copy, &shop.work.join(&file));
        clear(&copy)?;
        fs::remove_file(&script).map_err(|e| e.to_string())?;
        let (found, installed) = made?;
        // Packages that couldn't be fetched may be there next time, so try again then.
        if installed {
            let json = serde_json::to_vec(&found).map_err(|e| e.to_string())?;
            let part = about.with_extension("part");
            fs::write(&part, json).map_err(|e| e.to_string())?;
            fs::rename(&part, &about).map_err(|e| e.to_string())?;
        }
        Ok(found.of(file))
    }

    /// Returns what is known about the map, and whether all packages could be fetched.
    fn map_copy(
        &self,
        shop: &Workshop<'_>,
        name: &str,
        script: &Path,
        copy: &Path,
        map: &Path,
    ) -> Result<(About, bool), String> {
        let mut failed = None;
        for (folder, argv) in installs(copy)? {
            if let Err(why) = shop.run(argv, Some(&copy.join(&folder)), ENV) {
                let place = if folder.is_empty() { "." } else { &folder };
                let why = format!("{} failed in {place}: {why}", argv[..2].join(" "));
                failed.get_or_insert(why);
            }
        }
        let (script, root) = (script.to_string_lossy(), copy.to_string_lossy());
        let plan = shop.run(&["node", &script, &self.indexer, &root, name], None, ENV)?;
        let plan: Plan = serde_json::from_str(&plan)
            .map_err(|e| format!("cannot read the list of its TypeScript projects: {e}"))?;
        let part = map.with_extension("part");
        let out = part.to_string_lossy();
        let mut argv = vec![
            &*self.indexer,
            "index",
            "--no-progress-bar",
            "--output",
            &out,
        ];
        argv.extend(plan.projects.iter().map(String::as_str));
        shop.run(&argv, Some(copy), ENV)?;
        fs::rename(&part, map).map_err(|e| e.to_string())?;
        let installed = failed.is_none();
        let problem = plan.problem.map(|missing| match failed {
            Some(why) => format!("{missing}. {why}"),
            None => missing,
        });
        let about = About {
            npm: plan.packages,
            partial_files: plan.partial,
            problem,
        };
        Ok((about, installed))
    }
}

impl About {
    fn of(self, file: String) -> Map {
        Map {
            file,
            npm: self.npm,
            partial_files: self.partial_files,
            problem: self.problem,
            ..Map::default()
        }
    }
}

fn is_source(name: &str) -> bool {
    let ends = [".ts", ".tsx", ".mts", ".cts"];
    ends.iter().any(|end| name.ends_with(end)) && !name.contains(".d.")
}

/// The files and folders in a folder that are worth reading, by name.
struct Entries {
    files: Vec<String>,
    folders: Vec<String>,
}

fn entries(dir: &Path) -> Result<Entries, String> {
    let (mut files, mut folders) = (Vec::new(), Vec::new());
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if kind.is_file() {
            files.push(name);
        } else if kind.is_dir() && !skips_folder("scip-typescript", &name) {
            folders.push(name);
        }
    }
    files.sort();
    folders.sort();
    Ok(Entries { files, folders })
}

/// If there is TypeScript code under `dir`, the name of the package at the top, or nothing if that
/// has none.
pub(crate) fn code_in(dir: &Path) -> Result<Option<String>, String> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(here) = stack.pop() {
        let Entries { files, folders } = entries(&here)?;
        if files.iter().any(|name| is_source(name)) {
            let package = fs::read(dir.join("package.json")).unwrap_or_default();
            let package: Value = serde_json::from_slice(&package).unwrap_or_default();
            return Ok(Some(package["name"].as_str().unwrap_or("").to_string()));
        }
        stack.extend(folders.iter().map(|name| here.join(name)));
    }
    Ok(None)
}

/// Where to install packages, and how: each folder with a lock file, and each outermost package
/// that has none. Folders without TypeScript code are left out.
fn installs(dir: &Path) -> Result<Vec<(String, &'static [&'static str])>, String> {
    let mut found = Vec::new();
    look_for_installs(dir, "", false, &mut found)?;
    found.sort();
    Ok(found)
}

/// Returns whether there is TypeScript code here or further down.
fn look_for_installs(
    dir: &Path,
    folder: &str,
    covered: bool,
    found: &mut Vec<(String, &'static [&'static str])>,
) -> Result<bool, String> {
    let here = dir.join(folder);
    let Entries { files, folders } = entries(&here)?;
    let has = |name: &str| files.iter().any(|file| file == name);
    let argv = match LOCK_FILES.iter().find(|(name, _)| has(name)) {
        _ if !has("package.json") => None,
        Some((name, _)) if *name == "yarn.lock" && is_yarn_2(&here.join(name)) => Some(YARN_2),
        Some((_, argv)) => Some(*argv),
        None if covered => None,
        None => Some(NPM_INSTALL),
    };
    let mut code = files.iter().any(|name| is_source(name));
    for name in folders {
        let below = PathBuf::from(folder).join(name);
        let covered = covered || argv.is_some();
        code |= look_for_installs(dir, &below.to_string_lossy(), covered, found)?;
    }
    if let Some(argv) = argv.filter(|_| code) {
        found.push((folder.to_string(), argv));
    }
    Ok(code)
}

fn is_yarn_2(lock: &Path) -> bool {
    fs::read_to_string(lock).is_ok_and(|text| text.contains("__metadata:"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (file, text) in files {
            let path = dir.path().join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        dir
    }

    #[test]
    fn packages_are_installed_the_way_the_repository_does_it() {
        for (lock, text, argv) in [
            ("pnpm-lock.yaml", "", "pnpm install --frozen-lockfile"),
            ("package-lock.json", "", "npm ci"),
            ("npm-shrinkwrap.json", "", "npm ci"),
            ("yarn.lock", "# v1", "yarn install --frozen-lockfile"),
            (
                "yarn.lock",
                "__metadata:\n  version: 8",
                "yarn install --immutable",
            ),
            ("bun.lock", "", "bun install"),
            ("bun.lockb", "", "bun install"),
            ("other.lock", "", "npm install"),
        ] {
            let dir = folder(&[(lock, text), ("package.json", "{}"), ("a.ts", "")]);
            let found = installs(dir.path()).unwrap();
            assert_eq!(found.len(), 1, "{lock}");
            assert_eq!(found[0].0, "");
            assert!(found[0].1.join(" ").starts_with(argv), "{lock} {found:?}");
        }
    }

    #[test]
    fn a_folder_has_its_own_packages_if_nothing_above_covers_it() {
        let dir = folder(&[
            ("a.ts", ""),
            ("docs/package.json", "{}"),
            ("docs/index.js", ""),
            ("lock/pnpm-lock.yaml", ""),
            ("lock/a.ts", ""),
            ("one/inner/package.json", "{}"),
            ("one/inner/x.ts", ""),
            ("one/own/package.json", "{}"),
            ("one/own/yarn.lock", ""),
            ("one/own/x.mts", ""),
            ("one/package.json", "{}"),
            ("two/node_modules/z/package.json", "{}"),
            ("two/node_modules/z/a.ts", ""),
            ("two/package.json", "{}"),
            ("two/src/deep/x.tsx", ""),
        ]);
        let found = installs(dir.path()).unwrap();
        let expected = [
            ("one", NPM_INSTALL),
            ("one/own", YARN),
            ("two", NPM_INSTALL),
        ];
        assert_eq!(found, expected.map(|(f, argv)| (f.to_string(), argv)));
    }

    #[test]
    fn declarations_and_javascript_are_not_typescript_code() {
        let package = ("package.json", r#"{"name": "ui"}"#);
        for (file, is_code) in [
            ("a.ts", true),
            ("src/a.tsx", true),
            ("a.mts", true),
            ("a.cts", true),
            ("a.d.ts", false),
            ("a.d.mts", false),
            ("a.js", false),
            ("node_modules/x/a.ts", false),
            ("dist/a.ts", false),
        ] {
            let found = code_in(folder(&[package, (file, "")]).path()).unwrap();
            assert_eq!(found, is_code.then(|| "ui".to_string()), "{file}");
        }
        let nameless = code_in(folder(&[("a.ts", "")]).path()).unwrap();
        assert_eq!(nameless.as_deref(), Some(""));
    }
}

//! `linchpin load`: fetch repositories, make a map of each, find out which version of each other
//! they use, and publish it all as one view.
//!
//! Everything it fetches and makes stays in one work folder, so a second run only does what
//! changed. Git, Go and `scip-go` do the work, each started without a shell. TypeScript code is
//! mapped in [`crate::typescript`].

use crate::auth::AuthorizedScope;
use crate::between::{versions, Libraries, PACKAGES};
use crate::checks::{redact_text, run_isolated_command_raw};
use crate::engine::scoped_view;
use crate::ingestion::{ingest, read_go_module_path, skips_folder};
use crate::model::{digest, relative, sha256_hex, LinchpinError, Result};
use crate::npm_links::{self, Used};
use crate::parallel::{cores, in_parallel};
use crate::repos::{RepoName, LOCAL_HOST};
use crate::scip::{
    correct_go_map, link_to_sources, names_its_own_source, package_versions, SourceNames,
};
use crate::store::Store;
use crate::typescript::{self, Packages, TypeScriptTools};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, OnceLock};

const INSTALL_SCIP_GO: &str = "go install github.com/scip-code/scip-go/cmd/scip-go@v0.2.10";

/// Settings that Git, Go and Node.js need to reach private servers. None of them is printed or stored.
const NETWORK_ENV: &[&str] = &[
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "GIT_SSL_CAINFO",
    "GIT_SSH_COMMAND",
    "GIT_CONFIG_GLOBAL",
    "SSH_AUTH_SOCK",
    "NETRC",
    "GOFLAGS",
    "GOPROXY",
    "GOPRIVATE",
    "GONOPROXY",
    "GONOSUMDB",
    "GOSUMDB",
    "GOAUTH",
    "GOINSECURE",
    "NODE_EXTRA_CA_CERTS",
    "NPM_CONFIG_REGISTRY",
    "NPM_CONFIG_USERCONFIG",
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
];

/// Git must fail rather than wait for someone to type a password.
const NEVER_ASK: &[(&str, &str)] = &[
    ("GIT_TERMINAL_PROMPT", "0"),
    ("SSH_ASKPASS", "false"),
    ("SSH_ASKPASS_REQUIRE", "force"),
];

#[expect(
    clippy::expect_used,
    reason = "compile-time constant regex literal verified by tests"
)]
static GO_COMMIT_VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^v\d+\.\d+\.\d+-(?:.*[.-])?\d{14}-([0-9a-f]{12})$").expect("valid static regex")
});

/// Increase this when maps are made in another way, so that old ones are not used again.
const MAP_FORMAT: u32 = 2;

/// Makes `go list` print one line for each package that has a problem: its folder, its name, the
/// package it was built to test, if any, then why. If the problem is with the package itself, a
/// line follows for each pattern of files it embeds.
pub(crate) const PROBLEMS: &str = concat!(
    r#"{{if or .Error .DepsErrors}}problem{{"\t"}}{{.Dir}}{{"\t"}}{{.ImportPath}}{{"\t"}}{{.ForTest}}"#,
    r#"{{with .Error}}{{"\t"}}{{printf "%q" .Err}}{{end}}"#,
    r#"{{range .DepsErrors}}{{"\t"}}{{printf "%q" .Err}}{{end}}{{end}}"#,
    r#"{{if .Error}}"#,
    r#"{{range .EmbedPatterns}}{{"\nembed\t"}}{{$.Dir}}{{"\t"}}{{printf "%q" .}}{{end}}"#,
    r#"{{range .TestEmbedPatterns}}{{"\nembed\t"}}{{$.Dir}}{{"\t"}}{{printf "%q" .}}{{end}}"#,
    r#"{{range .XTestEmbedPatterns}}{{"\nembed\t"}}{{$.Dir}}{{"\t"}}{{printf "%q" .}}{{end}}"#,
    r#"{{end}}"#,
);

pub struct LoadOptions {
    /// The name to ask questions with. It moves to the new view once everything is loaded.
    pub name: String,
    pub repos: Vec<String>,
    pub work_dir: PathBuf,
    pub jobs: usize,
    pub timeout_secs: u64,
    /// Where `scip-go` is. Without it, look where the shell and `go install` would put it.
    pub scip_go: Option<PathBuf>,
    /// Where `scip-typescript` is. Without it, look where the shell would.
    pub scip_typescript: Option<PathBuf>,
}

fn usage(why: impl Into<String>) -> LinchpinError {
    LinchpinError::Usage(why.into())
}

/// A repository as the user named it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Source {
    /// The name that answers show.
    pub(crate) name: String,
    pub(crate) repo: RepoName,
    pub(crate) url: String,
    /// A branch, tag or commit. Without one, the repository's default branch.
    pub(crate) reference: Option<String>,
}

impl Source {
    /// Read `github.com/acme/api`, a Git address, or a local folder that starts with `.` or `/`.
    /// `#` and a branch, tag or commit can follow.
    fn parse(spec: &str) -> Result<Self> {
        let (place, reference) = match spec.rsplit_once('#') {
            Some((place, reference)) => (place, Some(reference)),
            None => (spec, None),
        };
        if reference.is_some_and(|r| r.is_empty() || r.starts_with('-') || r.contains(':')) {
            return Err(usage(format!("not a branch, tag or commit: {spec:?}")));
        }
        let (name, url) = if place.starts_with(['.', '/']) {
            local_folder(Path::new(place))?
        } else if place.contains("://") {
            address(place)?
        } else if let Some((user_host, path)) = place.split_once(':') {
            let host = user_host.rsplit('@').next().unwrap_or_default();
            (RepoName::new(host, repo_path(path))?, place.to_string())
        } else {
            let hosted = place.split_once('/').filter(|(h, _)| h.contains('.'));
            let (host, path) = hosted.ok_or_else(|| {
                usage(format!(
                    "{place:?} needs a host, such as github.com/{place}. A local folder starts with ./"
                ))
            })?;
            let name = RepoName::new(host, repo_path(path))?;
            let url = format!("https://{host}/{}", path.trim_matches('/'));
            (name, url)
        };
        if url.starts_with('-') {
            return Err(usage(format!("not a repository: {spec:?}")));
        }
        Ok(Self {
            name: name.to_string(),
            repo: name,
            url,
            reference: reference.map(String::from),
        })
    }

    /// The folder name for this repository's files.
    fn id(&self) -> String {
        sha256_hex(self.url.as_bytes())[..16].to_string()
    }
}

fn repo_path(path: &str) -> &str {
    let path = path.trim_matches('/');
    path.strip_suffix(".git").unwrap_or(path)
}

fn local_folder(folder: &Path) -> Result<(RepoName, String)> {
    let full = folder
        .canonicalize()
        .map_err(|e| usage(format!("cannot open {}: {e}", folder.display())))?;
    let parts: Vec<&str> = full.iter().filter_map(|p| p.to_str()).collect();
    let path = match parts.as_slice() {
        [.., parent, name] if *parent != "/" => format!("{parent}/{name}"),
        _ => return Err(usage(format!("cannot name {}", full.display()))),
    };
    Ok((
        RepoName::new(LOCAL_HOST, &path)?,
        full.to_string_lossy().into_owned(),
    ))
}

fn address(place: &str) -> Result<(RepoName, String)> {
    // Never repeat the address in an error, because it may hold a password.
    let url = url::Url::parse(place).map_err(|e| usage(format!("not a Git address: {e}")))?;
    let known = matches!(url.scheme(), "https" | "ssh");
    if !known {
        return Err(usage("use an https:// or ssh:// address"));
    }
    if url.password().is_some() || (url.scheme() == "https" && !url.username().is_empty()) {
        return Err(usage(
            "leave the password or token out of the address. Git can keep it in a credential helper",
        ));
    }
    let host = url.host_str().unwrap_or_default();
    let host = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    Ok((
        RepoName::new(&host, repo_path(url.path()))?,
        url.to_string(),
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Language {
    Go,
    TypeScript,
}

/// What one map covers at one commit of a repository: a Go module, or all of its TypeScript code.
#[derive(Debug, Clone)]
pub(crate) struct Module {
    pub(crate) language: Language,
    /// The folder in the repository. Empty at the top.
    pub(crate) folder: String,
    /// The name in its `go.mod` or `package.json`.
    pub(crate) path: String,
    /// The map, relative to the work folder, or why there is none.
    pub(crate) map: std::result::Result<Map, String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Map {
    /// The file, relative to the work folder.
    pub(crate) file: String,
    /// A file that says what the module is built from, relative to the work folder. None if Go
    /// couldn't tell.
    pub(crate) packages: Option<String>,
    /// The npm packages it holds.
    pub(crate) npm: Packages,
    /// Files that the map covers only in part, from the top of the repository.
    pub(crate) partial_files: Vec<String>,
    /// The first reason for that.
    pub(crate) problem: Option<String>,
}

impl Module {
    fn target(&self) -> String {
        match (self.language, self.folder.as_str()) {
            (Language::TypeScript, _) => "ts".to_string(),
            (Language::Go, "") => "go".to_string(),
            (Language::Go, folder) => format!("go/{folder}"),
        }
    }

    fn indexer(&self) -> &'static str {
        match self.language {
            Language::Go => "scip-go",
            Language::TypeScript => "scip-typescript",
        }
    }
}

/// One commit of a repository, checked out and mapped.
#[derive(Debug, Clone)]
pub(crate) struct Snapshot {
    pub(crate) source: usize,
    pub(crate) commit: String,
    pub(crate) modules: Vec<Module>,
    /// Why its TypeScript code has no map. None if it has one, or if there is no such code.
    pub(crate) no_typescript: Option<String>,
}

impl Snapshot {
    /// Whether some of it can only be searched as text.
    fn text_only(&self) -> bool {
        self.modules.is_empty() || self.no_typescript.is_some()
    }
}

/// Runs the tools, all inside the work folder.
pub(crate) struct Workshop<'a> {
    pub(crate) opts: &'a LoadOptions,
    pub(crate) work: PathBuf,
    /// Or why they don't start. Only a repository with Go code needs them.
    go: std::result::Result<GoTools, String>,
    /// The same for TypeScript code. Nobody looks for them until there is some.
    typescript: OnceLock<std::result::Result<TypeScriptTools, String>>,
}

struct GoTools {
    scip_go: String,
    /// What `scip-go` and `go` say their versions are. A map made by another version is not reused.
    versions: String,
}

impl<'a> Workshop<'a> {
    /// A work folder with everything the tools need to start.
    pub(crate) fn open(opts: &'a LoadOptions, work: PathBuf) -> Result<Self> {
        for folder in ["git", "src", "maps"] {
            fs::create_dir_all(work.join(folder))?;
        }
        let mut shop = Self {
            opts,
            work,
            go: Err(String::new()),
            typescript: OnceLock::new(),
        };
        shop.run(&["git", "--version"], None, &[])
            .map_err(|why| usage(format!("cannot run git: {why}")))?;
        shop.go = shop.find_go_tools();
        Ok(shop)
    }

    fn find_go_tools(&self) -> std::result::Result<GoTools, String> {
        let missing = |tool: &str, why: String| {
            format!(
                "cannot run {tool}: {why}. Go code needs go and scip-go. \
                 To get scip-go: {INSTALL_SCIP_GO}"
            )
        };
        let go = self
            .run(&["go", "version"], None, &[])
            .map_err(|why| missing("go", why))?;
        let mut places = Vec::new();
        if let Some(chosen) = &self.opts.scip_go {
            places.push(chosen.to_string_lossy().into_owned());
        } else {
            places.push("scip-go".to_string());
            // `go install` puts it here, and many shells don't look there.
            if let Ok(home) = self.run(&["go", "env", "GOPATH"], None, &[]) {
                let first = home.trim().split(':').next().unwrap_or_default();
                places.push(format!("{first}/bin/scip-go"));
            }
        }
        let mut why = String::new();
        for place in places {
            match self.run(&[&place, "--version"], None, &[]) {
                Ok(version) => {
                    return Ok(GoTools {
                        versions: format!("{}\n{}", version.trim(), go.trim()),
                        scip_go: place,
                    });
                }
                Err(e) if why.is_empty() => why = e,
                Err(_) => {}
            }
        }
        Err(missing("scip-go", why))
    }

    /// Run a program. What it printed is returned as it is, and can hold something secret. An error
    /// holds the end of it, without that.
    pub(crate) fn run(
        &self,
        argv: &[&str],
        cwd: Option<&Path>,
        set: &[(&str, &str)],
    ) -> std::result::Result<String, String> {
        let argv: Vec<String> = argv.iter().map(|a| (*a).to_string()).collect();
        let set: Vec<(&str, &str)> = NEVER_ASK.iter().chain(set).copied().collect();
        let done = run_isolated_command_raw(&argv, cwd, self.opts.timeout_secs, NETWORK_ENV, &set)
            .map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&done.output).into_owned();
        match (done.status.as_str(), done.truncated) {
            ("pass", false) => Ok(text),
            ("timeout", _) => Err(format!("stopped after {} seconds", self.opts.timeout_secs)),
            ("pass", true) => Err("it printed too much to read".to_string()),
            _ => Err(reason(&text)),
        }
    }

    pub(crate) fn git(&self, repo: &Path, args: &[&str]) -> std::result::Result<String, String> {
        let dir = format!("--git-dir={}", repo.display());
        let mut argv = vec!["git", "-c", "core.hooksPath=/dev/null", dir.as_str()];
        argv.extend(args);
        self.run(&argv, None, &[])
    }

    /// Where the files of one commit are.
    pub(crate) fn source_dir(&self, source: &Source, commit: &str) -> PathBuf {
        self.work.join("src").join(source.id()).join(commit)
    }

    pub(crate) fn mirror(&self, source: &Source) -> PathBuf {
        self.work.join("git").join(source.id())
    }

    /// Bring the copy of a repository up to date, and return the commit to load.
    fn fetch(&self, source: &Source) -> std::result::Result<String, String> {
        let mirror = self.mirror(source);
        if mirror.exists() {
            let refs = ["+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"];
            self.git(
                &mirror,
                &[
                    "fetch",
                    "--quiet",
                    "--prune",
                    "--force",
                    "--update-shallow",
                    "origin",
                    refs[0],
                    refs[1],
                ],
            )?;
            // The default branch may have another name by now.
            let head = self.git(&mirror, &["ls-remote", "--symref", "origin", "HEAD"])?;
            let branch = head.lines().find_map(|l| {
                let name = l.strip_prefix("ref: ")?.split_whitespace().next()?;
                name.starts_with("refs/heads/").then(|| name.to_string())
            });
            if let Some(branch) = branch {
                self.git(&mirror, &["symbolic-ref", "HEAD", &branch])?;
            }
        } else {
            // Rename it once it is whole, so that a stopped run leaves no half copy.
            let part = mirror.with_extension("part");
            clear(&part)?;
            let to = part.to_string_lossy();
            let hooks = "core.hooksPath=/dev/null";
            let mut clone = vec!["git", "-c", hooks, "clone", "--quiet", "--bare"];
            // Old file contents are fetched only when needed. Not from a folder: there Git ignores
            // this, and if history is missing too, it calls itself without end to find it.
            if !source.url.starts_with('/') {
                clone.push("--filter=blob:none");
            }
            clone.extend(["--", source.url.as_str(), &to]);
            self.run(&clone, None, &[])?;
            fs::rename(&part, &mirror).map_err(|e| e.to_string())?;
        }
        let found = match &source.reference {
            None => self.commit(&mirror, "HEAD"),
            Some(r) => [
                format!("refs/heads/{r}"),
                format!("refs/tags/{r}"),
                r.clone(),
            ]
            .iter()
            .find_map(|name| self.commit(&mirror, name)),
        };
        found.ok_or_else(|| match &source.reference {
            Some(r) => format!("no branch, tag or commit named {r}"),
            None => "it has no commits".to_string(),
        })
    }

    pub(crate) fn commit(&self, mirror: &Path, name: &str) -> Option<String> {
        let name = format!("{name}^{{commit}}");
        let args = [
            "rev-parse",
            "--quiet",
            "--verify",
            "--end-of-options",
            &name,
        ];
        let out = self.git(mirror, &args).ok()?;
        let commit = out.lines().next()?.trim();
        crate::model::validate_sha(commit, true).ok()?;
        Some(commit.to_string())
    }

    /// The commit that `version` of a Go module was released from.
    fn release(&self, source: &Source, module: &Module, version: &str) -> Option<String> {
        let mirror = self.mirror(source);
        let version = version.strip_suffix("+incompatible").unwrap_or(version);
        if let Some(found) = GO_COMMIT_VERSION.captures(version) {
            return self.commit(&mirror, &found[1]);
        }
        if !version.starts_with('v') {
            return None;
        }
        self.commit(&mirror, &format!("refs/tags/{}", go_tag(module, version)))
    }

    /// Write out the files of one commit, and return the folder.
    fn check_out(&self, source: &Source, commit: &str) -> std::result::Result<PathBuf, String> {
        let dir = self.source_dir(source, commit);
        if !dir.exists() {
            self.write_out(source, commit, &dir)?;
        }
        Ok(dir)
    }

    /// Write out the files of one commit to a folder that isn't there yet.
    pub(crate) fn write_out(
        &self,
        source: &Source,
        commit: &str,
        dir: &Path,
    ) -> std::result::Result<(), String> {
        let part = dir.with_extension("part");
        clear(&part)?;
        fs::create_dir_all(&part).map_err(|e| e.to_string())?;
        // Two commits of one repository are written out at the same time, so each needs its own
        // index. `git worktree add` shares files between them, and then one of the two can fail.
        let index = part.join(".git");
        let git_dir = format!("--git-dir={}", self.mirror(source).display());
        let to = format!("--work-tree={}", part.display());
        let hooks = "core.hooksPath=/dev/null";
        let git = ["git", "-c", hooks, git_dir.as_str(), to.as_str()];
        let read_tree = ["read-tree", "-u", "--reset", commit];
        let own_index = [("GIT_INDEX_FILE", &*index.to_string_lossy())];
        self.run(&[&git[..], &read_tree[..]].concat(), None, &own_index)?;
        // Now the folder holds plain files, and Go does not look for Git.
        fs::remove_file(&index).map_err(|e| e.to_string())?;
        fs::rename(&part, dir).map_err(|e| e.to_string())
    }

    /// Check out one commit and map its code, or only the modules that `wanted` accepts.
    pub(crate) fn snapshot(
        &self,
        index: usize,
        source: &Source,
        commit: &str,
        wanted: impl Fn(Language, &str) -> bool,
    ) -> std::result::Result<Snapshot, String> {
        let dir = self.check_out(source, commit)?;
        let mut modules = Vec::new();
        for (folder, path) in go_modules(&dir).map_err(|e| e.to_string())? {
            if wanted(Language::Go, &path) {
                let map = if dir.join(&folder).join("go.mod").is_file() {
                    let tools = self.go.as_ref().map_err(String::clone)?;
                    self.make_map(tools, source, commit, &dir, &folder)
                } else {
                    Err("this Go code has no go.mod".to_string())
                };
                modules.push(Module {
                    language: Language::Go,
                    folder,
                    path,
                    map,
                });
            }
        }
        let mut no_typescript = None;
        if let Some(path) = typescript::code_in(&dir)?.filter(|p| wanted(Language::TypeScript, p)) {
            let tools = self.typescript.get_or_init(|| TypeScriptTools::find(self));
            match tools {
                Ok(tools) => modules.push(Module {
                    language: Language::TypeScript,
                    folder: String::new(),
                    path: if path.is_empty() {
                        source.name.clone()
                    } else {
                        path
                    },
                    map: tools.make_map(self, source, commit),
                }),
                Err(why) => no_typescript = Some(why.clone()),
            }
        }
        Ok(Snapshot {
            source: index,
            commit: commit.to_string(),
            modules,
            no_typescript,
        })
    }

    /// Map one module. `scip-go` leaves out the names it can't work out and doesn't say so, so ask
    /// Go which packages have a problem.
    fn make_map(
        &self,
        tools: &GoTools,
        source: &Source,
        commit: &str,
        dir: &Path,
        folder: &str,
    ) -> std::result::Result<Map, String> {
        let key = digest(&json!([
            MAP_FORMAT,
            source.name,
            commit,
            folder,
            tools.versions
        ]));
        let module_dir = dir.join(folder);
        let whole = format!("maps/{key}.scip");
        if self.work.join(&whole).exists() {
            return Ok(Map {
                packages: self.list_packages(&whole, dir, folder),
                file: whole,
                ..Map::default()
            });
        }
        let check = [
            "go", "list", "-e", "-test", "-export", "-f", PROBLEMS, "./...",
        ];
        // Without this, Go would also use a `go.work` in a folder above the work folder.
        let workspace = workspace(dir, folder);
        let go_work = workspace.as_ref().map(|file| file.to_string_lossy());
        let mut env = vec![("GOWORK", go_work.as_deref().unwrap_or("off"))];
        let mut report = self.run(&check, Some(&module_dir), &env)?;
        let overlay = self.stand_in(&missing_embeds(&report, dir), &key)?;
        if let Some((_, flags)) = &overlay {
            env.push(("GOFLAGS", flags));
            match self.run(&check, Some(&module_dir), &env) {
                Ok(better) => report = better,
                Err(_) => drop(env.pop()),
            }
        }
        let (partial_files, problem) = partial_files(&report, dir)?;
        // A missing library may be there next time. Use a map with holes again only while Go
        // reports the same problems.
        let file = if problem.is_none() {
            whole
        } else {
            let problems = report.lines().filter(|l| l.starts_with("problem\t"));
            let problems = digest(&json!(problems.collect::<Vec<_>>()));
            format!("maps/{key}.{}.scip", &problems[..12])
        };
        let map = self.work.join(&file);
        if !map.exists() {
            let part = map.with_extension("part");
            let out = part.to_string_lossy();
            let argv = [
                &*tools.scip_go,
                "index",
                "--quiet",
                "--module-version",
                &commit[..12],
                "--repository-remote",
                &source.name,
                "--output",
                &*out,
            ];
            self.run(&argv, Some(&module_dir), &env)?;
            if !part.is_file() {
                return Err("scip-go made no map".to_string());
            }
            let version = workspace.as_ref().map(|_| &commit[..12]);
            correct_go_map(&part, version).map_err(|e| e.to_string())?;
            fs::rename(&part, &map).map_err(|e| e.to_string())?;
        }
        if let Some((file, _)) = overlay {
            fs::remove_file(file).map_err(|e| e.to_string())?;
        }
        Ok(Map {
            npm: Packages::new(),
            packages: self.list_packages(&file, dir, folder),
            file,
            partial_files,
            problem,
        })
    }

    /// Write down which packages a module is built from, next to its map.
    fn list_packages(&self, map: &str, dir: &Path, folder: &str) -> Option<String> {
        let file = format!("{map}.packages");
        let path = self.work.join(&file);
        if !path.exists() {
            let list = [
                "go", "list", "-e", "-deps", "-test", "-f", PACKAGES, "./...",
            ];
            let workspace = workspace(dir, folder);
            let go_work = workspace.as_ref().map(|file| file.to_string_lossy());
            let env = [("GOWORK", go_work.as_deref().unwrap_or("off"))];
            let report = self.run(&list, Some(&dir.join(folder)), &env).ok()?;
            let part = path.with_extension("part");
            fs::write(&part, report).ok()?;
            fs::rename(&part, &path).ok()?;
        }
        Some(file)
    }

    /// Makes Go act as if there were an empty file at each of these paths. Returns the list that
    /// Go reads, and the setting that points to it. Nothing is written to the paths themselves.
    pub(crate) fn stand_in(
        &self,
        paths: &BTreeSet<PathBuf>,
        key: &str,
    ) -> std::result::Result<Option<(PathBuf, String)>, String> {
        if paths.is_empty() {
            return Ok(None);
        }
        let empty = self.work.join("maps/empty");
        let list = self.work.join(format!("maps/{key}.overlay.json"));
        let replace: BTreeMap<_, _> = paths.iter().map(|path| (path, &empty)).collect();
        fs::write(&empty, "").map_err(|e| e.to_string())?;
        fs::write(&list, json!({"Replace": replace}).to_string()).map_err(|e| e.to_string())?;
        let flags = self.run(&["go", "env", "GOFLAGS"], None, &[])?;
        // Go splits this setting at spaces, except between quotes.
        let flags = format!("{} '-overlay={}'", flags.trim(), list.display());
        Ok(Some((list, flags)))
    }
}

/// Files that a package embeds and that are not there, often because a build step makes them, such
/// as the pages of a web app. Go refuses the package and every package that uses it. What is in
/// the files makes no difference to a map.
pub(crate) fn missing_embeds(report: &str, dir: &Path) -> BTreeSet<PathBuf> {
    let mut missing = BTreeSet::new();
    for line in report.lines() {
        let fields = line
            .strip_prefix("embed\t")
            .and_then(|l| l.split_once('\t'));
        let Some((folder, pattern)) = fields else {
            continue;
        };
        // Go quotes the pattern, and JSON reads the same quotes.
        let pattern: String = serde_json::from_str(pattern).unwrap_or_default();
        let name = pattern.strip_prefix("all:").unwrap_or(&pattern);
        // Any name that fits the pattern will do. A new Go file would change the package.
        let name = name.replace(['*', '?'], "x");
        if name.is_empty() || name.contains(['[', '\\']) || name.ends_with(".go") {
            continue;
        }
        let path = Path::new(folder).join(name);
        if !path.starts_with(dir) || path.is_file() {
            continue;
        }
        // A folder can be there and hold nothing that Go would embed.
        missing.insert(if path.is_dir() { path.join("x") } else { path });
    }
    let inside = |path: &PathBuf| missing.iter().any(|m| m != path && m.starts_with(path));
    let folders: Vec<PathBuf> = missing.iter().filter(|p| inside(p)).cloned().collect();
    for folder in folders {
        missing.remove(&folder);
    }
    missing
}

/// Why a program failed, from what it printed.
fn reason(text: &str) -> String {
    if text.contains("could not read Username") {
        return "it doesn't exist, or Git has no sign-in for this server. Try `git clone` by hand"
            .to_string();
    }
    let text = redact_text(text.as_bytes());
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let last = lines.iter().rev().filter(|l| !l.is_empty()).take(3);
    let mut last: Vec<&str> = last.copied().collect();
    last.reverse();
    last.join(" / ").chars().take(600).collect()
}

pub(crate) fn clear(dir: &Path) -> std::result::Result<(), String> {
    if dir.exists() {
        fs::remove_dir_all(dir).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The Go files that may have holes in their map, and the first reason given. Go builds a package
/// once by itself and once more with its tests. If only the second fails, the map has all that
/// the package's other files use.
fn partial_files(
    report: &str,
    dir: &Path,
) -> std::result::Result<(Vec<String>, Option<String>), String> {
    let mut files = BTreeSet::new();
    let mut problem = None;
    for line in report.lines() {
        let mut fields = line.split('\t');
        if fields.next() != Some("problem") {
            continue;
        }
        let folder = fields.next().unwrap_or_default();
        let name = fields.next().unwrap_or_default();
        let tested = fields.next().unwrap_or_default();
        // The program that Go writes to run the tests has the package's name and this ending.
        let runs_tests = name.ends_with(".test") && !folder.ends_with(".test");
        let only_tests = !tested.is_empty() || runs_tests;
        let why = fields.next().unwrap_or_default();
        // Go quotes the reason, and JSON reads the same quotes.
        let why = serde_json::from_str(why).unwrap_or_else(|_| why.to_string());
        let why = why.replace(['\n', '\t'], " ").trim().to_string();
        let why = if redact_text(why.as_bytes()) == why {
            why
        } else {
            "Go reports a problem. The message may hold something secret, so it isn't shown here. \
             `go vet ./...` prints it"
                .to_string()
        };
        let Ok(rel) = Path::new(folder).strip_prefix(dir) else {
            // The problem isn't with one package but with the module.
            return Err(why);
        };
        for entry in fs::read_dir(folder).map_err(|e| e.to_string())? {
            let name = entry.map_err(|e| e.to_string())?.file_name();
            let file = rel.join(name).to_string_lossy().into_owned();
            if file.ends_with(if only_tests { "_test.go" } else { ".go" }) {
                files.insert(file);
            }
        }
        problem.get_or_insert(why);
    }
    Ok((files.into_iter().collect(), problem))
}

/// The Git tag of a Go release. A module in a folder has the folder in its tags, except for a
/// last folder that only repeats the major version.
fn go_tag(module: &Module, version: &str) -> String {
    let major = module.path.rsplit('/').next().unwrap_or_default();
    let folder = match module.folder.strip_suffix(major) {
        Some(rest) if major.starts_with('v') && (rest.is_empty() || rest.ends_with('/')) => {
            let number = &major[1..];
            if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) {
                rest.trim_end_matches('/')
            } else {
                &module.folder
            }
        }
        _ => &module.folder,
    };
    if folder.is_empty() {
        version.to_string()
    } else {
        format!("{folder}/{version}")
    }
}

/// Every Go module under `dir` that has Go code: its folder, and its name.
pub(crate) fn go_modules(dir: &Path) -> Result<Vec<(String, String)>> {
    let mut modules: BTreeMap<String, String> = BTreeMap::new();
    let mut with_code = BTreeSet::new();
    let mut stack = vec![(String::new(), None::<String>)];
    while let Some((folder, mut owner)) = stack.pop() {
        let here = dir.join(&folder);
        if here.join("go.mod").is_file() {
            let name = read_go_module_path(&here).unwrap_or_default();
            modules.insert(folder.clone(), name);
            owner = Some(folder.clone());
        }
        for entry in fs::read_dir(&here)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let kind = entry.file_type()?;
            if kind.is_file() && name.ends_with(".go") {
                // Code outside every module belongs to one at the top that isn't there.
                with_code.insert(owner.clone().unwrap_or_default());
            } else if kind.is_dir() && !skips_folder("scip-go", &name) {
                let rel = match folder.as_str() {
                    "" => name,
                    _ => format!("{folder}/{name}"),
                };
                relative(&rel)?;
                stack.push((rel, owner.clone()));
            }
        }
    }
    Ok(with_code
        .into_iter()
        .map(|folder| {
            let name = modules.get(&folder).cloned().unwrap_or_default();
            (folder, name)
        })
        .collect())
}

/// The first word after each `verb` in a `go.mod` or `go.work`, on one line or in a block.
fn directives(text: &str, verb: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut in_block = false;
    for line in text.lines() {
        let line = line.split("//").next().unwrap_or_default().trim();
        let rest = match line.strip_prefix(verb) {
            Some(rest) if rest.trim_start().starts_with('(') => {
                in_block = true;
                continue;
            }
            Some(rest) if rest.starts_with([' ', '\t']) => rest,
            _ if line == ")" => {
                in_block = false;
                continue;
            }
            _ if in_block => line,
            _ => continue,
        };
        if let Some(word) = rest.split_whitespace().next() {
            found.insert(word.trim_matches('"').to_string());
        }
    }
    found
}

/// The `go.work` that a module is built with: the nearest one above it in the repository, if that
/// one lists it.
fn workspace(dir: &Path, folder: &str) -> Option<PathBuf> {
    let module = dir.join(folder);
    let above = module.ancestors().take_while(|a| a.starts_with(dir));
    let home = above.into_iter().find(|a| a.join("go.work").is_file())?;
    let file = home.join("go.work");
    let used = directives(&fs::read_to_string(&file).ok()?, "use");
    // Joining the parts again drops `./` and a slash at the end.
    let lists = |used: &String| home.join(used).components().eq(module.components());
    used.iter().any(lists).then_some(file)
}

fn parse_sources(specs: &[String]) -> Result<Vec<Source>> {
    let mut sources = Vec::new();
    let mut names = BTreeSet::new();
    for spec in specs {
        let source = Source::parse(spec)?;
        if !names.insert(source.name.clone()) {
            return Err(usage(format!("{} is listed twice", source.name)));
        }
        sources.push(source);
    }
    if sources.is_empty() {
        return Err(usage("name at least one repository"));
    }
    Ok(sources)
}

/// Which Go module of which repository has each name. A name that two of them claim leads nowhere.
fn providers(snapshots: &[Snapshot]) -> BTreeMap<String, Option<(usize, Module)>> {
    let mut found: BTreeMap<String, Option<(usize, Module)>> = BTreeMap::new();
    for snapshot in snapshots {
        let go = snapshot
            .modules
            .iter()
            .filter(|m| m.language == Language::Go);
        for module in go.filter(|m| !m.path.is_empty()) {
            found
                .entry(module.path.clone())
                .and_modify(|other| *other = None)
                .or_insert_with(|| Some((snapshot.source, module.clone())));
        }
    }
    found
}

pub(crate) fn row(
    work: &Path,
    source: &Source,
    snapshot: &Snapshot,
    module: &Module,
) -> Result<Value> {
    let mut row = json!({
        "host": source.repo.host(),
        "repo": source.repo.path(),
        "commit": snapshot.commit,
        "target": module.target(),
    });
    if !module.folder.is_empty() {
        row["root"] = json!(module.folder);
    }
    match &module.map {
        Ok(map) => {
            row["status"] = json!("indexed");
            row["verified"] = json!(true);
            row["indexer"] = json!(module.indexer());
            row["scip"] = json!(map.file);
            row["sha256"] = json!(sha256_hex(&fs::read(work.join(&map.file))?));
            if !map.partial_files.is_empty() {
                row["partial_files"] = json!(map.partial_files);
            }
            row["sources"] = json!(format!("src/{}/{}", source.id(), snapshot.commit));
        }
        Err(why) => {
            row["status"] = json!("unindexed");
            row["reason"] = json!(why);
        }
    }
    Ok(row)
}

/// Code that has no map. Its text can be searched.
fn text_row(source: &Source, snapshot: &Snapshot) -> Value {
    json!({
        "host": source.repo.host(),
        "repo": source.repo.path(),
        "commit": snapshot.commit,
        "target": "text",
        "status": "text",
    })
}

/// Publish `targets` under a name that their content decides, so that loading the same thing twice
/// changes nothing. Returns the name, and what could not be loaded.
fn publish(
    store: &dyn Store,
    work: &Path,
    name: &str,
    targets: &[Value],
) -> Result<(String, Vec<Value>)> {
    let view = format!("{name}-{}", &digest(&json!(targets))[..12]);
    if !store.list_views()?.contains(&view) {
        let manifest = work.join(format!("{view}.json"));
        let doc = json!({"version": 2, "view": view, "targets": targets});
        fs::write(&manifest, serde_json::to_vec_pretty(&doc)?)?;
        ingest(store, &manifest, None)?;
    }
    let stored = scoped_view(store, &view, &AuthorizedScope::unrestricted_local())?;
    let rows = stored["targets"].as_array().into_iter().flatten();
    let unindexed = rows
        .filter(|row| row["status"] == "unindexed")
        .map(|row| {
            json!({
                "repo": row["repo"],
                "folder": row.get("root").unwrap_or(&json!("")),
                "reason": row["gaps"][0]["detail"],
            })
        })
        .collect();
    Ok((view, unindexed))
}

/// The modules of loaded repositories that `source` uses only through other libraries, with their
/// versions. A repository that it also uses itself is left out: a pin holds one commit.
fn only_through_others(
    report: &str,
    snapshots: &[Snapshot],
    source: usize,
    used: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, BTreeSet<String>> {
    let providers = providers(snapshots);
    let from = |module: &String| Some(providers.get(module)?.as_ref()?.0);
    let mut known: BTreeSet<usize> = used.keys().filter_map(from).collect();
    known.insert(source);
    let all = versions(report).into_iter();
    all.filter(|(module, _)| from(module).is_some_and(|at| !known.contains(&at)))
        .map(|(module, version)| (module, BTreeSet::from([version])))
        .collect()
}

/// How the loaded repositories use each other.
struct Links {
    libraries: Libraries,
    /// The targets of the manifest, with their pins.
    targets: Vec<Value>,
    older: BTreeMap<(usize, String), Older>,
    /// Uses whose version leads to no commit.
    unknown: Vec<Value>,
    npm: Vec<NpmLink>,
}

/// A map that names the compiled files of packages from other loaded repositories.
struct NpmLink {
    /// Its place in the targets.
    target: usize,
    map: String,
    /// The repository and the commit that each package comes from.
    from: BTreeMap<String, (usize, String)>,
}

/// An older commit of a loaded repository that another one uses.
#[derive(Default)]
struct Older {
    modules: BTreeSet<(Language, String)>,
    version: String,
    used_by: BTreeSet<String>,
}

/// The commits of one repository that one module uses.
#[derive(Default)]
struct Uses {
    versions: BTreeMap<String, String>,
    modules: BTreeSet<String>,
}

impl Links {
    fn new(snapshots: &[Snapshot]) -> Self {
        Self {
            libraries: Libraries::new(providers(snapshots).into_keys().collect()),
            targets: Vec::new(),
            older: BTreeMap::new(),
            unknown: Vec::new(),
            npm: Vec::new(),
        }
    }

    fn add(
        &mut self,
        shop: &Workshop<'_>,
        sources: &[Source],
        snapshots: &[Snapshot],
        (snapshot, module): (&Snapshot, &Module),
    ) -> Result<()> {
        let source = &sources[snapshot.source];
        let mut row = row(&shop.work, source, snapshot, module)?;
        if let (Language::Go, Ok(map)) = (module.language, &module.map) {
            let mut used = package_versions(&shop.work.join(&map.file), "gomod")?;
            let packages = map.packages.as_ref();
            let report = packages.map(|file| fs::read_to_string(shop.work.join(file)));
            let report = report.transpose()?;
            if let Some(report) = &report {
                used.extend(only_through_others(
                    report,
                    snapshots,
                    snapshot.source,
                    &used,
                ));
            }
            let pins = self.pins(shop, sources, snapshots, (snapshot, module), used)?;
            if !pins.is_empty() {
                row["pins"] = json!(pins);
            }
            if let Some(report) = &report {
                let between = self.libraries.between(report, cores());
                let json = serde_json::to_vec(&between)?;
                let file = format!("maps/{}.between.json", sha256_hex(&json));
                fs::write(shop.work.join(&file), json)?;
                row["between"] = json!(file);
            }
        }
        if let (Language::TypeScript, Ok(map)) = (module.language, &module.map) {
            let pins = self.npm_pins(shop, sources, snapshots, snapshot.source, map)?;
            if !pins.is_empty() {
                row["pins"] = json!(pins);
            }
        }
        self.targets.push(row);
        Ok(())
    }

    fn npm_pins(
        &mut self,
        shop: &Workshop<'_>,
        sources: &[Source],
        snapshots: &[Snapshot],
        user: usize,
        map: &Map,
    ) -> Result<BTreeMap<String, String>> {
        let providers = npm_links::providers(snapshots);
        let mut unknown = |uses: Value, version: &str, why: &str| {
            self.unknown.push(json!({
                "repo": sources[user].name, "uses": uses, "version": version, "reason": why,
            }));
        };
        let used = package_versions(&shop.work.join(&map.file), "npm")?;
        let mut pins = BTreeMap::new();
        let mut from = BTreeMap::new();
        let mut by_repo: BTreeMap<usize, Vec<(Used<'_>, String)>> = BTreeMap::new();
        // A pin covers all packages of a repository, so one that leads nowhere rules it out.
        let mut without_pin = BTreeSet::new();
        for (name, versions) in &used {
            let Some(found) = providers.get(name.as_str()) else {
                continue;
            };
            let version = versions.iter().cloned().collect::<Vec<_>>().join(", ");
            let commit = match found {
                None => Err("two loaded repositories have this package"),
                // Packages of one repository usually lead straight to each other's source.
                Some((at, package)) if *at == user => {
                    let mut published = versions.iter().filter(|v| **v != package.version);
                    if published.next().is_none() {
                        continue;
                    }
                    if names_its_own_source(&shop.work.join(&map.file), name, &package.version)? {
                        // Without a pin, this would count as a use of the current code.
                        let range = format!("range:{version}");
                        pins.insert(sources[user].repo.with_host(), range);
                    }
                    Err("it uses a published version of its own package")
                }
                Some(_) if versions.len() > 1 => Err("it uses several versions of this package"),
                Some((at, package)) => {
                    let used = Used {
                        name,
                        folder: &package.folder,
                        version: versions.first().map_or("", String::as_str),
                    };
                    used.release(shop, &sources[*at])
                        .map(|commit| (*at, used, commit))
                        .ok_or("no tag or commit in its repository matches this version")
                }
            };
            match commit {
                Ok((at, used, commit)) => by_repo.entry(at).or_default().push((used, commit)),
                Err(why) => {
                    without_pin.extend(found.as_ref().map(|(at, _)| *at));
                    unknown(json!(name), &version, why);
                }
            }
        }
        by_repo.retain(|at, _| !without_pin.contains(at));
        for (at, uses) in by_repo {
            let names: Vec<&str> = uses.iter().map(|(used, _)| used.name).collect();
            let version = uses[0].0.version;
            let Some(commit) = npm_links::one_commit(shop, &sources[at], &uses) else {
                let why = "it uses packages from different commits of one repository";
                unknown(json!(names), version, why);
                continue;
            };
            if commit != snapshots[at].commit {
                let older = self.older.entry((at, commit.clone())).or_default();
                let modules = names.iter().map(|n| (Language::TypeScript, n.to_string()));
                older.modules.extend(modules);
                older.version = version.to_string();
                older.used_by.insert(sources[user].name.clone());
            }
            for name in names {
                from.insert(name.to_string(), (at, commit.clone()));
            }
            pins.insert(sources[at].repo.with_host(), commit);
        }
        if !from.is_empty() {
            self.npm.push(NpmLink {
                target: self.targets.len(),
                map: map.file.clone(),
                from,
            });
        }
        Ok(pins)
    }

    /// Lead from the compiled files of packages to their source, now that every commit in use has
    /// a map.
    fn link_to_sources(
        &mut self,
        shop: &Workshop<'_>,
        snapshots: &[Snapshot],
        older: &[Snapshot],
    ) -> Result<()> {
        let map_of = |at: usize, commit: &str| {
            let mut all = snapshots.iter().chain(older);
            let snapshot = all.find(|s| s.source == at && s.commit == commit)?;
            let mut modules = snapshot.modules.iter();
            let module = modules.find(|m| m.language == Language::TypeScript)?;
            Some(&module.map.as_ref().ok()?.file)
        };
        let mut known: BTreeMap<&String, BTreeMap<String, SourceNames>> = BTreeMap::new();
        for link in &self.npm {
            let mut maps = BTreeMap::new();
            for (name, (at, commit)) in &link.from {
                if let Some(map) = map_of(*at, commit) {
                    if !known.contains_key(map) {
                        known.insert(map, SourceNames::read(&shop.work.join(map))?);
                    }
                    maps.insert(name.as_str(), map);
                }
            }
            let file = format!("maps/{}.scip", digest(&json!([MAP_FORMAT, link.map, maps])));
            let to = shop.work.join(&file);
            if !to.exists() {
                let names = maps.iter().filter_map(|(name, map)| {
                    let source = known.get(map)?.get(*name)?;
                    Some((*name, source))
                });
                link_to_sources(&shop.work.join(&link.map), &to, &names.collect())?;
            }
            let row = &mut self.targets[link.target];
            row["sha256"] = json!(sha256_hex(&fs::read(&to)?));
            row["scip"] = json!(file);
        }
        Ok(())
    }

    fn pins(
        &mut self,
        shop: &Workshop<'_>,
        sources: &[Source],
        snapshots: &[Snapshot],
        (snapshot, module): (&Snapshot, &Module),
        used: BTreeMap<String, BTreeSet<String>>,
    ) -> Result<BTreeMap<String, String>> {
        let source = &sources[snapshot.source];
        let providers = providers(snapshots);
        let replaced = replaced_in(&shop.source_dir(source, &snapshot.commit), module)?;
        let mut pins = BTreeMap::new();
        let mut uses: BTreeMap<usize, Uses> = BTreeMap::new();
        // A pin covers all modules of a repository, so one that leads nowhere rules it out.
        let mut without_pin = BTreeSet::new();
        for (name, versions) in used {
            let Some(found) = providers.get(&name).filter(|_| name != module.path) else {
                continue;
            };
            let version = versions.into_iter().collect::<Vec<_>>().join(", ");
            let own = matches!(found, Some((at, _)) if *at == snapshot.source);
            // `scip-go` gives a module next door the version of the module it maps, unless that
            // one is used by release.
            let commit = if own && version == snapshot.commit[..12] {
                Ok((snapshot.source, snapshot.commit.clone()))
            } else {
                match found {
                    None => Err("two loaded repositories have this module"),
                    Some(_) if replaced.contains(&name) => {
                        Err("a `replace` line swaps it for another")
                    }
                    Some((at, provider)) => shop
                        .release(&sources[*at], provider, &version)
                        .map(|commit| (*at, commit))
                        .ok_or("no tag or commit in its repository matches this version"),
                }
            };
            match commit {
                Ok((at, commit)) => {
                    let uses = uses.entry(at).or_default();
                    uses.versions.insert(commit, version);
                    uses.modules.insert(name);
                }
                Err(why) => {
                    without_pin.extend(found.as_ref().map(|(at, _)| *at));
                    if own {
                        // Without a pin, this would count as a use of the current code.
                        pins.insert(source.repo.with_host(), format!("range:{version}"));
                    }
                    self.unknown.push(json!({
                        "repo": source.name, "uses": name, "version": version, "reason": why,
                    }));
                }
            }
        }
        uses.retain(|at, _| !without_pin.contains(at));
        for (at, uses) in uses {
            let provider = sources[at].repo.with_host();
            let mut versions = uses.versions.into_iter();
            let (Some((commit, version)), None) = (versions.next(), versions.next()) else {
                // A pin holds one commit. With two, some answers would be wrong.
                if at == snapshot.source {
                    pins.insert(provider, "range:several".to_string());
                }
                self.unknown.push(json!({
                    "repo": source.name,
                    "uses": uses.modules,
                    "reason": "it uses modules from different commits of one repository",
                }));
                continue;
            };
            if commit != snapshots[at].commit {
                let older = self.older.entry((at, commit.clone())).or_default();
                let modules = uses.modules.into_iter().map(|m| (Language::Go, m));
                older.modules.extend(modules);
                older.version = version;
                older.used_by.insert(source.name.clone());
            } else if at == snapshot.source {
                continue;
            }
            pins.entry(provider).or_insert(commit);
        }
        Ok(pins)
    }
}

/// The modules that this one's `go.mod`, or the workspace it is in, replaces with others.
fn replaced_in(dir: &Path, module: &Module) -> Result<BTreeSet<String>> {
    let go_mod = dir.join(&module.folder).join("go.mod");
    let mut replaced = BTreeSet::new();
    for file in workspace(dir, &module.folder).into_iter().chain([go_mod]) {
        replaced.extend(directives(&fs::read_to_string(file)?, "replace"));
    }
    Ok(replaced)
}

/// Fetch everything, or stop. A typing error or a lost permission must not quietly shrink what
/// the name covers.
fn fetch_all(shop: &Workshop<'_>, sources: &[Source]) -> Result<Vec<String>> {
    let fetched = in_parallel(sources, shop.opts.jobs, |source| {
        eprintln!("fetching {}", source.name);
        shop.fetch(source)
    });
    let mut commits = Vec::new();
    let mut failed = Vec::new();
    for (source, result) in sources.iter().zip(fetched) {
        match result {
            Ok(commit) => commits.push(commit),
            Err(why) => failed.push(format!("{}: {why}", source.name)),
        }
    }
    if failed.is_empty() {
        return Ok(commits);
    }
    Err(LinchpinError::Io(format!(
        "nothing was loaded, because {} of {} repositories could not be fetched: {}",
        failed.len(),
        sources.len(),
        failed.join("; ")
    )))
}

fn map_all(shop: &Workshop<'_>, sources: &[Source], commits: Vec<String>) -> Result<Vec<Snapshot>> {
    let items: Vec<(usize, String)> = commits.into_iter().enumerate().collect();
    let mapped = in_parallel(&items, shop.opts.jobs, |(at, commit)| {
        eprintln!("mapping {} at {}", sources[*at].name, &commit[..12]);
        shop.snapshot(*at, &sources[*at], commit, |_, _| true)
    });
    let named = |((at, _), result): (&(usize, String), std::result::Result<_, String>)| {
        result.map_err(|why| LinchpinError::Io(format!("{}: {why}", sources[*at].name)))
    };
    items.iter().zip(mapped).map(named).collect()
}

/// Whether the map of a module is the one for a library in use. A commit has one map for all its
/// TypeScript code.
fn covers(language: Language, path: &str, used: &(Language, String)) -> bool {
    used.0 == language && (language == Language::TypeScript || used.1 == path)
}

/// Map the older commits in use and publish them. A view holds one commit of each repository, so
/// they need views of their own. Returns a report, the commits, and
/// what could not be loaded.
fn load_older(
    store: &dyn Store,
    shop: &Workshop<'_>,
    sources: &[Source],
    older: &BTreeMap<(usize, String), Older>,
) -> Result<(Vec<Value>, Vec<Snapshot>, Vec<Value>)> {
    let wanted: Vec<_> = older.iter().collect();
    let mapped = in_parallel(&wanted, shop.opts.jobs, |((at, commit), older)| {
        eprintln!("mapping {} {}", sources[*at].name, older.version);
        shop.snapshot(*at, &sources[*at], commit, |language, path| {
            older
                .modules
                .iter()
                .any(|used| covers(language, path, used))
        })
    });
    let mut views: Vec<Vec<Value>> = Vec::new();
    let mut loaded: BTreeMap<usize, usize> = BTreeMap::new();
    let mut report = Vec::new();
    let mut snapshots = Vec::new();
    for (((at, commit), older), result) in wanted.iter().zip(mapped) {
        let mut problems = Vec::new();
        match result {
            Err(why) => problems.push(why),
            Ok(old) => {
                let view = loaded.entry(*at).or_default();
                if views.len() == *view {
                    views.push(Vec::new());
                }
                for module in &old.modules {
                    views[*view].push(row(&shop.work, &sources[*at], &old, module)?);
                    problems.extend(module.map.as_ref().err().cloned());
                }
                for used in &older.modules {
                    let mut modules = old.modules.iter();
                    if !modules.any(|m| covers(m.language, &m.path, used)) {
                        problems.push(format!("{} isn't in that commit", used.1));
                    }
                }
                *view += 1;
                snapshots.push(old);
            }
        }
        let mut entry = json!({
            "repo": sources[*at].name,
            "version": older.version,
            "commit": commit,
            "used_by": older.used_by,
        });
        if !problems.is_empty() {
            entry["problem"] = json!(problems.join("; "));
        }
        report.push(entry);
    }
    let mut unindexed = Vec::new();
    for targets in views.iter().filter(|targets| !targets.is_empty()) {
        let (_, missing) = publish(
            store,
            &shop.work,
            &format!("{}-used", shop.opts.name),
            targets,
        )?;
        unindexed.extend(missing);
    }
    Ok((report, snapshots, unindexed))
}

/// Keep the text of these commits, so that it can be searched. A view must have each of them.
fn keep_texts<'a>(
    store: &dyn Store,
    shop: &Workshop<'_>,
    sources: &[Source],
    snapshots: impl Iterator<Item = &'a Snapshot>,
) -> Result<()> {
    let repos = store.repos()?;
    let snapshots: Vec<&Snapshot> = snapshots.collect();
    in_parallel(&snapshots, shop.opts.jobs, |snapshot| {
        let source = &sources[snapshot.source];
        let dir = shop.source_dir(source, &snapshot.commit);
        store.put_text(&repos.key(&source.name), &snapshot.commit, &dir)
    })
    .into_iter()
    .collect()
}

/// Remove the files of commits that are no longer in use.
fn tidy(shop: &Workshop<'_>, sources: &[Source], in_use: &[Snapshot]) -> Result<()> {
    let keep: BTreeSet<PathBuf> = in_use
        .iter()
        .map(|s| shop.source_dir(&sources[s.source], &s.commit))
        .collect();
    for repo in fs::read_dir(shop.work.join("src"))? {
        for commit in fs::read_dir(repo?.path())? {
            let dir = commit?.path();
            if !keep.contains(&dir) {
                fs::remove_dir_all(dir)?;
            }
        }
    }
    Ok(())
}

/// The modules whose map is not whole.
fn partly_mapped(sources: &[Source], snapshots: &[Snapshot]) -> Vec<Value> {
    let mut partial = Vec::new();
    for snapshot in snapshots {
        for module in &snapshot.modules {
            if let Ok(Map {
                partial_files,
                problem: Some(problem),
                ..
            }) = &module.map
            {
                partial.push(json!({
                    "repo": sources[snapshot.source].name,
                    "folder": module.folder,
                    "files": partial_files.len(),
                    "reason": problem,
                }));
            }
        }
    }
    partial
}

pub fn load(store: &dyn Store, opts: &LoadOptions) -> Result<Value> {
    let sources = parse_sources(&opts.repos)?;
    crate::model::part(&opts.name)?;
    if store.list_views()?.contains(&opts.name) {
        return Err(usage(format!(
            "{:?} is already the name of a view that can't change. Pick another with --name",
            opts.name
        )));
    }
    fs::create_dir_all(&opts.work_dir)?;
    let work = opts.work_dir.canonicalize()?;
    let lock = fs::File::create(work.join("lock"))?;
    lock.try_lock()
        .map_err(|_| usage("another `linchpin load` is using this work folder"))?;
    // A run that was stopped may have left copies here.
    clear(&work.join("build")).map_err(LinchpinError::Io)?;
    let shop = Workshop::open(opts, work)?;

    let commits = fetch_all(&shop, &sources)?;
    let mut snapshots = map_all(&shop, &sources, commits)?;
    let mut links = Links::new(&snapshots);
    for snapshot in &snapshots {
        if snapshot.text_only() {
            let row = text_row(&sources[snapshot.source], snapshot);
            links.targets.push(row);
        }
        for module in &snapshot.modules {
            links.add(&shop, &sources, &snapshots, (snapshot, module))?;
        }
    }
    let (older_versions, older, mut unindexed) = load_older(store, &shop, &sources, &links.older)?;
    links.link_to_sources(&shop, &snapshots, &older)?;

    // The name moves last, so it always leads to something whole.
    eprintln!("loading");
    let (view, missing) = publish(store, &shop.work, &opts.name, &links.targets)?;
    unindexed.extend(missing);
    let used = older.iter().filter(|s| !s.modules.is_empty());
    keep_texts(store, &shop, &sources, snapshots.iter().chain(used))?;
    let before = match store.get_pointer(&opts.name) {
        Ok(info) => Some(info.view),
        Err(LinchpinError::NotFound(_)) => None,
        Err(e) => return Err(e),
    };
    let changed = before.as_deref() != Some(&view);
    if changed {
        store.set_pointer(&opts.name, &view, before.as_deref())?;
    }

    let loaded: Vec<Value> = snapshots
        .iter()
        .filter(|s| !s.modules.is_empty())
        .map(|s| {
            json!({
                "repo": sources[s.source].name,
                "commit": s.commit,
                "modules": s.modules.iter().map(|m| &m.path).collect::<Vec<_>>(),
            })
        })
        .collect();
    let text_only: Vec<Value> = snapshots
        .iter()
        .filter(|s| s.text_only())
        .map(|s| {
            let mut entry = json!({"repo": sources[s.source].name, "commit": s.commit});
            if let Some(why) = &s.no_typescript {
                entry["reason"] = json!(why);
            }
            entry
        })
        .collect();
    snapshots.extend(older);
    tidy(&shop, &sources, &snapshots)?;
    Ok(json!({
        "name": opts.name,
        "view": view,
        "changed": changed,
        "loaded": loaded,
        "text_only": text_only,
        "older_versions": older_versions,
        "unknown_versions": links.unknown,
        "partly_loaded": partly_mapped(&sources, &snapshots),
        "unindexed": unindexed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(spec: &str) -> (String, String, Option<String>) {
        let source = Source::parse(spec).unwrap();
        (source.name, source.url, source.reference)
    }

    #[test]
    fn a_library_in_use_has_the_map_of_its_module_or_of_all_typescript_code() {
        let go = |name: &str| (Language::Go, name.to_string());
        let ts = |name: &str| (Language::TypeScript, name.to_string());
        assert!(covers(Language::Go, "ex.org/lib", &go("ex.org/lib")));
        assert!(!covers(Language::Go, "ex.org/other", &go("ex.org/lib")));
        assert!(!covers(Language::Go, "lib", &ts("lib")));
        assert!(!covers(Language::TypeScript, "lib", &go("lib")));
        assert!(covers(Language::TypeScript, "a/web", &ts("@x/lib")));
    }

    #[test]
    fn a_repository_can_be_named_in_the_usual_ways() {
        let api = "github.com/acme/api";
        for (spec, url) in [
            (api, "https://github.com/acme/api"),
            ("github.com/acme/api/", "https://github.com/acme/api"),
            (
                "https://github.com/acme/api.git",
                "https://github.com/acme/api.git",
            ),
            (
                "ssh://git@github.com/acme/api.git",
                "ssh://git@github.com/acme/api.git",
            ),
            ("git@github.com:acme/api.git", "git@github.com:acme/api.git"),
        ] {
            assert_eq!(read(spec), (api.into(), url.into(), None));
            let with_tag = (api.into(), url.into(), Some("v1".into()));
            assert_eq!(read(&format!("{spec}#v1")), with_tag);
        }
        let nested = read("https://git.example.org:8443/group/sub/api");
        assert_eq!(nested.0, "git.example.org:8443/group/sub/api");
    }

    #[test]
    fn it_finds_the_embedded_files_that_are_missing() {
        let dir = tempfile::TempDir::new().unwrap();
        let dir = dir.path();
        fs::create_dir_all(dir.join("ui/kept")).unwrap();
        fs::write(dir.join("ui/there.txt"), "x").unwrap();
        let find = |folder: &str, patterns: &[&str]| -> Vec<String> {
            let mut report = format!("problem\t{folder}\t\"why\"\n");
            for pattern in patterns {
                report += &format!("embed\t{folder}\t{}\n", json!(pattern));
            }
            let missing = missing_embeds(&report, dir);
            let names = missing.iter().map(|p| p.strip_prefix(dir).unwrap());
            names.map(|p| p.to_str().unwrap().to_string()).collect()
        };
        let ui = dir.join("ui").to_str().unwrap().to_string();
        let patterns = ["dist", "all:web", "static/*.js", "sp ace", "v?.txt"];
        let found = [
            "ui/dist",
            "ui/sp ace",
            "ui/static/x.js",
            "ui/vx.txt",
            "ui/web",
        ];
        assert_eq!(find(&ui, &patterns), found);
        // What is there stays, but a folder may hold nothing that can be embedded.
        assert_eq!(find(&ui, &["there.txt", "kept"]), ["ui/kept/x"]);
        // One pattern can name a folder and another a file in it.
        assert_eq!(
            find(&ui, &["dist", "dist/index.html"]),
            ["ui/dist/index.html"]
        );
        let nothing: [&str; 0] = [];
        assert_eq!(find(&ui, &["", "[a-z].js", "a\\b", "x.go"]), nothing);
        assert_eq!(find("/elsewhere", &["dist"]), nothing);
    }

    #[test]
    fn a_problem_in_the_tests_leaves_the_other_files_whole() {
        let dir = tempfile::tempdir().unwrap();
        for folder in ["a", "b.test"] {
            fs::create_dir(dir.path().join(folder)).unwrap();
            for file in ["x.go", "x_test.go", "notes"] {
                fs::write(dir.path().join(folder).join(file), "").unwrap();
            }
        }
        let files = |folder: &str, name: &str, tested: &str| {
            let folder = dir.path().join(folder);
            let report = format!("problem\t{}\t{name}\t{tested}\t\"why\"\n", folder.display());
            let (files, why) = partial_files(&report, dir.path()).unwrap();
            assert_eq!(why.as_deref(), Some("why"));
            files
        };
        assert_eq!(files("a", "m/a", ""), ["a/x.go", "a/x_test.go"]);
        assert_eq!(files("a", "m/a.test", ""), ["a/x_test.go"]);
        assert_eq!(files("a", "m/a [m/a.test]", "m/a"), ["a/x_test.go"]);
        // A package can have a name like that of a program that runs tests.
        let both = ["b.test/x.go", "b.test/x_test.go"];
        assert_eq!(files("b.test", "m/b.test", ""), both);
    }

    #[test]
    fn an_address_that_git_could_misread_is_refused() {
        for spec in [
            "-u:x/y",
            "--upload-pack=x",
            "ext::sh -c x",
            "file:///etc",
            "http://github.com/a/b",
            "github.com",
            "api",
            "",
        ] {
            assert!(Source::parse(spec).is_err(), "{spec}");
        }
    }

    #[test]
    fn a_failure_is_explained_by_the_last_lines() {
        assert_eq!(reason("a\n b\n\nc \nd\n"), "b / c / d");
        assert_eq!(reason(""), "");
        assert_eq!(reason(&"x".repeat(700)).len(), 600);
        let git = "fatal: could not read Username for 'https://h': terminal prompts disabled";
        assert!(reason(git).contains("no sign-in"));
    }

    #[test]
    fn a_release_has_the_tag_that_go_expects() {
        for (folder, path, tag) in [
            ("", "ex.org/a", "v2.0.0"),
            ("", "ex.org/a/v2", "v2.0.0"),
            ("sub", "ex.org/a/sub", "sub/v2.0.0"),
            ("sub/v2", "ex.org/a/sub/v2", "sub/v2.0.0"),
            ("v2", "ex.org/a/v2", "v2.0.0"),
            ("sub", "ex.org/a/sub/v2", "sub/v2.0.0"),
            ("dev2", "ex.org/dev2", "dev2/v2.0.0"),
            ("v", "ex.org/v", "v/v2.0.0"),
            ("view", "ex.org/view", "view/v2.0.0"),
            ("a2", "ex.org/a2", "a2/v2.0.0"),
            ("subv2", "ex.org/a/v2", "subv2/v2.0.0"),
        ] {
            let module = Module {
                language: Language::Go,
                folder: folder.into(),
                path: path.into(),
                map: Err(String::new()),
            };
            assert_eq!(go_tag(&module, "v2.0.0"), tag, "{folder} {path}");
        }
    }

    #[test]
    fn a_version_can_hold_the_commit() {
        for (version, commit) in [
            ("v0.0.0-20240102030405-abcdef012345", Some("abcdef012345")),
            ("v1.2.4-0.20240102030405-abcdef012345", Some("abcdef012345")),
            (
                "v1.2.3-pre.0.20240102030405-abcdef012345",
                Some("abcdef012345"),
            ),
            ("v1.2.3", None),
            ("v1.2.3-beta-abcdef012345", None),
        ] {
            let found = GO_COMMIT_VERSION.captures(version);
            assert_eq!(found.as_ref().map(|c| &c[1]), commit, "{version}");
        }
    }

    #[test]
    fn directives_are_read_on_one_line_and_in_blocks() {
        let text = "module a\n\nreplace \"x.org/a\" => ../a // here\nreplaced x.org/no\n\
                    require (\n\tx.org/b v1\n)\nreplace(\n\n\tx.org/c v1 => y v2\n)\nx.org/d\n";
        let found = directives(text, "replace");
        assert_eq!(found, BTreeSet::from(["x.org/a".into(), "x.org/c".into()]));
        assert_eq!(
            directives(text, "require"),
            BTreeSet::from(["x.org/b".into()])
        );
    }
}

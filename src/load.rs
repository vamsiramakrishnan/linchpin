//! `linchpin load`: fetch repositories, make a map of each, find out which version of each other
//! they use, and publish it all as one view.
//!
//! Everything it fetches and makes stays in one work folder, so a second run only does what
//! changed. Git, Go and `scip-go` do the work, each started without a shell.

use crate::auth::AuthorizedScope;
use crate::checks::run_isolated_command_with;
use crate::engine::scoped_view;
use crate::ingestion::{ingest, read_go_module_path, skips_folder};
use crate::model::{digest, relative, sha256_hex, LinchpinError, Result};
use crate::repos::{RepoName, LOCAL_HOST};
use crate::scip::{go_module_versions, name_workspace_modules};
use crate::store::Store;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

const INSTALL_SCIP_GO: &str = "go install github.com/scip-code/scip-go/cmd/scip-go@v0.2.10";

/// Settings that Git and Go need to reach private servers. None of them is printed or stored.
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
const MAP_FORMAT: u32 = 1;

/// Makes `go list` print one line for each package that has a problem: its folder, then why.
const PROBLEMS: &str = concat!(
    r#"{{if or .Error .DepsErrors}}problem{{"\t"}}{{.Dir}}"#,
    r#"{{with .Error}}{{"\t"}}{{printf "%q" .Err}}{{end}}"#,
    r#"{{range .DepsErrors}}{{"\t"}}{{printf "%q" .Err}}{{end}}{{end}}"#,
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
}

fn usage(why: impl Into<String>) -> LinchpinError {
    LinchpinError::Usage(why.into())
}

/// A repository as the user named it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Source {
    /// The name that answers show.
    name: String,
    repo: RepoName,
    url: String,
    /// A branch, tag or commit. Without one, the repository's default branch.
    reference: Option<String>,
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

/// One Go module at one commit of a repository.
#[derive(Debug, Clone)]
struct Module {
    /// The folder in the repository. Empty at the top.
    folder: String,
    /// The name in its `go.mod`.
    path: String,
    /// The map, relative to the work folder, or why there is none.
    map: std::result::Result<Map, String>,
}

#[derive(Debug, Clone, Default)]
struct Map {
    /// The file, relative to the work folder.
    file: String,
    /// Files that the map covers only in part, from the top of the repository.
    partial_files: Vec<String>,
    /// The first reason for that.
    problem: Option<String>,
}

impl Module {
    fn target(&self) -> String {
        match self.folder.as_str() {
            "" => "go".to_string(),
            folder => format!("go/{folder}"),
        }
    }
}

/// One commit of a repository, checked out and mapped.
#[derive(Debug, Clone)]
struct Snapshot {
    source: usize,
    commit: String,
    modules: Vec<Module>,
}

/// Runs the tools, all inside the work folder.
struct Workshop<'a> {
    opts: &'a LoadOptions,
    work: PathBuf,
    scip_go: String,
    /// What `scip-go` and `go` say their versions are. A map made by another version is not reused.
    tools: String,
}

impl Workshop<'_> {
    fn find_tools(&mut self) -> Result<()> {
        let missing = |tool: &str, why: String| {
            usage(format!(
                "cannot run {tool}: {why}. This command needs git, go and scip-go. \
                 To get scip-go: {INSTALL_SCIP_GO}"
            ))
        };
        let run = |tool: &str, arg: &str| self.run(&[tool, arg], None, &[]);
        run("git", "--version").map_err(|why| missing("git", why))?;
        let go = run("go", "version").map_err(|why| missing("go", why))?;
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
                    self.tools = format!("{}\n{}", version.trim(), go.trim());
                    self.scip_go = place;
                    return Ok(());
                }
                Err(e) if why.is_empty() => why = e,
                Err(_) => {}
            }
        }
        Err(missing("scip-go", why))
    }

    /// Run a program. An error holds the end of what it printed, without anything secret.
    fn run(
        &self,
        argv: &[&str],
        cwd: Option<&Path>,
        set: &[(&str, &str)],
    ) -> std::result::Result<String, String> {
        let argv: Vec<String> = argv.iter().map(|a| (*a).to_string()).collect();
        let set: Vec<(&str, &str)> = NEVER_ASK.iter().chain(set).copied().collect();
        let done = run_isolated_command_with(&argv, cwd, self.opts.timeout_secs, NETWORK_ENV, &set)
            .map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&done.output).into_owned();
        match (done.status.as_str(), done.truncated) {
            ("pass", false) => Ok(text),
            ("timeout", _) => Err(format!("stopped after {} seconds", self.opts.timeout_secs)),
            ("pass", true) => Err("it printed too much to read".to_string()),
            _ => Err(reason(&text)),
        }
    }

    fn git(&self, repo: &Path, args: &[&str]) -> std::result::Result<String, String> {
        let dir = format!("--git-dir={}", repo.display());
        let mut argv = vec!["git", "-c", "core.hooksPath=/dev/null", dir.as_str()];
        argv.extend(args);
        self.run(&argv, None, &[])
    }

    /// Where the files of one commit are.
    fn source_dir(&self, source: &Source, commit: &str) -> PathBuf {
        self.work.join("src").join(source.id()).join(commit)
    }

    fn mirror(&self, source: &Source) -> PathBuf {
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
                    "fetch", "--quiet", "--prune", "--force", "origin", refs[0], refs[1],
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
            let clone = ["git", "-c", hooks, "clone", "--quiet", "--bare"];
            // Old file contents are fetched only when needed.
            let lazy = ["--filter=blob:none", "--", source.url.as_str(), &to];
            self.run(&[&clone[..], &lazy[..]].concat(), None, &[])?;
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

    fn commit(&self, mirror: &Path, name: &str) -> Option<String> {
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
        if dir.exists() {
            return Ok(dir);
        }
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
        fs::rename(&part, &dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    /// Check out one commit and map its Go modules, or only those that `wanted` accepts.
    fn snapshot(
        &self,
        index: usize,
        source: &Source,
        commit: &str,
        wanted: impl Fn(&str) -> bool,
    ) -> std::result::Result<Snapshot, String> {
        let dir = self.check_out(source, commit)?;
        let mut modules = Vec::new();
        for (folder, path) in go_modules(&dir).map_err(|e| e.to_string())? {
            if wanted(&path) {
                let map = self.make_map(source, commit, &dir, &folder);
                modules.push(Module { folder, path, map });
            }
        }
        Ok(Snapshot {
            source: index,
            commit: commit.to_string(),
            modules,
        })
    }

    /// Map one module. `scip-go` leaves out the names it can't work out and doesn't say so, so ask
    /// Go which packages have a problem.
    fn make_map(
        &self,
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
            self.tools
        ]));
        let whole = format!("maps/{key}.scip");
        if self.work.join(&whole).exists() {
            return Ok(Map {
                file: whole,
                ..Map::default()
            });
        }
        let module_dir = dir.join(folder);
        if !module_dir.join("go.mod").is_file() {
            return Err("this Go code has no go.mod".to_string());
        }
        let check = [
            "go", "list", "-e", "-test", "-export", "-f", PROBLEMS, "./...",
        ];
        // Without this, Go would also use a `go.work` in a folder above the work folder.
        let workspace = workspace(dir, folder);
        let go_work = workspace.as_ref().map(|file| file.to_string_lossy());
        let env = [("GOWORK", go_work.as_deref().unwrap_or("off"))];
        let report = self.run(&check, Some(&module_dir), &env)?;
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
                &*self.scip_go,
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
            if workspace.is_some() {
                name_workspace_modules(&part, &commit[..12]).map_err(|e| e.to_string())?;
            }
            fs::rename(&part, &map).map_err(|e| format!("scip-go made no map: {e}"))?;
        }
        Ok(Map {
            file,
            partial_files,
            problem,
        })
    }
}

/// Why a program failed, from what it printed.
fn reason(text: &str) -> String {
    if text.contains("could not read Username") {
        return "it doesn't exist, or Git has no sign-in for this server. Try `git clone` by hand"
            .to_string();
    }
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let last = lines.iter().rev().filter(|l| !l.is_empty()).take(3);
    let mut last: Vec<&str> = last.copied().collect();
    last.reverse();
    last.join(" / ").chars().take(600).collect()
}

fn clear(dir: &Path) -> std::result::Result<(), String> {
    if dir.exists() {
        fs::remove_dir_all(dir).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The Go files of every package that `report` names, and the first reason given.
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
        let why = fields.next().unwrap_or_default();
        // Go quotes the reason, and JSON reads the same quotes.
        let why = serde_json::from_str(why).unwrap_or_else(|_| why.to_string());
        let why = why.replace(['\n', '\t'], " ").trim().to_string();
        let Ok(rel) = Path::new(folder).strip_prefix(dir) else {
            // The problem isn't with one package but with the module.
            return Err(why);
        };
        for entry in fs::read_dir(folder).map_err(|e| e.to_string())? {
            let name = entry.map_err(|e| e.to_string())?.file_name();
            let file = rel.join(name).to_string_lossy().into_owned();
            if file.ends_with(".go") {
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
fn go_modules(dir: &Path) -> Result<Vec<(String, String)>> {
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

/// Run `work` for every item, at most `jobs` at a time. Results keep the order of the items.
fn in_parallel<T: Sync, R: Send>(
    items: &[T],
    jobs: usize,
    work: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..jobs.clamp(1, items.len().max(1)) {
            scope.spawn(|| {
                while let Some((n, item)) = {
                    let n = next.fetch_add(1, Ordering::Relaxed);
                    items.get(n).map(|item| (n, item))
                } {
                    let result = work(item);
                    done.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((n, result));
                }
            });
        }
    });
    let mut done = done
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    done.sort_by_key(|(n, _)| *n);
    done.into_iter().map(|(_, r)| r).collect()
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

/// Which module of which repository has each name. A name that two of them claim leads nowhere.
fn providers(snapshots: &[Snapshot]) -> BTreeMap<String, Option<(usize, Module)>> {
    let mut found: BTreeMap<String, Option<(usize, Module)>> = BTreeMap::new();
    for snapshot in snapshots {
        for module in snapshot.modules.iter().filter(|m| !m.path.is_empty()) {
            found
                .entry(module.path.clone())
                .and_modify(|other| *other = None)
                .or_insert_with(|| Some((snapshot.source, module.clone())));
        }
    }
    found
}

fn row(work: &Path, source: &Source, snapshot: &Snapshot, module: &Module) -> Result<Value> {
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
            row["indexer"] = json!("scip-go");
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

/// How the loaded repositories use each other.
#[derive(Default)]
struct Links {
    /// The targets of the manifest, with their pins.
    targets: Vec<Value>,
    older: BTreeMap<(usize, String), Older>,
    /// Uses whose version leads to no commit.
    unknown: Vec<Value>,
}

/// An older commit of a loaded repository that another one uses.
#[derive(Default)]
struct Older {
    modules: BTreeSet<String>,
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
    fn add(
        &mut self,
        shop: &Workshop<'_>,
        sources: &[Source],
        snapshots: &[Snapshot],
        (snapshot, module): (&Snapshot, &Module),
    ) -> Result<()> {
        let source = &sources[snapshot.source];
        let mut row = row(&shop.work, source, snapshot, module)?;
        if let Ok(map) = &module.map {
            let used = go_module_versions(&shop.work.join(&map.file))?;
            let pins = self.pins(shop, sources, snapshots, (snapshot, module), used)?;
            if !pins.is_empty() {
                row["pins"] = json!(pins);
            }
        }
        self.targets.push(row);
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
                older.modules.extend(uses.modules);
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
        shop.snapshot(*at, &sources[*at], commit, |_| true)
    });
    let named = |((at, _), result): (&(usize, String), std::result::Result<_, String>)| {
        result.map_err(|why| LinchpinError::Io(format!("{}: {why}", sources[*at].name)))
    };
    items.iter().zip(mapped).map(named).collect()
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
        shop.snapshot(*at, &sources[*at], commit, |path| {
            older.modules.contains(path)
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
                for name in &older.modules {
                    if !old.modules.iter().any(|m| m.path == *name) {
                        problems.push(format!("{name} isn't in that commit"));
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
    for folder in ["git", "src", "maps"] {
        fs::create_dir_all(opts.work_dir.join(folder))?;
    }
    let work = opts.work_dir.canonicalize()?;
    let lock = fs::File::create(work.join("lock"))?;
    lock.try_lock()
        .map_err(|_| usage("another `linchpin load` is using this work folder"))?;
    let mut shop = Workshop {
        opts,
        work,
        scip_go: "scip-go".to_string(),
        tools: String::new(),
    };
    shop.find_tools()?;

    let commits = fetch_all(&shop, &sources)?;
    let mut snapshots = map_all(&shop, &sources, commits)?;
    let mut links = Links::default();
    for snapshot in &snapshots {
        for module in &snapshot.modules {
            links.add(&shop, &sources, &snapshots, (snapshot, module))?;
        }
    }
    if links.targets.is_empty() {
        return Err(usage("none of these repositories has Go code"));
    }
    let (older_versions, older, mut unindexed) = load_older(store, &shop, &sources, &links.older)?;

    // The name moves last, so it always leads to something whole.
    eprintln!("loading");
    let (view, missing) = publish(store, &shop.work, &opts.name, &links.targets)?;
    unindexed.extend(missing);
    let before = match store.get_pointer(&opts.name) {
        Ok(info) => Some(info.view),
        Err(LinchpinError::NotFound(_)) => None,
        Err(e) => return Err(e),
    };
    let changed = before.as_deref() != Some(&view);
    if changed {
        store.set_pointer(&opts.name, &view, before.as_deref())?;
    }

    let (with_go, without): (Vec<_>, Vec<_>) =
        snapshots.iter().partition(|s| !s.modules.is_empty());
    let loaded: Vec<Value> = with_go
        .iter()
        .map(|s| {
            json!({
                "repo": sources[s.source].name,
                "commit": s.commit,
                "modules": s.modules.iter().map(|m| &m.path).collect::<Vec<_>>(),
            })
        })
        .collect();
    let not_loaded: Vec<Value> = without
        .iter()
        .map(|s| json!({"repo": sources[s.source].name, "reason": "no Go code"}))
        .collect();
    snapshots.extend(older);
    tidy(&shop, &sources, &snapshots)?;
    Ok(json!({
        "name": opts.name,
        "view": view,
        "changed": changed,
        "loaded": loaded,
        "not_loaded": not_loaded,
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

    #[test]
    fn work_is_shared_and_keeps_its_order() {
        let items: Vec<usize> = (0..50).collect();
        for jobs in [0, 1, 4, 100] {
            let doubled = in_parallel(&items, jobs, |n| n * 2);
            assert_eq!(doubled, (0..50).map(|n| n * 2).collect::<Vec<_>>());
        }
    }
}

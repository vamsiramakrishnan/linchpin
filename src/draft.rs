//! `linchpin breaks`: which other repositories stop compiling because of a change that is not
//! merged yet, or not even committed.
//!
//! Git copies the folder as it is now to a temporary place. The copy is mapped like `load` maps a
//! commit, and stands in for the loaded version of the repository while the question is answered.
//! Nothing is written to the database or to the folder.

use crate::auth::AuthorizedScope;
use crate::breaks::{assess, changed_names, hide_files, project, Assessment, ALL_FILES};
use crate::engine::{check_bounds, is_evidence_row, scoped_view, Investigation};
use crate::facts::{FactFile, FactSource};
use crate::ingestion::build_target;
use crate::load::{row, Language, LoadOptions, Snapshot, Source, Workshop};
use crate::model::{
    sha256_hex, symbol_join_key, Batch, Gap, LinchpinError, PackageVersionsMap, Result,
    SkippedFileRecord,
};
use crate::repos::{RepoDirectory, RepoName};
use crate::settle::{settle, Doubt, Library, Verdict};
use crate::store::{PointerInfo, Store};
use serde_json::{json, Map, Value};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Stands for the view and the repository in places that no answer shows.
const DRAFT: &str = "draft";
/// Stands for the commit that the draft doesn't have. Always the same, because it is part of the
/// place that Go builds in.
const NO_COMMIT: &str = "0000000000000000000000000000000000000000";

pub struct BreaksOptions {
    pub view: String,
    /// A folder of the repository, with the change in it.
    pub folder: PathBuf,
    /// Which loaded repository it is. Without it, the module names in `go.mod` decide.
    pub repo: Option<String>,
    pub limit: usize,
    pub timeout_secs: u64,
    pub scip_go: Option<PathBuf>,
    /// Compile the projects that the maps leave in doubt.
    pub compile: bool,
}

fn usage(why: impl Into<String>) -> LinchpinError {
    LinchpinError::Usage(why.into())
}

/// A store with one more view, which is only in memory.
struct Overlaid<'a> {
    store: &'a dyn Store,
    view: Value,
    facts: BTreeMap<String, Arc<FactFile>>,
}

impl Store for Overlaid<'_> {
    fn publish(&self, _: &str, _: &Value, _: &BTreeMap<String, Batch>) -> Result<()> {
        Err(usage("a draft can't be published"))
    }
    fn view(&self, name: &str) -> Result<Value> {
        if name == DRAFT {
            return Ok(self.view.clone());
        }
        self.store.view(name)
    }
    fn repos(&self) -> Result<RepoDirectory> {
        self.store.repos()
    }
    fn list_views(&self) -> Result<Vec<String>> {
        self.store.list_views()
    }
    fn resolve_view_name(&self, name: &str) -> Result<String> {
        self.store.resolve_view_name(name)
    }
    fn set_pointer(&self, _: &str, _: &str, _: Option<&str>) -> Result<PointerInfo> {
        Err(usage("a draft can't move a name"))
    }
    fn get_pointer(&self, alias: &str) -> Result<PointerInfo> {
        self.store.get_pointer(alias)
    }
    fn rollback_pointer(&self, _: &str, _: Option<&str>) -> Result<PointerInfo> {
        Err(usage("a draft can't move a name"))
    }
    fn facts(&self, batch_id: &str) -> Result<Arc<FactFile>> {
        match self.facts.get(batch_id) {
            Some(facts) => Ok(facts.clone()),
            None => self.store.facts(batch_id),
        }
    }
    fn skipped_files(&self, batch_id: &str) -> Result<Arc<Vec<SkippedFileRecord>>> {
        match self.facts.get(batch_id) {
            Some(facts) => Ok(Arc::new(facts.skipped_files().to_vec())),
            None => self.store.skipped_files(batch_id),
        }
    }
    fn candidates(
        &self,
        batch_ids: &[String],
        nodes: &[String],
        reverse: bool,
    ) -> Result<Vec<String>> {
        let (ours, theirs): (Vec<String>, Vec<String>) = batch_ids
            .iter()
            .cloned()
            .partition(|id| self.facts.contains_key(id));
        let found = self.store.candidates(&theirs, nodes, reverse)?;
        let all: BTreeSet<String> = found.into_iter().chain(ours).collect();
        Ok(all.into_iter().collect())
    }
    fn find_indexed_targets_for_commit(&self, repo: &str, commit: &str) -> Result<Vec<Value>> {
        self.store.find_indexed_targets_for_commit(repo, commit)
    }
    fn text(&self, repo: &str, commit: &str) -> Result<Option<u32>> {
        self.store.text(repo, commit)
    }
    fn text_candidates(&self, repo: &str, commit: &str, slots: &[usize]) -> Result<Vec<String>> {
        self.store.text_candidates(repo, commit, slots)
    }
    fn text_piece(&self, sha256: &str) -> Result<Vec<u8>> {
        self.store.text_piece(sha256)
    }
    fn extra_gaps(&self) -> Vec<Gap> {
        self.store.extra_gaps()
    }
}

/// Where the copy of a folder is mapped. Go reuses what it built before only if the code is in the
/// same place, so each folder gets a place of its own that never changes. It is empty between runs.
struct Desk {
    path: PathBuf,
    /// Held until this run is over, so that two runs don't mix.
    _lock: fs::File,
    /// Used instead if there is no place for a cache.
    _temporary: Option<tempfile::TempDir>,
}

impl Desk {
    fn open(folder: &Path) -> Result<Self> {
        let set = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
        let cache = set("XDG_CACHE_HOME").map(PathBuf::from);
        let cache = cache.or_else(|| Some(PathBuf::from(set("HOME")?).join(".cache")));
        let usable = |cache: PathBuf| {
            let home = cache.join("linchpin/breaks");
            fs::create_dir_all(&home).ok()?;
            home.canonicalize().ok()
        };
        let (home, temporary) = match cache.and_then(usable) {
            Some(home) => (home, None),
            None => {
                let dir = tempfile::TempDir::new()?;
                (dir.path().canonicalize()?, Some(dir))
            }
        };
        // It will hold a copy of code that may be private.
        #[cfg(unix)]
        fs::set_permissions(&home, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        let id = &sha256_hex(folder.as_os_str().as_encoded_bytes())[..16];
        let lock = fs::File::create(home.join(format!("{id}.lock")))?;
        lock.lock()?;
        let desk = Self {
            path: home.join(id),
            _lock: lock,
            _temporary: temporary,
        };
        // A run that was stopped halfway leaves its files behind.
        desk.clear()?;
        fs::create_dir_all(&desk.path)?;
        Ok(desk)
    }

    fn clear(&self) -> Result<()> {
        if self.path.try_exists()? {
            fs::remove_dir_all(&self.path)?;
        }
        Ok(())
    }
}

impl Drop for Desk {
    fn drop(&mut self) {
        // The next run clears it if this one can't.
        let _ = self.clear();
    }
}

/// Copy the files that Git would commit now to `to`.
fn copy_files(
    shop: &Workshop<'_>,
    folder: &Path,
    scratch: &Path,
    to: &Path,
) -> std::result::Result<(), String> {
    let folder = folder.to_string_lossy();
    let git = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-C",
    ];
    let ask = |what: &[&str]| {
        let argv = [
            &git[..],
            &[&*folder, "rev-parse", "--path-format=absolute"],
            what,
        ]
        .concat();
        shop.run(&argv, None, &[]).map(|out| out.trim().to_string())
    };
    let top = ask(&["--show-toplevel"])?;
    let git_dir = ask(&["--absolute-git-dir"])?;
    // New objects and the list of staged files go to a temporary place, so that the repository
    // stays as it is. A copy of the list saves Git from reading every file again. Git tells from
    // the list's time which files may have changed right after they were staged, so keep it.
    let objects = scratch.join("objects");
    let index = scratch.join("index");
    let failed = |e: std::io::Error| e.to_string();
    fs::create_dir_all(objects.join("info")).map_err(failed)?;
    let shared = ask(&["--git-path", "objects"])?;
    fs::write(objects.join("info/alternates"), format!("{shared}\n")).map_err(failed)?;
    let staged = PathBuf::from(ask(&["--git-path", "index"])?);
    if staged.is_file() {
        let time = fs::metadata(&staged).and_then(|m| m.modified());
        let time = time.map_err(failed)?;
        fs::copy(staged, &index).map_err(failed)?;
        let copy = fs::File::options().write(true).open(&index);
        copy.and_then(|f| f.set_modified(time)).map_err(failed)?;
    }
    let (objects, index) = (objects.to_string_lossy(), index.to_string_lossy());
    let env = [
        ("GIT_OBJECT_DIRECTORY", &*objects),
        ("GIT_INDEX_FILE", &*index),
    ];
    shop.run(&[&git[..], &[&top, "add", "--all"]].concat(), None, &env)?;
    let tree = shop.run(&[&git[..], &[&top, "write-tree"]].concat(), None, &env)?;
    let tree = tree.trim();

    fs::create_dir_all(to).map_err(failed)?;
    let own_index = scratch.join("own-index");
    let own_index = own_index.to_string_lossy();
    let env = [
        ("GIT_OBJECT_DIRECTORY", &*objects),
        ("GIT_INDEX_FILE", &*own_index),
    ];
    let git_dir = format!("--git-dir={git_dir}");
    let work_tree = format!("--work-tree={}", to.display());
    let write = [&git_dir, &work_tree, "read-tree", "-u", "--reset", tree];
    shop.run(&[&git[..5], &write[..]].concat(), None, &env)?;
    Ok(())
}

/// Which repository of the view has these modules.
fn find_repo(rows: &[Value], modules: &BTreeSet<&str>) -> Result<String> {
    let has = |row: &&Value| {
        row["go_module"]
            .as_str()
            .is_some_and(|m| modules.contains(m))
    };
    let found: BTreeSet<&str> = rows
        .iter()
        .filter(has)
        .filter_map(|row| row["repo"].as_str())
        .collect();
    let modules: Vec<&str> = modules.iter().copied().collect();
    match (found.first(), found.len()) {
        (Some(only), 1) => Ok((*only).to_string()),
        (None, _) => Err(usage(format!(
            "no repository in this view has the Go module {}. Load it first, or name the \
             repository with --repo",
            modules.join(", ")
        ))),
        _ => Err(usage(format!(
            "several repositories in this view have the Go module {}. Pick one with --repo",
            modules.join(", ")
        ))),
    }
}

/// Uses of other loaded repositories whose version the change moves. Which commit the new version
/// is, only `load` can find out.
fn moved_libraries(
    rows: &[Value],
    repo: &str,
    before: &PackageVersionsMap,
    after: &PackageVersionsMap,
) -> Vec<Gap> {
    let mut gaps = Vec::new();
    for (package, versions) in after {
        let provider = rows
            .iter()
            .find(|row| row["go_module"] == *package.2 && row["repo"] != repo);
        let Some(provider) = provider.and_then(|row| row["repo"].as_str()) else {
            continue;
        };
        if before.get(package) != Some(versions) {
            let versions: Vec<&str> = versions.iter().map(String::as_str).collect();
            let detail = format!(
                "the change moves to version {}, which is not loaded for it",
                versions.join(", ")
            );
            gaps.push(Gap::new("UNVERIFIED_BINDING", provider, detail));
        }
    }
    gaps
}

/// The view with the draft in place of the loaded version of `repo`.
fn lay_over<'a>(
    store: &'a dyn Store,
    view: &str,
    repo: &str,
    source: &Source,
    snapshot: &Snapshot,
    work: &Path,
) -> Result<Overlaid<'a>> {
    let mut doc = store.view(view)?;
    let rows = doc["targets"].as_array().cloned().unwrap_or_default();
    let is_replaced = |row: &Value| row["repo"] == repo && row["indexer"] == "scip-go";
    let mut targets: Vec<Value> = Vec::new();
    let mut facts = BTreeMap::new();
    for module in &snapshot.modules {
        let mut raw = row(work, source, snapshot, module)?;
        raw["repo"] = json!(repo);
        let loaded = rows
            .iter()
            .find(|row| is_replaced(row) && row["go_module"] == *module.path);
        if let Some(pins) = loaded.and_then(|row| row.get("pins")) {
            raw["pins"] = pins.clone();
        }
        let (mut row, mut batch) = build_target(&raw, work, false)?;
        if row["status"] == "indexed" {
            let id = row["batch"].as_str().unwrap_or("").to_string();
            if let Some(id) = loaded.and_then(|row| row["batch"].as_str()) {
                batch.between = store.facts(id)?.between()?;
            }
            let built = FactFile::build(&FactSource::from_row(&row, &batch)?)?;
            let before = match loaded.and_then(|row| row["batch"].as_str()) {
                Some(id) => store.facts(id)?.package_versions().clone(),
                None => PackageVersionsMap::new(),
            };
            let mut gaps = batch.gaps.clone();
            gaps.extend(moved_libraries(
                &rows,
                repo,
                &before,
                built.package_versions(),
            ));
            row["gaps"] = serde_json::to_value(gaps)?;
            facts.insert(id, Arc::new(built));
        }
        targets.push(row);
    }
    targets.extend(rows.into_iter().filter(|row| !is_replaced(row)));
    doc["targets"] = Value::Array(targets);
    Ok(Overlaid {
        store,
        view: doc,
        facts,
    })
}

/// A project that follows a branch uses the loaded version. Pin it to that, or it would look as if
/// it had moved to the draft already.
fn pin_to_loaded(view: &mut Value, repo: &str, commit: &Value, before: &Assessment) {
    let following: BTreeSet<(String, String)> = before
        .entries()
        .filter(|(list, _)| *list == "immediate")
        .map(|(_, entry)| project(entry))
        .collect();
    for row in view["targets"].as_array_mut().into_iter().flatten() {
        if is_evidence_row(row) || !following.contains(&project(row)) {
            continue;
        }
        if let Some(pins) = row["pins"].as_object_mut() {
            pins.insert(repo.to_string(), commit.clone());
        }
    }
}

/// Sorts projects by what the change does to them.
#[derive(Default)]
struct Answer {
    lists: BTreeMap<&'static str, Vec<Value>>,
}

/// Repositories that the summary names in each list.
const NAMED: usize = 5;

const LISTS: [&str; 6] = [
    "breaks",
    "may_break",
    "not_checked",
    "no_break_found",
    "already_breaks",
    "may_already_break",
];

/// What an answer says about one name.
fn brief(name: &Value) -> Value {
    let mut name = name.clone();
    if let Some(fields) = name.as_object_mut() {
        fields.remove("symbol");
    }
    name
}

impl Answer {
    /// A project that is behind may already have trouble with the loaded version. That isn't the
    /// change's doing, so keep the two apart.
    fn new(before: &Assessment, after: &Assessment, edited: &BTreeSet<String>) -> Self {
        let names = |entry: &Value| entry["names"].as_array().cloned().unwrap_or_default();
        let known: BTreeMap<(String, String), Vec<Value>> = before
            .entries()
            .map(|(_, entry)| (project(entry), names(entry)))
            .collect();
        let mut answer = Self::default();
        for (list, entry) in after.entries() {
            let known = known.get(&project(entry)).map_or(&[][..], Vec::as_slice);
            // Code that doesn't compile yet makes Linchpin less certain, which is no new trouble.
            let same = |a: &Value, b: &Value| {
                ["symbol", "change", "after"]
                    .iter()
                    .all(|key| a[*key] == b[*key])
            };
            let (new, old): (Vec<Value>, Vec<Value>) = names(entry).into_iter().partition(|n| {
                let symbol = n["symbol"].as_str().unwrap_or("");
                edited.contains(&symbol_join_key(symbol)) || !known.iter().any(|k| same(k, n))
            });
            let certain = |names: &[Value]| names.iter().any(|n| n["certain"] == true);
            let list = match list {
                "breaks" | "may_break" if certain(&new) => "breaks",
                "breaks" | "may_break" if !new.is_empty() => "may_break",
                "breaks" | "may_break" if after.is_unsure(entry) || old.is_empty() => "not_checked",
                "breaks" | "may_break" if certain(&old) => "already_breaks",
                "breaks" | "may_break" => "may_already_break",
                "no_break_found" => "no_break_found",
                _ => "not_checked",
            };
            let mut out = Map::new();
            for key in ["repo", "target", "uses_commit", "also_moves"] {
                if let Some(value) = entry.get(key) {
                    out.insert(key.to_string(), value.clone());
                }
            }
            if !new.is_empty() {
                out.insert("names".to_string(), new.iter().map(brief).collect());
            }
            if !old.is_empty() {
                let old = old.iter().map(|n| n["name"].clone()).collect();
                out.insert("changed_before".to_string(), old);
            }
            let rows = answer.lists.entry(list).or_default();
            rows.push(Value::Object(out));
        }
        answer
    }

    /// Projects in doubt, compiled with the change. Moves each to the list where it belongs, and
    /// returns how many Go settled. `clears` says whether nothing else about a project is open.
    fn settled(&mut self, verdicts: Vec<Verdict>, clears: impl Fn(&Value) -> bool) -> usize {
        let mut settled = 0;
        let doubts = self.lists.remove("may_break").unwrap_or_default();
        for (mut entry, verdict) in doubts.into_iter().zip(verdicts) {
            let list = match verdict {
                Verdict::Compiles => {
                    let cleared = clears(&entry);
                    if let Some(fields) = entry.as_object_mut() {
                        fields.remove("names");
                    }
                    entry["compiled"] = json!(true);
                    settled += usize::from(cleared);
                    if cleared {
                        "no_break_found"
                    } else {
                        "not_checked"
                    }
                }
                Verdict::Breaks { count, first } => {
                    entry["errors"] = json!(first);
                    entry["error_count"] = json!(count);
                    settled += 1;
                    "breaks"
                }
                Verdict::Open(why) => {
                    entry["not_settled"] = json!(why);
                    "may_break"
                }
            };
            self.lists.entry(list).or_default().push(entry);
        }
        settled
    }

    fn repos(&self, list: &str) -> BTreeSet<&str> {
        let rows = self.lists.get(list).into_iter().flatten();
        rows.filter_map(|row| row["repo"].as_str()).collect()
    }

    fn summary(&self) -> String {
        let say = |list: &str, what: &str| {
            let repos = self.repos(list);
            let first: Vec<&str> = repos.iter().take(NAMED).copied().collect();
            let more = match repos.len().saturating_sub(NAMED) {
                0 => String::new(),
                more => format!(" and {more} more"),
            };
            (!repos.is_empty()).then(|| format!("{what}: {}{more}.", first.join(", ")))
        };
        let breaks = say("breaks", "Stops compiling because of this change");
        let nothing = || "Nothing is certain to stop compiling because of this change.".to_string();
        let mut parts = vec![breaks.unwrap_or_else(nothing)];
        parts.extend(self.lists.get("breaks").and_then(|rows| first_to_fix(rows)));
        parts.extend(say("may_break", "May stop compiling"));
        parts.extend(say("not_checked", "Could not be checked"));
        parts.extend(say(
            "already_breaks",
            "Doesn't compile with the loaded version either",
        ));
        parts.extend(say(
            "may_already_break",
            "Uses something that the loaded version has changed, and nothing of your change",
        ));
        parts.join(" ")
    }
}

/// Which projects in `view` stop compiling when they move to the code in a folder.
pub fn breaks(store: &dyn Store, opts: &BreaksOptions, scope: &AuthorizedScope) -> Result<Value> {
    check_bounds(1, opts.limit)?;
    let view = store.resolve_view_name(&opts.view)?;
    let visible = scoped_view(store, &view, scope)?;
    let visible = visible["targets"].as_array().cloned().unwrap_or_default();
    let names = store.repos()?;
    let folder = opts
        .folder
        .canonicalize()
        .map_err(|e| usage(format!("cannot open {}: {e}", opts.folder.display())))?;

    let desk = Desk::open(&folder)?;
    let work = desk.path.clone();
    let tools = LoadOptions {
        name: DRAFT.to_string(),
        repos: Vec::new(),
        work_dir: work.clone(),
        jobs: 1,
        timeout_secs: opts.timeout_secs,
        scip_go: opts.scip_go.clone(),
        scip_typescript: None,
    };
    let shop = Workshop::open(&tools, work.clone())?;
    let source = Source {
        name: DRAFT.to_string(),
        repo: RepoName::parse("draft/draft")?,
        url: String::new(),
        reference: None,
    };
    copy_files(&shop, &folder, &work, &shop.source_dir(&source, NO_COMMIT))
        .map_err(|why| usage(format!("cannot read {} with Git: {why}", folder.display())))?;
    let snapshot = shop
        .snapshot(0, &source, NO_COMMIT, |language, _| {
            language == Language::Go
        })
        .map_err(LinchpinError::Io)?;
    if snapshot.modules.is_empty() {
        return Err(usage("this folder has no Go code"));
    }
    let modules: BTreeSet<&str> = snapshot.modules.iter().map(|m| m.path.as_str()).collect();
    // What the caller can see is printed with names. Everything below needs keys.
    let repo = match &opts.repo {
        Some(repo) => names.key(repo),
        None => names.key(&find_repo(&visible, &modules)?),
    };
    let shown = names.name(&repo);
    if !visible.iter().any(|row| row["repo"] == shown.as_str()) {
        return Err(LinchpinError::NotFound(shown));
    }

    let mut loaded = Investigation::open(store, &view, opts.limit, scope)?;
    let before = assess(&mut loaded, &repo)?;
    let mut draft = lay_over(store, &view, &repo, &source, &snapshot, &work)?;
    let commit = loaded.owners.get(&repo).cloned().flatten();
    pin_to_loaded(&mut draft.view, &repo, &json!(commit), &before);
    let mut merged = Investigation::open(&draft, DRAFT, opts.limit, scope)?;
    let after = assess(&mut merged, &repo)?;
    let edited = changed_names(&loaded, &merged, &repo)?;

    let problems: Vec<Value> = snapshot
        .modules
        .iter()
        .filter_map(|module| {
            let why = match &module.map {
                Ok(map) => map.problem.as_ref()?,
                Err(why) => why,
            };
            Some(json!({"folder": module.folder, "problem": why}))
        })
        .collect();

    let mut answer = Answer::new(&before, &after, &edited);
    let (mut compiled, mut settled) = (0, 0);
    // The compiler sees all of a project, so ask it only for a caller who may see all of it too.
    if opts.compile && scope.is_unrestricted() && merged.denied_nodes.is_empty() {
        let doubt = |entry: &Value| -> Doubt {
            let rows = merged.kept_rows.iter();
            let mut rows = rows.filter(|row| !is_evidence_row(row));
            let row = rows.find(|row| project(row) == project(entry));
            let names = entry["names"].as_array().into_iter().flatten();
            let files: Option<Vec<Vec<String>>> = names
                .map(|name| serde_json::from_value(name[ALL_FILES].clone()).ok())
                .collect();
            Doubt {
                row: row.cloned().unwrap_or_default(),
                files: files.map(|files| files.into_iter().flatten().collect()),
            }
        };
        let doubts = answer.lists.get("may_break").into_iter().flatten();
        let doubts: Vec<Doubt> = doubts.map(doubt).collect();
        let library = Library {
            repo: &repo,
            loaded_commit: commit.as_deref(),
            edited: shop.source_dir(&source, NO_COMMIT),
        };
        let time = Duration::from_secs(opts.timeout_secs);
        let verdicts = settle(store, &shop, &work, &library, &doubts, time)?;
        compiled = doubts.len();
        settled = answer.settled(verdicts, |entry| !after.is_unsure(entry));
    }
    let mut result = merged.summary();
    result["repo"] = json!(repo);
    result["view"] = json!(opts.view);
    result["compared_with_commit"] = json!(commit);
    result["changed_names"] = json!(edited.len());
    result["summary"] = json!(answer.summary());
    result["checked"] = after.checked(compiled, settled);
    result["does_not_compile"] = json!(problems);
    for list in LISTS {
        let mut rows = answer.lists.remove(list).unwrap_or_default();
        rows.iter_mut().for_each(hide_files);
        result[list] = Value::Array(rows);
    }
    Ok(merged.names.render(result))
}

/// What to say about projects that stop compiling only because a library they use does. The library
/// needs a new version before they can move.
fn first_to_fix(breaks: &[Value]) -> Option<String> {
    let list = |entry: &Value, key: &str| entry[key].as_array().cloned().unwrap_or_default();
    let mut waiting = BTreeSet::new();
    let mut libraries: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for entry in breaks {
        // Each reason is a library, or null for the project's own code.
        let mut reasons: Vec<Value> = Vec::new();
        for name in list(entry, "names") {
            if name["through"].is_null() {
                reasons.extend((name["certain"] == true).then_some(Value::Null));
            }
            let through = list(&name, "through").into_iter();
            let certain = through.filter(|library| library["certain"] == true);
            reasons.extend(certain.map(|library| library["library"].clone()));
        }
        reasons.extend(list(entry, "errors").iter().map(|e| e["library"].clone()));
        let names: Option<Vec<&str>> = reasons.iter().map(Value::as_str).collect();
        let repo = entry["repo"].as_str().unwrap_or_default();
        for name in names.into_iter().flatten() {
            waiting.insert(repo);
            libraries.entry(name.to_string()).or_default().insert(repo);
        }
    }
    let mut libraries: Vec<_> = libraries.into_iter().collect();
    libraries.sort_by_key(|(name, repos)| (Reverse(repos.len()), name.clone()));
    let more = match libraries.len().saturating_sub(NAMED) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    let named = libraries.iter().take(NAMED);
    let named: Vec<String> = named
        .map(|(name, repos)| format!("{name} ({})", repos.len()))
        .collect();
    (!named.is_empty()).then(|| {
        format!(
            "Of these, {} only because of a library in between. Libraries that need a change \
             first, with how many projects wait for each: {}{more}.",
            waiting.len(),
            named.join(", ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_libraries_to_change_first_are_those_that_alone_break_a_project() {
        let own = |certain: bool| json!({"certain": certain});
        let through = |library: &str, certain: bool| json!({"certain": certain, "through": [{"library": library, "certain": certain}]});
        let names = |repo: &str, names: &[Value]| json!({"repo": repo, "names": names});
        let errors = |repo: &str, library: Value| {
            json!({
                "repo": repo, "names": [through("ex/doubt", false)],
                "errors": [{"file": "a.go", "library": library}],
            })
        };
        assert_eq!(first_to_fix(&[]), None);
        // Its own code needs a change in any case.
        for entry in [
            names("a", &[own(true), through("ex/a", true)]),
            errors("b", Value::Null),
        ] {
            assert_eq!(first_to_fix(&[entry]), None);
        }
        let all = [
            names("a", &[own(true)]),
            names(
                "b",
                &[own(false), through("ex/z", true), through("ex/a", true)],
            ),
            names("c", &[through("ex/z", true), through("ex/doubt", false)]),
            errors("d", json!("ex/b")),
        ];
        let said = "Of these, 3 only because of a library in between. Libraries that need a \
                    change first, with how many projects wait for each: ex/z (2), ex/a (1), \
                    ex/b (1).";
        assert_eq!(first_to_fix(&all).as_deref(), Some(said));
        let many: Vec<Value> = (0..NAMED + 2)
            .map(|n| through(&format!("ex/{n}"), true))
            .collect();
        let said = first_to_fix(&[names("a", &many)]).unwrap();
        assert!(said.ends_with(" (1) and 2 more."), "{said}");
    }
    use crate::artifact_store::ArtifactStore;
    use crate::store::SQLiteStore;

    #[test]
    fn a_draft_adds_one_view_to_a_store_and_changes_nothing() {
        let store = SQLiteStore::open_memory().unwrap();
        let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
        crate::ingestion::ingest(&store, &examples.join("demo.json"), None).unwrap();
        let demo = store.view("demo").unwrap();
        let batches: Vec<String> = demo["targets"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| Some(row["batch"].as_str()?.to_string()))
            .collect();
        let draft = Overlaid {
            store: &store,
            view: json!({"view": DRAFT}),
            facts: BTreeMap::from([("ours".to_string(), store.facts(&batches[0]).unwrap())]),
        };
        // The files that a map leaves out come from the draft too, if it has the map.
        let left_out = SkippedFileRecord {
            path: "a_windows.go".into(),
            ..SkippedFileRecord::default()
        };
        let batch = Batch {
            skipped_files: vec![left_out],
            ..Batch::default()
        };
        let source = FactSource::from_row(&demo["targets"][0], &batch).unwrap();
        let facts = Arc::new(FactFile::build(&source).unwrap());
        let changed = Overlaid {
            store: &store,
            view: json!({}),
            facts: BTreeMap::from([("ours".to_string(), facts)]),
        };
        assert_eq!(*changed.skipped_files("ours").unwrap(), batch.skipped_files);
        assert!(changed.skipped_files(&batches[0]).unwrap().is_empty());

        assert_eq!(draft.view(DRAFT).unwrap()["view"], DRAFT);
        assert_eq!(draft.view("demo").unwrap(), demo);
        assert_eq!(draft.list_views().unwrap(), ["demo"]);
        assert_eq!(draft.resolve_view_name("demo").unwrap(), "demo");
        assert!(draft.resolve_view_name("absent").is_err());

        // The store knows which of its batches have a name. Ours could have any.
        let quote = "scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().";
        let quote = [quote.to_string()];
        let mut expected = store.candidates(&batches, &quote, true).unwrap();
        assert!(!expected.is_empty() && expected.len() < batches.len());
        expected.push("ours".to_string());
        expected.sort();
        let all = [&batches[..], &["ours".to_string()]].concat();
        assert_eq!(draft.candidates(&all, &quote, true).unwrap(), expected);

        // So is the text of loaded files. Two of these are too large to keep.
        let dir = tempfile::TempDir::new().unwrap();
        fs::write(dir.path().join("main.go"), "package app").unwrap();
        for large in ["a.go", "b.go"] {
            fs::write(dir.path().join(large), "a".repeat(11 << 20)).unwrap();
        }
        store.put_text("app", "abc", dir.path()).unwrap();
        assert_eq!(draft.text("app", "abc").unwrap(), Some(2));
        assert_eq!(draft.text("app", "other").unwrap(), None);

        // Warnings of the store count for the draft too.
        let dir = tempfile::TempDir::new().unwrap();
        let write = |file: &str, text: Value| {
            fs::write(dir.path().join(file), text.to_string()).unwrap();
        };
        let vague = json!({"name": "bad", "version": "^1.0.0"});
        write(
            "npm.json",
            json!({"name": "app", "version": "1.0.0", "dependencies": {"bad": vague}}),
        );
        write(
            "gaps.json",
            json!({"view": "gaps", "targets": [], "supply": {"npm": "npm.json"}}),
        );
        let warns = ArtifactStore::open(&dir.path().join("gaps.json")).unwrap();
        let batch = warns.view("gaps").unwrap()["targets"][0]["batch"].clone();
        warns.facts(batch.as_str().unwrap()).unwrap();
        let over = Overlaid {
            store: &warns,
            view: json!({}),
            facts: BTreeMap::new(),
        };
        assert_eq!(over.extra_gaps().len(), 1);

        assert!(draft.publish("new", &demo, &BTreeMap::new()).is_err());
        assert!(draft.set_pointer("main", "demo", None).is_err());
        assert!(draft.rollback_pointer("main", None).is_err());
        assert_eq!(store.list_views().unwrap(), ["demo"]);
    }
}

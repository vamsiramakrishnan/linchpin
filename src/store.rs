//! The catalog: views, atomic view pointers (B7), repo names, and which fact file holds each
//! batch. The facts themselves are in immutable files (`crate::facts`), which every store answers
//! queries from in the same way.

use crate::blobs::FactFiles;
use crate::facts::{FactFile, FactSource};
use crate::model::{
    canonical, directory_key, part, Batch, Edge, Gap, LinchpinError, PackageVersionsMap, Result,
    SkippedFileRecord, SymbolMeta,
};
use crate::repos::{RepoDirectory, RepoName, RepoRecord};
use jiff::Timestamp;
use r2d2::{ManageConnection, Pool};
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionStats {
    pub decoded_targets: Vec<[String; 2]>,
    pub durable_graph: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PointerInfo {
    pub alias: String,
    pub old_view: Option<String>,
    pub view: String,
    pub updated_at: String,
}

fn no_text() -> LinchpinError {
    LinchpinError::Usage("this store keeps no text".to_string())
}

pub trait Store: Send + Sync {
    fn publish(
        &self,
        name: &str,
        manifest: &Value,
        batches: &BTreeMap<String, Batch>,
    ) -> Result<()>;
    fn view(&self, name: &str) -> Result<Value>;
    /// Every repo this store has seen, with all its names.
    fn repos(&self) -> Result<RepoDirectory>;
    fn list_views(&self) -> Result<Vec<String>>;
    fn resolve_view_name(&self, name: &str) -> Result<String>;
    fn set_pointer(
        &self,
        alias: &str,
        view_name: &str,
        expected_view: Option<&str>,
    ) -> Result<PointerInfo>;
    fn get_pointer(&self, alias: &str) -> Result<PointerInfo>;
    fn rollback_pointer(&self, alias: &str, target_view: Option<&str>) -> Result<PointerInfo>;
    /// The facts of one batch. An unknown batch is an error, never an empty answer.
    fn facts(&self, batch_id: &str) -> Result<Arc<FactFile>>;

    /// The batches among `batch_ids`, each once and in order, that may hold an edge leaving one of
    /// `nodes` (arriving, when `reverse`) or metadata about one. It may name too many, but leaving
    /// one out hides facts.
    fn candidates(
        &self,
        batch_ids: &[String],
        _nodes: &[String],
        _reverse: bool,
    ) -> Result<Vec<String>> {
        Ok(distinct(batch_ids))
    }

    /// Edges leaving one of `nodes`, or arriving at one when `reverse`, sorted by source, kind,
    /// destination, proof and batch.
    fn lookup(
        &self,
        batch_ids: &[String],
        nodes: &[String],
        reverse: bool,
        kinds: Option<&[&str]>,
        limit: usize,
    ) -> Result<Vec<(String, Edge)>> {
        if nodes.is_empty() || kinds == Some(&[]) || limit == 0 {
            return Ok(Vec::new());
        }
        let mut found = Vec::new();
        for id in self.candidates(batch_ids, nodes, reverse)? {
            let edges = self.facts(&id)?.lookup(nodes, reverse, kinds)?;
            found.extend(edges.into_iter().map(|e| (id.clone(), e)));
        }
        Ok(first_edges(found, limit))
    }

    /// Returns distinct observed SCIP versions per `(scheme, manager, package_name)` referenced
    /// in a single consumer batch (used for C-3 multi-version disambiguation).
    fn batch_package_versions(&self, batch_id: &str) -> Result<PackageVersionsMap> {
        Ok(self.facts(batch_id)?.package_versions().clone())
    }

    fn symbol_meta_by_join_keys(
        &self,
        batch_ids: &[String],
        join_keys: &[String],
    ) -> Result<Vec<(String, SymbolMeta)>> {
        let keys: BTreeSet<&String> = join_keys.iter().collect();
        collect(self, &self.candidates(batch_ids, join_keys, false)?, |f| {
            let found = keys.iter().map(|key| f.symbol_meta(key));
            found.filter_map(Result::transpose).collect()
        })
    }

    fn symbol_meta_by_enclosing(
        &self,
        batch_ids: &[String],
        enclosing_types: &[String],
    ) -> Result<Vec<(String, SymbolMeta)>> {
        let types = enclosing_types.iter().map(String::as_str).collect();
        let ids = self.candidates(batch_ids, enclosing_types, false)?;
        collect(self, &ids, |f| f.symbol_metas_by_enclosing(&types))
    }

    /// This and the next method open every batch, because the directory lists only packages.
    fn symbol_meta_by_method_names(
        &self,
        batch_ids: &[String],
        method_names: &[String],
    ) -> Result<Vec<(String, SymbolMeta)>> {
        let names: BTreeSet<&String> = method_names.iter().collect();
        collect(self, &distinct(batch_ids), |f| {
            let mut out = Vec::new();
            for name in &names {
                out.extend(f.symbol_metas_by_method(name)?);
            }
            out.sort_by(|a, b| a.join_key.cmp(&b.join_key));
            Ok(out)
        })
    }

    fn symbol_meta_with_embeds(&self, batch_ids: &[String]) -> Result<Vec<(String, SymbolMeta)>> {
        collect(
            self,
            &distinct(batch_ids),
            FactFile::symbol_metas_with_embeds,
        )
    }

    fn symbol_meta_by_files(
        &self,
        batch_ids: &[String],
        file_nodes: &[String],
    ) -> Result<Vec<(String, SymbolMeta)>> {
        let files = file_nodes.iter().map(String::as_str).collect();
        let ids = self.candidates(batch_ids, file_nodes, false)?;
        collect(self, &ids, |f| f.symbol_metas_by_file(&files))
    }

    /// The files that a batch's map leaves out.
    fn skipped_files(&self, batch_id: &str) -> Result<Arc<Vec<SkippedFileRecord>>> {
        Ok(Arc::new(self.facts(batch_id)?.skipped_files().to_vec()))
    }

    /// Returns unique indexed target rows across immutable views matching `(repo, commit)`
    /// (1a lookup seam for Decision A2 exact-commit pin verification before 1b catalog).
    fn find_indexed_targets_for_commit(&self, _repo: &str, _commit: &str) -> Result<Vec<Value>> {
        Ok(Vec::new())
    }
    /// Keep the text of every file in `dir`, which holds this commit. `repo` is a repo's key.
    fn put_text(&self, _repo: &str, _commit: &str, _dir: &Path) -> Result<()> {
        Err(no_text())
    }
    /// How many files of a commit are missing from its text. `None` if no text was loaded.
    fn text(&self, _repo: &str, _commit: &str) -> Result<Option<u32>> {
        Ok(None)
    }
    /// The pieces of a commit's text that may hold all of `slots`, in the order of their files.
    fn text_candidates(&self, _repo: &str, _commit: &str, _slots: &[usize]) -> Result<Vec<String>> {
        Err(no_text())
    }
    fn text_piece(&self, sha256: &str) -> Result<Vec<u8>> {
        Err(LinchpinError::Storage(format!("no text file {sha256}")))
    }
    fn extra_gaps(&self) -> Vec<Gap> {
        Vec::new()
    }
    fn execution_stats(&self) -> Option<ExecutionStats> {
        None
    }
}

fn distinct(ids: &[String]) -> Vec<String> {
    let ids: BTreeSet<&String> = ids.iter().collect();
    ids.into_iter().cloned().collect()
}

/// What `read` finds in each batch, with the batch it came from.
fn collect<T>(
    store: &(impl Store + ?Sized),
    batch_ids: &[String],
    read: impl Fn(&FactFile) -> Result<Vec<T>>,
) -> Result<Vec<(String, T)>> {
    let mut out = Vec::new();
    for id in batch_ids {
        let found = read(&*store.facts(id)?)?;
        out.extend(found.into_iter().map(|t| (id.clone(), t)));
    }
    Ok(out)
}

/// The first `limit` edges by source, kind, destination, proof and batch.
fn first_edges(mut edges: Vec<(String, Edge)>, limit: usize) -> Vec<(String, Edge)> {
    fn ends(e: &(String, Edge)) -> (&str, &str, &str) {
        (&e.1.src, &e.1.kind, &e.1.dst)
    }
    edges.sort_unstable_by(|a, b| ends(a).cmp(&ends(b)));
    // Comparing proofs is slow, so only edges with equal ends that may be returned pay for it.
    let last = limit.checked_sub(1).and_then(|i| edges.get(i));
    if let Some(end) = last.map(|last| edges.partition_point(|e| ends(e) <= ends(last))) {
        edges.truncate(end);
    }
    for same in edges.chunk_by_mut(|a, b| ends(a) == ends(b)) {
        same.sort_by_cached_key(|(id, e)| (canonical(&e.proof), id.clone()));
    }
    edges.truncate(limit);
    edges
}

fn validate_alias(alias: &str) -> Result<()> {
    if alias.contains('/') || alias.contains('\\') || part(alias)? != alias {
        return Err(LinchpinError::Usage(format!(
            "invalid pointer alias: {alias:?}"
        )));
    }
    Ok(())
}

pub struct SQLiteStore {
    pool: Pool<SqliteConnectionManager>,
    files: FactFiles,
    /// The repos and commits that each view has a map of, by the view's name. A view never changes,
    /// so each is read once.
    mapped: Mutex<BTreeMap<String, MappedCommits>>,
}

type MappedCommits = Arc<BTreeSet<(String, String)>>;

/// The repos and commits that a view has a map of. This skips the lists of files, which are nearly
/// all of a view.
fn mapped_commits(body: &str) -> Result<MappedCommits> {
    #[derive(Deserialize)]
    struct View {
        #[serde(default)]
        targets: Vec<Target>,
    }
    #[derive(Deserialize)]
    struct Target {
        repo: Option<String>,
        commit: Option<String>,
        status: Option<String>,
    }
    let view: View = serde_json::from_str(body)?;
    let mapped = view.targets.into_iter();
    let mapped = mapped.filter(|target| target.status.as_deref() == Some("indexed"));
    let commits = mapped.filter_map(|target| Some((target.repo?, target.commit?)));
    Ok(Arc::new(commits.collect()))
}

impl SQLiteStore {
    pub fn open(path: &str) -> Result<Self> {
        let is_uri = path.starts_with("file:");
        let is_ro = if is_uri {
            let parsed = url::Url::parse(path)
                .map_err(|e| LinchpinError::Usage(format!("invalid SQLite URI {path:?}: {e}")))?;
            parsed.query_pairs().any(|(k, v)| k == "mode" && v == "ro")
        } else {
            false
        };
        let mut flags = OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if is_uri {
            flags |= OpenFlags::SQLITE_OPEN_URI;
        }
        flags |= if is_ro {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        } else {
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE
        };
        let manager = SqliteConnectionManager::file(path)
            .with_flags(flags)
            .with_init(move |conn| {
                conn.busy_timeout(std::time::Duration::from_secs(20))?;
                conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA cache_size = -16384; PRAGMA temp_store = MEMORY;")?;
                let mode = if is_ro {
                    "PRAGMA query_only = ON;"
                } else {
                    "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;"
                };
                conn.execute_batch(mode)?;
                Ok(())
            });
        let mut first = manager.connect()?;
        if is_ro {
            is_new_database(&*first.transaction()?)?;
        } else {
            ensure_schema(&mut first)?;
        }
        // SQLite's own answer, because a `file:` URI can spell a path in many ways.
        let database = first.path().filter(|p| !p.is_empty()).map(Path::new);
        let files = FactFiles::new(database);
        let pool = Pool::builder()
            .max_size(8)
            .min_idle(Some(1))
            .build(manager)
            .map_err(|e| LinchpinError::Storage(format!("sqlite pool error: {e}")))?;
        drop(first);
        Ok(Self {
            pool,
            files,
            mapped: Mutex::default(),
        })
    }

    pub fn open_memory() -> Result<Self> {
        let manager = SqliteConnectionManager::memory()
            .with_init(|conn| conn.execute_batch("PRAGMA foreign_keys = ON;"));
        let pool = Pool::builder()
            .max_size(1)
            .build(manager)
            .map_err(|e| LinchpinError::Storage(format!("sqlite pool error: {e}")))?;
        ensure_schema(
            &mut *pool
                .get()
                .map_err(|e| LinchpinError::Storage(format!("sqlite pool error: {e}")))?,
        )?;
        Ok(Self {
            pool,
            files: FactFiles::new(None),
            mapped: Mutex::default(),
        })
    }

    fn mapped_in(&self, conn: &Connection, view: &str) -> Result<MappedCommits> {
        let lock = || {
            let poisoned = |_| LinchpinError::Storage("view lock poisoned".to_string());
            self.mapped.lock().map_err(poisoned)
        };
        if let Some(commits) = lock()?.get(view) {
            return Ok(commits.clone());
        }
        let commits = mapped_commits(&view_body(conn, view)?)?;
        lock()?.insert(view.to_string(), commits.clone());
        Ok(commits)
    }

    /// The name of the file that holds a batch's facts.
    fn fact_file(&self, batch_id: &str) -> Result<String> {
        let sql = "SELECT facts_sha256 FROM batches WHERE id = ?";
        query_opt(&*self.conn()?, sql, batch_id)?
            .ok_or_else(|| LinchpinError::Storage(format!("unknown batch {batch_id}")))
    }

    fn write_facts(&self, id: &str, manifest: &Value, batch: &Batch) -> Result<WrittenBatch> {
        let targets = manifest["targets"].as_array().into_iter().flatten();
        let row = { targets }
            .find(|t| t["batch"] == id)
            .ok_or_else(|| LinchpinError::Usage(format!("no target uses batch {id}")))?;
        let facts = FactFile::build(&FactSource::from_row(row, batch)?)?;
        let encoded = facts.encode()?;
        // Read it back as a later query will, since the batch is gone once this returns.
        if FactFile::verify(&encoded.bytes, &encoded.sha256)? != facts {
            return Err(LinchpinError::Storage(format!(
                "fact file for {id} does not hold what was written"
            )));
        }
        self.files.put(&encoded)?;
        Ok(WrittenBatch {
            batch: id.to_string(),
            directory: facts.directory_keys()?,
            sha256: encoded.sha256,
        })
    }

    fn conn(&self) -> Result<r2d2::PooledConnection<SqliteConnectionManager>> {
        self.pool
            .get()
            .map_err(|e| LinchpinError::Storage(format!("sqlite pool error: {e}")))
    }
}

fn query_opt<T: rusqlite::types::FromSql>(
    conn: &Connection,
    sql: &str,
    p: &str,
) -> Result<Option<T>> {
    Ok(conn.query_row(sql, [p], |r| r.get(0)).optional()?)
}

/// Written to `PRAGMA user_version`. Raise it whenever stored IDs or tables change.
const SCHEMA_VERSION: i64 = 6;

/// Whether the database is new and needs its tables. One that another version wrote is refused:
/// its IDs differ, so queries would miss facts without saying so.
fn is_new_database(conn: &Connection) -> Result<bool> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version == SCHEMA_VERSION {
        return Ok(false);
    }
    let objects: i64 = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
    if version == 0 && objects == 0 {
        return Ok(true);
    }
    Err(LinchpinError::Usage(format!(
        "database has format {version}, this linchpin needs {SCHEMA_VERSION}. \
         Move it away and ingest your manifests again"
    )))
}

fn ensure_schema(conn: &mut Connection) -> Result<()> {
    // Read in a transaction, or a table that another process creates meanwhile could make a good
    // database look like one with an unknown format.
    if !is_new_database(&*conn.transaction()?)? {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    // Another process may have created the tables while this one waited for the lock.
    if !is_new_database(&tx)? {
        return Ok(());
    }
    tx.execute_batch(
        "CREATE TABLE batches(id TEXT PRIMARY KEY, facts_sha256 TEXT NOT NULL);
         -- Which batches to open for a package, repo or other node (`FactFile::directory_keys`).
         CREATE TABLE directory(
             key TEXT NOT NULL,
             reverse INTEGER NOT NULL,
             batch TEXT NOT NULL REFERENCES batches(id),
             PRIMARY KEY (key, reverse, batch)
         ) WITHOUT ROWID;
         CREATE TABLE views(name TEXT PRIMARY KEY, body TEXT NOT NULL);
         CREATE TABLE view_pointers(
             alias TEXT PRIMARY KEY,
             view_name TEXT NOT NULL REFERENCES views(name),
             updated_at TEXT NOT NULL
         );
         CREATE TABLE pointer_history(
             seq INTEGER PRIMARY KEY AUTOINCREMENT,
             alias TEXT NOT NULL,
             old_view TEXT,
             new_view TEXT NOT NULL,
             updated_at TEXT NOT NULL
         );
         CREATE TABLE repos(
             repo_key TEXT PRIMARY KEY,
             host TEXT NOT NULL,
             host_repo_id TEXT,
             path TEXT NOT NULL,
             -- The key this repo got with its ID. NULL if it had an ID from the start or has none.
             new_key TEXT REFERENCES repos(repo_key),
             UNIQUE (host, host_repo_id)
         );
         CREATE TABLE repo_aliases(
             host TEXT NOT NULL,
             path TEXT NOT NULL,
             repo_key TEXT NOT NULL REFERENCES repos(repo_key),
             active INTEGER NOT NULL,
             PRIMARY KEY (host, path, repo_key)
         ) WITHOUT ROWID;
         CREATE UNIQUE INDEX one_holder ON repo_aliases(host, path) WHERE active = 1;
         CREATE TABLE texts(
             repo_key TEXT NOT NULL,
             commit_sha TEXT NOT NULL,
             left_out INTEGER NOT NULL,
             PRIMARY KEY (repo_key, commit_sha)
         ) WITHOUT ROWID;
         -- Which letters each piece of text has (`text::may_hold`). Commits share pieces.
         CREATE TABLE text_pieces(sha256 TEXT PRIMARY KEY, slots BLOB NOT NULL);
         CREATE TABLE text_order(
             repo_key TEXT NOT NULL,
             commit_sha TEXT NOT NULL,
             position INTEGER NOT NULL,
             sha256 TEXT NOT NULL REFERENCES text_pieces(sha256),
             PRIMARY KEY (repo_key, commit_sha, position),
             FOREIGN KEY (repo_key, commit_sha) REFERENCES texts(repo_key, commit_sha)
         ) WITHOUT ROWID;",
    )?;
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.commit()?;
    Ok(())
}

/// Record the names a manifest gives its repos. A name that another repo had moves to the new
/// one. The old row stays, so the old repo's past names can still be hidden from callers.
///
/// A name moves one way only. Grants follow names, so if an old manifest took one back, callers
/// granted the repo that has it now would see the other repo instead.
fn save_repos(conn: &Connection, manifest: &Value) -> Result<()> {
    let Some(repos) = manifest.get("repos") else {
        return Ok(());
    };
    for r in Vec::<RepoRecord>::deserialize(repos)? {
        let taken: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM repo_aliases
                            WHERE host = ?1 AND path = ?2 AND repo_key <> ?3 AND active = 1)",
            params![r.host, r.path, r.repo_key],
            |row| row.get(0),
        )?;
        let had_it: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM repo_aliases
                            WHERE host = ?1 AND path = ?2 AND repo_key = ?3)",
            params![r.host, r.path, r.repo_key],
            |row| row.get(0),
        )?;
        let name = RepoName::new(&r.host, &r.path)?;
        // Without an ID, a name always gives the same key. So another repo that has it has an ID.
        if taken && r.host_repo_id.is_none() {
            return Err(LinchpinError::Usage(format!(
                "{name} was ingested with a host_repo_id. Give it in this manifest too"
            )));
        }
        if taken && had_it {
            return Err(LinchpinError::Usage(format!(
                "{name} is the name of another repo now. If this manifest is old, use the \
                 name the repo has today"
            )));
        }
        conn.execute(
            "INSERT INTO repos(repo_key, host, host_repo_id, path) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(repo_key) DO UPDATE SET path = excluded.path",
            params![r.repo_key, r.host, r.host_repo_id, r.path],
        )?;
        if let Some(old_key) = &r.old_key {
            // Two manifests may each give the repo its ID at once. Only the first is right about
            // which repo the old rows belong to.
            let updated = conn.execute(
                "UPDATE repos SET new_key = ?1
                 WHERE repo_key = ?2 AND (new_key IS NULL OR new_key = ?1)",
                params![r.repo_key, old_key],
            )?;
            if updated == 0 {
                return Err(LinchpinError::Usage(format!(
                    "another ingest gave {name} a different host_repo_id. Run this one again"
                )));
            }
        }
        conn.execute(
            "UPDATE repo_aliases SET active = 0 WHERE host = ?1 AND path = ?2 AND repo_key <> ?3",
            params![r.host, r.path, r.repo_key],
        )?;
        conn.execute(
            "INSERT INTO repo_aliases(host, path, repo_key, active) VALUES (?1, ?2, ?3, 1)
             ON CONFLICT DO UPDATE SET active = 1",
            params![r.host, r.path, r.repo_key],
        )?;
    }
    Ok(())
}

fn verify_view_batches(conn: &Connection, view_name: &str) -> Result<()> {
    let body: String = query_opt(conn, "SELECT body FROM views WHERE name = ?", view_name)?
        .ok_or_else(|| LinchpinError::NotFound(view_name.to_string()))?;
    let manifest: Value = serde_json::from_str(&body)?;
    for target in manifest
        .get("targets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(bid) = target.get("batch").and_then(Value::as_str) {
            if query_opt::<i64>(conn, "SELECT 1 FROM batches WHERE id = ?", bid)?.is_none() {
                return Err(LinchpinError::Usage(format!(
                    "view {view_name:?} references missing batch {bid}"
                )));
            }
        }
    }
    Ok(())
}

fn swap_pointer(
    conn: &Connection,
    alias: &str,
    view_name: &str,
    expected_view: Option<&str>,
) -> Result<PointerInfo> {
    verify_view_batches(conn, view_name)?;
    if query_opt::<i64>(conn, "SELECT 1 FROM views WHERE name = ?", alias)?.is_some() {
        return Err(LinchpinError::Usage(format!(
            "pointer alias collides with immutable view name: {alias:?}"
        )));
    }
    let old: Option<String> = query_opt(
        conn,
        "SELECT view_name FROM view_pointers WHERE alias = ?",
        alias,
    )?;
    if let Some(expected) = expected_view {
        if old.as_deref() != Some(expected) {
            return Err(LinchpinError::Usage(format!(
                "CAS mismatch for {alias:?}: expected {expected:?}, found {old:?}"
            )));
        }
    }
    let ts = format!("{:.6}", Timestamp::now());
    conn.execute(
        "INSERT INTO view_pointers(alias, view_name, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(alias) DO UPDATE SET view_name=excluded.view_name, updated_at=excluded.updated_at",
        params![alias, view_name, ts],
    )?;
    conn.execute(
        "INSERT INTO pointer_history(alias, old_view, new_view, updated_at) VALUES (?, ?, ?, ?)",
        params![alias, old, view_name, ts],
    )?;
    Ok(PointerInfo {
        alias: alias.to_string(),
        old_view: old,
        view: view_name.to_string(),
        updated_at: ts,
    })
}

fn view_body(conn: &Connection, name: &str) -> Result<String> {
    query_opt(conn, "SELECT body FROM views WHERE name = ?", name)?
        .ok_or_else(|| LinchpinError::NotFound(name.to_string()))
}

/// Whether view `name` already holds exactly `body`. A name in use for anything else is an error.
fn is_published(conn: &Connection, name: &str, body: &str) -> Result<bool> {
    if query_opt::<i64>(conn, "SELECT 1 FROM view_pointers WHERE alias = ?", name)?.is_some() {
        return Err(LinchpinError::Usage(format!(
            "immutable view name collides with existing pointer alias: {name:?}"
        )));
    }
    match query_opt::<String>(conn, "SELECT body FROM views WHERE name = ?", name)? {
        Some(existing) if existing == body => Ok(true),
        Some(_) => Err(LinchpinError::Usage(format!(
            "immutable view already exists: {name}"
        ))),
        None => Ok(false),
    }
}

/// A batch whose fact file is stored and which the catalog does not list yet.
struct WrittenBatch {
    batch: String,
    sha256: String,
    directory: BTreeSet<(String, bool)>,
}

impl Store for SQLiteStore {
    fn publish(
        &self,
        name: &str,
        manifest: &Value,
        batches: &BTreeMap<String, Batch>,
    ) -> Result<()> {
        part(name)?;
        let body = canonical(manifest);
        if is_published(&*self.conn()?, name, &body)? {
            return Ok(());
        }
        // Write the files first and without the database lock. A crash leaves at most unused files,
        // never a row that names a missing one.
        let mut written = Vec::new();
        for (id, batch) in batches {
            let known = query_opt::<i64>(&*self.conn()?, "SELECT 1 FROM batches WHERE id = ?", id)?;
            if known.is_none() {
                written.push(self.write_facts(id, manifest, batch)?);
            }
        }
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // Another process may have published while this one wrote its files.
        if is_published(&tx, name, &body)? {
            return Ok(());
        }
        for new in written {
            let added = tx.execute(
                "INSERT OR IGNORE INTO batches(id, facts_sha256) VALUES (?1, ?2)",
                params![new.batch, new.sha256],
            )?;
            if added == 0 {
                continue;
            }
            let mut insert = tx
                .prepare_cached("INSERT INTO directory(key, reverse, batch) VALUES (?1, ?2, ?3)")?;
            for (key, reverse) in new.directory {
                insert.execute(params![key, reverse, new.batch])?;
            }
        }
        for target in manifest
            .get("targets")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(bid) = target.get("batch").and_then(Value::as_str) {
                if query_opt::<i64>(&tx, "SELECT 1 FROM batches WHERE id = ?", bid)?.is_none() {
                    return Err(LinchpinError::Usage(format!(
                        "missing immutable batch {bid}"
                    )));
                }
            }
        }
        save_repos(&tx, manifest)?;
        tx.execute(
            "INSERT INTO views(name, body) VALUES (?, ?)",
            params![name, body],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn view(&self, name: &str) -> Result<Value> {
        let conn = self.conn()?;
        let body = match query_opt::<String>(&conn, "SELECT body FROM views WHERE name = ?", name)? {
            Some(b) => Some(b),
            None => query_opt(
                &conn,
                "SELECT v.body FROM view_pointers p JOIN views v ON v.name = p.view_name WHERE p.alias = ?",
                name,
            )?,
        };
        body.map(|s| Ok(serde_json::from_str(&s)?))
            .unwrap_or_else(|| Err(LinchpinError::NotFound(name.to_string())))
    }

    fn put_text(&self, repo: &str, commit: &str, dir: &Path) -> Result<()> {
        if self.text(repo, commit)?.is_some() {
            return Ok(());
        }
        // Files first, as in `publish`.
        let mut pieces = Vec::new();
        let left_out = crate::text::cut(dir, |piece| {
            self.files.put_text(&piece.sha256, &piece.bytes)?;
            pieces.push((piece.sha256, piece.slots));
            Ok(())
        })?;
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let added = tx.execute(
            "INSERT OR IGNORE INTO texts(repo_key, commit_sha, left_out) VALUES (?1, ?2, ?3)",
            params![repo, commit, left_out],
        )?;
        // Another process may have stored the same text meanwhile.
        if added == 0 {
            return Ok(());
        }
        for (position, (sha256, slots)) in (0i64..).zip(&pieces) {
            tx.execute(
                "INSERT OR IGNORE INTO text_pieces(sha256, slots) VALUES (?1, ?2)",
                params![sha256, slots],
            )?;
            tx.execute(
                "INSERT INTO text_order(repo_key, commit_sha, position, sha256)
                 VALUES (?1, ?2, ?3, ?4)",
                params![repo, commit, position, sha256],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    fn text(&self, repo: &str, commit: &str) -> Result<Option<u32>> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare_cached("SELECT left_out FROM texts WHERE repo_key = ?1 AND commit_sha = ?2")?;
        Ok(stmt.query_row([repo, commit], |r| r.get(0)).optional()?)
    }

    fn text_candidates(&self, repo: &str, commit: &str, slots: &[usize]) -> Result<Vec<String>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare_cached(
            "SELECT sha256, slots FROM text_order JOIN text_pieces USING (sha256)
             WHERE repo_key = ?1 AND commit_sha = ?2 ORDER BY position",
        )?;
        let mut rows = stmt.query([repo, commit])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            if crate::text::may_hold(row.get_ref(1)?.as_blob().unwrap_or_default(), slots) {
                out.push(row.get(0)?);
            }
        }
        Ok(out)
    }

    fn text_piece(&self, sha256: &str) -> Result<Vec<u8>> {
        self.files.get_text(sha256)
    }

    fn repos(&self) -> Result<RepoDirectory> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare_cached(
            "SELECT a.repo_key, a.host, a.path, a.active, a.path = r.path
             FROM repo_aliases a JOIN repos r USING (repo_key)
             ORDER BY a.repo_key, a.host, a.path",
        )?;
        let rows: Vec<(String, String, String, bool, bool)> = stmt
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut out = RepoDirectory::default();
        for (key, host, path, active, current) in rows {
            out.add_alias(&key, RepoName::new(&host, &path)?, active, current);
        }
        let mut stmt =
            conn.prepare_cached("SELECT repo_key, new_key FROM repos WHERE new_key IS NOT NULL")?;
        let keys = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        for row in keys {
            let (old, new) = row?;
            out.add_new_key(old, new);
        }
        Ok(out)
    }

    fn list_views(&self) -> Result<Vec<String>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT name FROM views ORDER BY name")?;
        let out: Vec<String> = stmt
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(out)
    }

    fn resolve_view_name(&self, name: &str) -> Result<String> {
        let conn = self.conn()?;
        if let Some(n) = query_opt(&conn, "SELECT name FROM views WHERE name = ?", name)? {
            return Ok(n);
        }
        if let Some(n) = query_opt(
            &conn,
            "SELECT view_name FROM view_pointers WHERE alias = ?",
            name,
        )? {
            return Ok(n);
        }

        Err(LinchpinError::NotFound(name.to_string()))
    }

    fn set_pointer(
        &self,
        alias: &str,
        view_name: &str,
        expected_view: Option<&str>,
    ) -> Result<PointerInfo> {
        validate_alias(alias)?;
        part(view_name)?;
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let info = swap_pointer(&tx, alias, view_name, expected_view)?;
        tx.commit()?;
        Ok(info)
    }

    fn get_pointer(&self, alias: &str) -> Result<PointerInfo> {
        let conn = self.conn()?;
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT alias, view_name, updated_at FROM view_pointers WHERE alias = ?",
                [alias],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        row.map(|(alias, view, updated_at)| PointerInfo {
            alias,
            old_view: None,
            view,
            updated_at,
        })
        .ok_or_else(|| LinchpinError::NotFound(alias.to_string()))
    }

    fn rollback_pointer(&self, alias: &str, target_view: Option<&str>) -> Result<PointerInfo> {
        validate_alias(alias)?;
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current: String = query_opt(
            &tx,
            "SELECT view_name FROM view_pointers WHERE alias = ?",
            alias,
        )?
        .ok_or_else(|| LinchpinError::NotFound(alias.to_string()))?;
        let target = match target_view {
            Some(t) => {
                part(t)?;
                t.to_string()
            }
            None => tx
                .query_row(
                    "SELECT old_view FROM pointer_history
                     WHERE alias = ? AND old_view IS NOT NULL AND old_view != ?
                     ORDER BY seq DESC LIMIT 1",
                    params![alias, current],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| {
                    LinchpinError::Usage(format!(
                        "no prior view to roll back to for pointer {alias:?}"
                    ))
                })?,
        };
        let info = swap_pointer(&tx, alias, &target, Some(&current))?;
        tx.commit()?;
        Ok(info)
    }

    fn facts(&self, batch_id: &str) -> Result<Arc<FactFile>> {
        self.files.get(&self.fact_file(batch_id)?)
    }

    fn skipped_files(&self, batch_id: &str) -> Result<Arc<Vec<SkippedFileRecord>>> {
        self.files.skipped(&self.fact_file(batch_id)?)
    }

    fn candidates(
        &self,
        batch_ids: &[String],
        nodes: &[String],
        reverse: bool,
    ) -> Result<Vec<String>> {
        let keys: BTreeSet<String> = nodes.iter().map(|n| directory_key(n)).collect();
        let conn = self.conn()?;
        let mut stmt = conn.prepare_cached(
            "SELECT DISTINCT batch FROM directory
             WHERE key IN (SELECT value FROM json_each(?1))
               AND reverse = ?2
               AND batch IN (SELECT value FROM json_each(?3))
             ORDER BY batch",
        )?;
        let args = params![canonical(&keys), reverse, canonical(batch_ids)];
        let found = stmt.query_map(args, |r| r.get(0))?;
        Ok(found.collect::<rusqlite::Result<_>>()?)
    }

    fn find_indexed_targets_for_commit(&self, repo: &str, commit: &str) -> Result<Vec<Value>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare_cached("SELECT name FROM views ORDER BY name")?;
        let names: Vec<String> = stmt
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let wanted = (repo.to_string(), commit.to_string());
        let mut by_batch: BTreeMap<String, (String, Value)> = BTreeMap::new();
        for name in names {
            if !self.mapped_in(&conn, &name)?.contains(&wanted) {
                continue;
            }
            let view: Value = serde_json::from_str(&view_body(&conn, &name)?)?;
            for target in view
                .get("targets")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if target.get("repo").and_then(Value::as_str) != Some(repo)
                    || target.get("commit").and_then(Value::as_str) != Some(commit)
                    || target.get("status").and_then(Value::as_str) != Some("indexed")
                {
                    continue;
                }
                let Some(bid) = target.get("batch").and_then(Value::as_str) else {
                    continue;
                };
                if by_batch.contains_key(bid) {
                    continue;
                }
                if query_opt::<i64>(&conn, "SELECT 1 FROM batches WHERE id = ?", bid)?.is_none() {
                    continue;
                }
                let tname = target
                    .get("target")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                by_batch.insert(bid.to_string(), (tname, target.clone()));
            }
        }
        let mut out: Vec<(String, String, Value)> = by_batch
            .into_iter()
            .map(|(bid, (tname, row))| (tname, bid, row))
            .collect();
        out.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        Ok(out.into_iter().map(|(_, _, row)| row).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jiff_timestamp_formats_rfc3339_micros_utc() {
        let ts = format!("{:.6}", Timestamp::now());
        assert_eq!(ts.len(), 27, "ts={ts}");
        assert!(ts.ends_with('Z'), "ts={ts}");
        assert_eq!(ts.as_bytes()[10], b'T', "ts={ts}");
        assert_eq!(ts.as_bytes()[19], b'.', "ts={ts}");
    }
}

//! Immutable batch storage with bundled C SQLite, atomic view pointers (B7),
//! and an in-memory Roaring bitmap reverse-postings index for scoped intersection.

use crate::model::{
    canonical, digest, parent_or_dot, parse_scip_symbol, part, symbol_join_key, symbol_package_key,
    Batch, Edge, Gap, LinchpinError, Result,
};
use crate::runtime::read_runtime;
use crate::supply::read_supply;
use jiff::Timestamp;
use r2d2::{ManageConnection, Pool};
use r2d2_sqlite::SqliteConnectionManager;
use roaring::RoaringBitmap;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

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

pub type PackageKey = (String, String, String);
pub type PackageVersionsMap = BTreeMap<PackageKey, BTreeSet<String>>;

pub trait Store: Send + Sync {
    fn publish(
        &self,
        name: &str,
        manifest: &Value,
        batches: &BTreeMap<String, Batch>,
    ) -> Result<()>;
    fn view(&self, name: &str) -> Result<Value>;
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
    fn lookup(
        &self,
        batch_ids: &[String],
        nodes: &[String],
        reverse: bool,
        kinds: Option<&[&str]>,
        limit: usize,
    ) -> Result<Vec<(String, Edge)>>;
    /// Returns candidate batch IDs holding inbound `references` edges matching `symbol`
    /// after Roaring bitmap intersection `incoming(hash(join_key(symbol))) ∩ selected_batches`.
    /// Callers MUST always post-check the full versionless join key bytes on fetched edges.
    fn candidate_ref_batches(
        &self,
        selected_batches: &[String],
        _symbol: &str,
    ) -> Result<Vec<String>> {
        Ok(selected_batches.to_vec())
    }
    /// Returns distinct observed SCIP versions per `(scheme, manager, package_name)` referenced
    /// in a single consumer batch (used for C-3 multi-version disambiguation).
    fn batch_package_versions(&self, _batch_id: &str) -> Result<PackageVersionsMap> {
        Ok(PackageVersionsMap::new())
    }
    fn symbol_meta_by_join_keys(
        &self,
        _batch_ids: &[String],
        _join_keys: &[String],
    ) -> Result<Vec<(String, crate::model::SymbolMeta)>> {
        Ok(Vec::new())
    }
    fn symbol_meta_by_enclosing(
        &self,
        _batch_ids: &[String],
        _enclosing_types: &[String],
    ) -> Result<Vec<(String, crate::model::SymbolMeta)>> {
        Ok(Vec::new())
    }
    fn symbol_meta_by_method_names(
        &self,
        _batch_ids: &[String],
        _method_names: &[String],
    ) -> Result<Vec<(String, crate::model::SymbolMeta)>> {
        Ok(Vec::new())
    }
    fn symbol_meta_with_embeds(
        &self,
        _batch_ids: &[String],
    ) -> Result<Vec<(String, crate::model::SymbolMeta)>> {
        Ok(Vec::new())
    }
    fn symbol_meta_by_files(
        &self,
        _batch_ids: &[String],
        _file_nodes: &[String],
    ) -> Result<Vec<(String, crate::model::SymbolMeta)>> {
        Ok(Vec::new())
    }
    fn skipped_files_for_batches(
        &self,
        _batch_ids: &[String],
    ) -> Result<Vec<(String, crate::model::SkippedFileRecord)>> {
        Ok(Vec::new())
    }
    /// Returns unique indexed target rows across immutable views matching `(repo, commit)`
    /// (1a lookup seam for Decision A2 exact-commit pin verification before 1b catalog).
    fn find_indexed_targets_for_commit(&self, _repo: &str, _commit: &str) -> Result<Vec<Value>> {
        Ok(Vec::new())
    }
    fn extra_gaps(&self) -> Vec<Gap> {
        Vec::new()
    }
    fn execution_stats(&self) -> Option<ExecutionStats> {
        None
    }
}

fn symbol_hash_u64(symbol: &str) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(symbol.as_bytes());
    let out = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&out[..8]);
    u64::from_le_bytes(bytes)
}

fn validate_alias(alias: &str) -> Result<()> {
    if alias.contains('/') || alias.contains('\\') || part(alias)? != alias {
        return Err(LinchpinError::Usage(format!(
            "invalid pointer alias: {alias:?}"
        )));
    }
    Ok(())
}

#[derive(Default)]
struct RoaringPostings {
    batch_to_ord: HashMap<String, u32>,
    ord_to_batch: Vec<String>,
    incoming_refs: HashMap<u64, RoaringBitmap>,
    loaded_batches: BTreeSet<String>,
}

impl RoaringPostings {
    fn sync(&mut self, conn: &Connection) -> Result<()> {
        let mut stmt = conn.prepare("SELECT id FROM batches ORDER BY id")?;
        let all_ids: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?;
        let new_ids: Vec<String> = all_ids
            .into_iter()
            .filter(|bid| !self.loaded_batches.contains(bid))
            .collect();
        if new_ids.is_empty() {
            return Ok(());
        }
        let mut staged_ords: Vec<(String, u32)> = Vec::new();
        let mut bid_map: HashMap<&str, u32> = HashMap::new();
        for (next_ord, bid) in (self.ord_to_batch.len() as u32..).zip(new_ids.iter()) {
            staged_ords.push((bid.clone(), next_ord));
            bid_map.insert(bid.as_str(), next_ord);
        }
        let ids_json = canonical(&new_ids);
        let mut rstmt = conn.prepare(
            "SELECT dst, batch FROM facts
             WHERE kind = 'references' AND batch IN (SELECT value FROM json_each(?1))",
        )?;
        let rrows = rstmt.query_map([ids_json], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut staged_refs: Vec<(u64, u32)> = Vec::new();
        for row in rrows {
            let (dst, bid) = row?;
            if let Some(&ord) = bid_map.get(bid.as_str()) {
                staged_refs.push((symbol_hash_u64(&symbol_join_key(&dst)), ord));
            }
        }
        for (bid, ord) in staged_ords {
            self.batch_to_ord.insert(bid.clone(), ord);
            self.ord_to_batch.push(bid.clone());
            self.loaded_batches.insert(bid);
        }
        for (h, ord) in staged_refs {
            self.incoming_refs.entry(h).or_default().insert(ord);
        }
        Ok(())
    }

    fn intersect(&self, selected: &[String], symbol: &str) -> Vec<String> {
        let Some(incoming) = self
            .incoming_refs
            .get(&symbol_hash_u64(&symbol_join_key(symbol)))
        else {
            return Vec::new();
        };
        let mut sel_bitmap = RoaringBitmap::new();
        for bid in selected {
            if let Some(&ord) = self.batch_to_ord.get(bid) {
                sel_bitmap.insert(ord);
            }
        }
        let hit = incoming & sel_bitmap;
        hit.iter()
            .filter_map(|ord| self.ord_to_batch.get(ord as usize).cloned())
            .collect()
    }
}

pub struct SQLiteStore {
    pool: Pool<SqliteConnectionManager>,
    postings: RwLock<RoaringPostings>,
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
        let first = manager.connect()?;
        if !is_ro {
            ensure_schema(&first)?;
        }
        let pool = Pool::builder()
            .max_size(8)
            .min_idle(Some(1))
            .build(manager)
            .map_err(|e| LinchpinError::Storage(format!("sqlite pool error: {e}")))?;
        drop(first);
        Ok(Self {
            pool,
            postings: RwLock::new(RoaringPostings::default()),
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
            &*pool
                .get()
                .map_err(|e| LinchpinError::Storage(format!("sqlite pool error: {e}")))?,
        )?;
        Ok(Self {
            pool,
            postings: RwLock::new(RoaringPostings::default()),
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

fn has_table(conn: &Connection, name: &str) -> bool {
    matches!(
        query_opt::<i64>(
            conn,
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            name
        ),
        Ok(Some(_))
    )
}

fn ensure_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS batches(id TEXT PRIMARY KEY);
         CREATE TABLE IF NOT EXISTS facts(
             batch TEXT REFERENCES batches(id), src TEXT, kind TEXT, dst TEXT, proof TEXT,
             PRIMARY KEY (src, kind, dst, proof, batch)
         ) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS inbound ON facts(dst, kind, src, batch);
         CREATE TABLE IF NOT EXISTS symbol_join_keys(
             join_key TEXT NOT NULL,
             symbol TEXT NOT NULL,
             PRIMARY KEY (join_key, symbol)
         ) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS views(name TEXT PRIMARY KEY, body TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS view_pointers(
             alias TEXT PRIMARY KEY,
             view_name TEXT NOT NULL REFERENCES views(name),
             updated_at TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS pointer_history(
             seq INTEGER PRIMARY KEY AUTOINCREMENT,
             alias TEXT NOT NULL,
             old_view TEXT,
             new_view TEXT NOT NULL,
             updated_at TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS symbol_meta(
             batch TEXT NOT NULL REFERENCES batches(id),
             join_key TEXT NOT NULL,
             symbol TEXT NOT NULL,
             kind INTEGER NOT NULL,
             signature TEXT NOT NULL,
             doc_sig TEXT NOT NULL,
             enclosing_type TEXT NOT NULL,
             method_name TEXT NOT NULL,
             embedded_types TEXT NOT NULL,
             def_file TEXT NOT NULL DEFAULT '',
             ast_hash TEXT NOT NULL DEFAULT '',
             access_modifier TEXT NOT NULL DEFAULT '',
             sig_truncated INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (batch, join_key)
         ) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS sm_enclosing ON symbol_meta(batch, enclosing_type);
         CREATE INDEX IF NOT EXISTS sm_method ON symbol_meta(batch, method_name);
         CREATE TABLE IF NOT EXISTS skipped_files(
             batch TEXT NOT NULL REFERENCES batches(id),
             path TEXT NOT NULL,
             language TEXT NOT NULL,
             reason TEXT NOT NULL,
             package_name TEXT NOT NULL,
             imports TEXT NOT NULL,
             identifiers TEXT NOT NULL,
             flags TEXT NOT NULL,
             PRIMARY KEY (batch, path)
         ) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS batch_pkg_versions(
             batch TEXT NOT NULL REFERENCES batches(id),
             scheme TEXT NOT NULL,
             manager TEXT NOT NULL,
             package_name TEXT NOT NULL,
             version TEXT NOT NULL,
             PRIMARY KEY (batch, scheme, manager, package_name, version)
         ) WITHOUT ROWID;",
    )?;
    // Idempotent migration for pre-PR-6 symbol_meta tables.
    let mut existing_cols = BTreeSet::new();
    {
        let mut stmt = conn.prepare("PRAGMA table_info(symbol_meta)")?;
        let names = stmt.query_map([], |r| r.get::<_, String>(1))?;
        for n in names {
            existing_cols.insert(n?);
        }
    }
    for (col, ddl) in [
        (
            "def_file",
            "ALTER TABLE symbol_meta ADD COLUMN def_file TEXT NOT NULL DEFAULT ''",
        ),
        (
            "ast_hash",
            "ALTER TABLE symbol_meta ADD COLUMN ast_hash TEXT NOT NULL DEFAULT ''",
        ),
        (
            "access_modifier",
            "ALTER TABLE symbol_meta ADD COLUMN access_modifier TEXT NOT NULL DEFAULT ''",
        ),
        (
            "sig_truncated",
            "ALTER TABLE symbol_meta ADD COLUMN sig_truncated INTEGER NOT NULL DEFAULT 0",
        ),
    ] {
        if !existing_cols.contains(col) {
            conn.execute_batch(ddl)?;
        }
    }
    conn.execute_batch("CREATE INDEX IF NOT EXISTS sm_file ON symbol_meta(batch, def_file);")?;
    // Idempotent backfill for databases created before symbol_join_keys existed.
    let has_keys: Option<i64> = conn
        .query_row("SELECT 1 FROM symbol_join_keys LIMIT 1", [], |r| r.get(0))
        .optional()?;
    if has_keys.is_none() {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT src FROM facts WHERE src LIKE 'scip:%'
             UNION
             SELECT DISTINCT dst FROM facts WHERE dst LIKE 'scip:%'",
        )?;
        let syms: Vec<String> = stmt
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut ins = conn.prepare_cached(
            "INSERT OR IGNORE INTO symbol_join_keys(join_key, symbol) VALUES (?1, ?2)",
        )?;
        for sym in syms {
            ins.execute(params![symbol_join_key(&sym), sym])?;
        }
    }
    // Idempotent backfill for databases created before batch_pkg_versions existed.
    let has_pkg_vers: Option<i64> = conn
        .query_row("SELECT 1 FROM batch_pkg_versions LIMIT 1", [], |r| r.get(0))
        .optional()?;
    if has_pkg_vers.is_none() {
        let has_refs: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM facts WHERE kind = 'references' LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if has_refs.is_some() {
            let mut stmt =
                conn.prepare("SELECT DISTINCT batch, dst FROM facts WHERE kind = 'references'")?;
            let rows: Vec<(String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let mut ins = conn.prepare_cached(
                "INSERT OR IGNORE INTO batch_pkg_versions(batch, scheme, manager, package_name, version)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            let mut seen_pv = BTreeSet::new();
            for (bid, dst) in rows {
                if let (Some(pk), Some(parsed)) =
                    (symbol_package_key(&dst), parse_scip_symbol(&dst))
                {
                    let key = (bid, pk.0, pk.1, pk.2, parsed.version.to_string());
                    if seen_pv.insert(key.clone()) {
                        ins.execute(params![key.0, key.1, key.2, key.3, key.4])?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn has_pointer_table(conn: &Connection) -> bool {
    has_table(conn, "view_pointers")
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

impl Store for SQLiteStore {
    fn publish(
        &self,
        name: &str,
        manifest: &Value,
        batches: &BTreeMap<String, Batch>,
    ) -> Result<()> {
        part(name)?;
        let body = canonical(manifest);
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if has_pointer_table(&tx)
            && query_opt::<i64>(&tx, "SELECT 1 FROM view_pointers WHERE alias = ?", name)?.is_some()
        {
            return Err(LinchpinError::Usage(format!(
                "immutable view name collides with existing pointer alias: {name:?}"
            )));
        }
        if let Some(existing) =
            query_opt::<String>(&tx, "SELECT body FROM views WHERE name = ?", name)?
        {
            if existing != body {
                return Err(LinchpinError::Usage(format!(
                    "immutable view already exists: {name}"
                )));
            }
            return Ok(());
        }
        for (bid, batch) in batches {
            if tx.execute("INSERT OR IGNORE INTO batches(id) VALUES (?)", [bid])? > 0 {
                let mut stmt = tx.prepare_cached(
                    "INSERT OR IGNORE INTO facts(batch, src, kind, dst, proof) VALUES (?, ?, ?, ?, ?)",
                )?;
                let mut jk_stmt = tx.prepare_cached(
                    "INSERT OR IGNORE INTO symbol_join_keys(join_key, symbol) VALUES (?, ?)",
                )?;
                let mut seen_syms: std::collections::HashSet<&str> =
                    std::collections::HashSet::new();
                let mut pkg_versions: BTreeSet<(String, String, String, String)> = BTreeSet::new();
                for e in &batch.edges {
                    stmt.execute(params![bid, e.src, e.kind, e.dst, canonical(&e.proof)])?;
                    if e.src.starts_with("scip:") && seen_syms.insert(e.src.as_str()) {
                        jk_stmt.execute(params![symbol_join_key(&e.src), e.src])?;
                    }
                    if e.dst.starts_with("scip:") && seen_syms.insert(e.dst.as_str()) {
                        jk_stmt.execute(params![symbol_join_key(&e.dst), e.dst])?;
                    }
                    if e.kind == "references" && e.dst.starts_with("scip:") {
                        if let (Some(pk), Some(parsed)) =
                            (symbol_package_key(&e.dst), parse_scip_symbol(&e.dst))
                        {
                            pkg_versions.insert((pk.0, pk.1, pk.2, parsed.version.to_string()));
                        }
                    }
                }
                if !pkg_versions.is_empty() {
                    let mut pv_stmt = tx.prepare_cached(
                        "INSERT OR IGNORE INTO batch_pkg_versions(batch, scheme, manager, package_name, version)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                    )?;
                    for (scheme, manager, package_name, version) in pkg_versions {
                        pv_stmt.execute(params![bid, scheme, manager, package_name, version])?;
                    }
                }
                if !batch.symbol_meta.is_empty() {
                    let mut sm_stmt = tx.prepare_cached(
                        "INSERT OR IGNORE INTO symbol_meta(
                             batch, join_key, symbol, kind, signature, doc_sig,
                             enclosing_type, method_name, embedded_types,
                             def_file, ast_hash, access_modifier, sig_truncated
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    )?;
                    for m in &batch.symbol_meta {
                        let emb = serde_json::to_string(&m.embedded_types)?;
                        sm_stmt.execute(params![
                            bid,
                            m.join_key,
                            m.symbol,
                            m.kind,
                            m.signature,
                            m.doc_sig,
                            m.enclosing_type,
                            m.method_name,
                            emb,
                            m.def_file,
                            m.ast_hash,
                            m.access_modifier,
                            if m.sig_truncated { 1i64 } else { 0i64 },
                        ])?;
                    }
                }
                if !batch.skipped_files.is_empty() {
                    let mut sf_stmt = tx.prepare_cached(
                        "INSERT OR IGNORE INTO skipped_files(
                             batch, path, language, reason, package_name,
                             imports, identifiers, flags
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    )?;
                    for sf in &batch.skipped_files {
                        sf_stmt.execute(params![
                            bid,
                            sf.path,
                            sf.language,
                            sf.reason,
                            sf.package_name,
                            serde_json::to_string(&sf.imports)?,
                            serde_json::to_string(&sf.identifiers)?,
                            serde_json::to_string(&sf.flags)?,
                        ])?;
                    }
                }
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
            None if has_pointer_table(&conn) => query_opt(
                &conn,
                "SELECT v.body FROM view_pointers p JOIN views v ON v.name = p.view_name WHERE p.alias = ?",
                name,
            )?,
            None => None,
        };
        body.map(|s| Ok(serde_json::from_str(&s)?))
            .unwrap_or_else(|| Err(LinchpinError::NotFound(name.to_string())))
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
        if has_pointer_table(&conn) {
            if let Some(n) = query_opt(
                &conn,
                "SELECT view_name FROM view_pointers WHERE alias = ?",
                name,
            )? {
                return Ok(n);
            }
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
        if !has_pointer_table(&conn) {
            return Err(LinchpinError::NotFound(alias.to_string()));
        }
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

    fn lookup(
        &self,
        batch_ids: &[String],
        nodes: &[String],
        reverse: bool,
        kinds: Option<&[&str]>,
        limit: usize,
    ) -> Result<Vec<(String, Edge)>> {
        if batch_ids.is_empty() || nodes.is_empty() || kinds == Some(&[]) || limit == 0 {
            return Ok(Vec::new());
        }
        let side = if reverse { "dst" } else { "src" };
        let conn = self.conn()?;
        let mut expanded: BTreeSet<String> = nodes.iter().cloned().collect();
        if nodes.iter().any(|n| n.starts_with("scip:")) && has_table(&conn, "symbol_join_keys") {
            let keys: Vec<String> = nodes
                .iter()
                .filter(|n| n.starts_with("scip:"))
                .map(|n| symbol_join_key(n))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let mut kstmt = conn.prepare_cached(
                "SELECT symbol FROM symbol_join_keys
                 WHERE join_key IN (SELECT value FROM json_each(?1))",
            )?;
            let syms = kstmt.query_map([canonical(&keys)], |r| r.get::<_, String>(0))?;
            for sym in syms {
                expanded.insert(sym?);
            }
        }
        let expanded_vec: Vec<String> = expanded.into_iter().collect();
        let kinds_json = kinds.map(canonical);
        let sql = format!(
            "SELECT batch, src, kind, dst, proof FROM facts
             WHERE {side} IN (SELECT value FROM json_each(?1))
               AND batch IN (SELECT value FROM json_each(?2))
               AND (?3 IS NULL OR kind IN (SELECT value FROM json_each(?3)))
             ORDER BY src, kind, dst, proof, batch LIMIT ?4"
        );
        let mut stmt = conn.prepare(&sql)?;
        let raw_rows: Vec<(String, String, String, String, String)> = stmt
            .query_map(
                params![
                    canonical(&expanded_vec),
                    canonical(&batch_ids),
                    kinds_json,
                    limit as i64
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?
            .collect::<rusqlite::Result<_>>()?;
        raw_rows
            .into_iter()
            .map(|(bid, src, kind, dst, ps)| {
                Ok((bid, Edge::new(src, kind, dst, serde_json::from_str(&ps)?)))
            })
            .collect()
    }

    fn batch_package_versions(&self, batch_id: &str) -> Result<PackageVersionsMap> {
        let conn = self.conn()?;
        let mut out = PackageVersionsMap::new();
        if has_table(&conn, "batch_pkg_versions") {
            let mut stmt = conn.prepare_cached(
                "SELECT scheme, manager, package_name, version
                 FROM batch_pkg_versions
                 WHERE batch = ?1",
            )?;
            let rows = stmt.query_map([batch_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })?;
            for row in rows {
                let (scheme, manager, pkg_name, ver) = row?;
                out.entry((scheme, manager, pkg_name))
                    .or_default()
                    .insert(ver);
            }
            return Ok(out);
        }
        let mut stmt = conn.prepare_cached(
            "SELECT DISTINCT dst FROM facts WHERE batch = ?1 AND kind = 'references'",
        )?;
        let syms = stmt.query_map([batch_id], |r| r.get::<_, String>(0))?;
        for sym in syms {
            let sym = sym?;
            if let (Some(pk), Some(parsed)) = (symbol_package_key(&sym), parse_scip_symbol(&sym)) {
                out.entry(pk)
                    .or_default()
                    .insert(parsed.version.to_string());
            }
        }
        Ok(out)
    }

    fn candidate_ref_batches(
        &self,
        selected_batches: &[String],
        symbol: &str,
    ) -> Result<Vec<String>> {
        if selected_batches.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn()?;
        if !self.postings.is_poisoned() && selected_batches.len() <= 32 {
            let warm = self.postings.read().ok().is_some_and(|p| {
                selected_batches
                    .iter()
                    .all(|b| p.loaded_batches.contains(b))
            });
            if !warm && has_table(&conn, "symbol_join_keys") {
                let jk = symbol_join_key(symbol);
                let mut q = conn.prepare_cached(
                    "SELECT DISTINCT batch FROM facts
                     WHERE kind = 'references'
                       AND dst IN (SELECT symbol FROM symbol_join_keys WHERE join_key = ?1)
                       AND batch IN (SELECT value FROM json_each(?2))
                     ORDER BY batch",
                )?;
                let rows = q.query_map(params![jk, canonical(selected_batches)], |r| {
                    r.get::<_, String>(0)
                })?;
                return rows
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(Into::into);
            }
        }
        let mut stmt = conn.prepare_cached("SELECT id FROM batches ORDER BY id")?;
        let all_ids: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?;
        if let Ok(postings) = self.postings.read() {
            if all_ids.iter().all(|b| postings.loaded_batches.contains(b)) {
                return Ok(postings.intersect(selected_batches, symbol));
            }
        }
        let (mut postings, was_poisoned) = match self.postings.write() {
            Ok(g) => (g, false),
            Err(poisoned) => (poisoned.into_inner(), true),
        };
        if was_poisoned {
            *postings = RoaringPostings::default();
        }
        postings.sync(&conn)?;
        let out = postings.intersect(selected_batches, symbol);
        drop(postings);
        if was_poisoned {
            self.postings.clear_poison();
        }
        Ok(out)
    }

    fn symbol_meta_by_join_keys(
        &self,
        batch_ids: &[String],
        join_keys: &[String],
    ) -> Result<Vec<(String, crate::model::SymbolMeta)>> {
        if batch_ids.is_empty() || join_keys.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn()?;
        if !has_table(&conn, "symbol_meta") {
            return Ok(Vec::new());
        }
        let mut stmt = conn.prepare_cached(
            "SELECT batch, join_key, symbol, kind, signature, doc_sig, enclosing_type, method_name,
                    embedded_types, def_file, ast_hash, access_modifier, sig_truncated
             FROM symbol_meta
             WHERE batch IN (SELECT value FROM json_each(?1))
               AND join_key IN (SELECT value FROM json_each(?2))
             ORDER BY batch, join_key",
        )?;
        let rows = stmt.query_map(
            params![canonical(batch_ids), canonical(join_keys)],
            map_meta_row,
        )?;
        collect_symbol_meta_rows(rows)
    }

    fn symbol_meta_by_enclosing(
        &self,
        batch_ids: &[String],
        enclosing_types: &[String],
    ) -> Result<Vec<(String, crate::model::SymbolMeta)>> {
        if batch_ids.is_empty() || enclosing_types.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn()?;
        if !has_table(&conn, "symbol_meta") {
            return Ok(Vec::new());
        }
        let mut stmt = conn.prepare_cached(
            "SELECT batch, join_key, symbol, kind, signature, doc_sig, enclosing_type, method_name,
                    embedded_types, def_file, ast_hash, access_modifier, sig_truncated
             FROM symbol_meta
             WHERE batch IN (SELECT value FROM json_each(?1))
               AND enclosing_type IN (SELECT value FROM json_each(?2))
             ORDER BY batch, join_key",
        )?;
        let rows = stmt.query_map(
            params![canonical(batch_ids), canonical(enclosing_types)],
            map_meta_row,
        )?;
        collect_symbol_meta_rows(rows)
    }

    fn symbol_meta_by_method_names(
        &self,
        batch_ids: &[String],
        method_names: &[String],
    ) -> Result<Vec<(String, crate::model::SymbolMeta)>> {
        if batch_ids.is_empty() || method_names.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn()?;
        if !has_table(&conn, "symbol_meta") {
            return Ok(Vec::new());
        }
        let mut stmt = conn.prepare_cached(
            "SELECT batch, join_key, symbol, kind, signature, doc_sig, enclosing_type, method_name,
                    embedded_types, def_file, ast_hash, access_modifier, sig_truncated
             FROM symbol_meta
             WHERE batch IN (SELECT value FROM json_each(?1))
               AND method_name IN (SELECT value FROM json_each(?2))
             ORDER BY batch, join_key",
        )?;
        let rows = stmt.query_map(
            params![canonical(batch_ids), canonical(method_names)],
            map_meta_row,
        )?;
        collect_symbol_meta_rows(rows)
    }

    fn symbol_meta_with_embeds(
        &self,
        batch_ids: &[String],
    ) -> Result<Vec<(String, crate::model::SymbolMeta)>> {
        if batch_ids.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn()?;
        if !has_table(&conn, "symbol_meta") {
            return Ok(Vec::new());
        }
        let mut stmt = conn.prepare_cached(
            "SELECT batch, join_key, symbol, kind, signature, doc_sig, enclosing_type, method_name,
                    embedded_types, def_file, ast_hash, access_modifier, sig_truncated
             FROM symbol_meta
             WHERE batch IN (SELECT value FROM json_each(?1))
               AND embedded_types != '[]'
             ORDER BY batch, join_key",
        )?;
        let rows = stmt.query_map([canonical(batch_ids)], map_meta_row)?;
        collect_symbol_meta_rows(rows)
    }

    fn symbol_meta_by_files(
        &self,
        batch_ids: &[String],
        file_nodes: &[String],
    ) -> Result<Vec<(String, crate::model::SymbolMeta)>> {
        if batch_ids.is_empty() || file_nodes.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn()?;
        if !has_table(&conn, "symbol_meta") {
            return Ok(Vec::new());
        }
        let mut stmt = conn.prepare_cached(
            "SELECT batch, join_key, symbol, kind, signature, doc_sig, enclosing_type, method_name,
                    embedded_types, def_file, ast_hash, access_modifier, sig_truncated
             FROM symbol_meta
             WHERE batch IN (SELECT value FROM json_each(?1))
               AND def_file IN (SELECT value FROM json_each(?2))
             ORDER BY batch, join_key",
        )?;
        let rows = stmt.query_map(
            params![canonical(batch_ids), canonical(file_nodes)],
            map_meta_row,
        )?;
        collect_symbol_meta_rows(rows)
    }

    fn skipped_files_for_batches(
        &self,
        batch_ids: &[String],
    ) -> Result<Vec<(String, crate::model::SkippedFileRecord)>> {
        if batch_ids.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn()?;
        if !has_table(&conn, "skipped_files") {
            return Ok(Vec::new());
        }
        let mut stmt = conn.prepare_cached(
            "SELECT batch, path, language, reason, package_name, imports, identifiers, flags
             FROM skipped_files
             WHERE batch IN (SELECT value FROM json_each(?1))
             ORDER BY batch, path",
        )?;
        let rows = stmt.query_map([canonical(batch_ids)], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (batch, path, language, reason, package_name, imports_s, idents_s, flags_s) = row?;
            out.push((
                batch,
                crate::model::SkippedFileRecord {
                    path,
                    language,
                    reason,
                    package_name,
                    imports: serde_json::from_str(&imports_s)?,
                    identifiers: serde_json::from_str(&idents_s)?,
                    flags: serde_json::from_str(&flags_s)?,
                },
            ));
        }
        Ok(out)
    }

    fn find_indexed_targets_for_commit(&self, repo: &str, commit: &str) -> Result<Vec<Value>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare_cached("SELECT body FROM views ORDER BY name")?;
        let bodies: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut by_batch: BTreeMap<String, (String, Value)> = BTreeMap::new();
        for body in bodies {
            if !body.contains(commit) || !body.contains(repo) {
                continue;
            }
            let view: Value = serde_json::from_str(&body)?;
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

type RawMetaRow = (
    String,
    String,
    String,
    i32,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
);

fn map_meta_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawMetaRow> {
    Ok((
        r.get::<_, String>(0)?,
        r.get::<_, String>(1)?,
        r.get::<_, String>(2)?,
        r.get::<_, i32>(3)?,
        r.get::<_, String>(4)?,
        r.get::<_, String>(5)?,
        r.get::<_, String>(6)?,
        r.get::<_, String>(7)?,
        r.get::<_, String>(8)?,
        r.get::<_, String>(9)?,
        r.get::<_, String>(10)?,
        r.get::<_, String>(11)?,
        r.get::<_, i64>(12)?,
    ))
}

fn collect_symbol_meta_rows<I>(rows: I) -> Result<Vec<(String, crate::model::SymbolMeta)>>
where
    I: Iterator<Item = rusqlite::Result<RawMetaRow>>,
{
    let mut out = Vec::new();
    for row in rows {
        let (
            batch,
            join_key,
            symbol,
            kind,
            signature,
            doc_sig,
            enclosing_type,
            method_name,
            emb,
            def_file,
            ast_hash,
            access_modifier,
            sig_truncated,
        ) = row?;
        let embedded_types: Vec<String> = serde_json::from_str(&emb)?;
        out.push((
            batch,
            crate::model::SymbolMeta {
                symbol,
                join_key,
                kind,
                signature,
                doc_sig,
                enclosing_type,
                method_name,
                embedded_types,
                def_file,
                ast_hash,
                access_modifier,
                sig_truncated: sig_truncated != 0,
            },
        ));
    }
    Ok(out)
}

/// Read-only on-demand manifest store (via `LINCHPIN_MANIFEST`). Never writes to SQLite.
pub struct ArtifactStore {
    name: String,
    root: PathBuf,
    info: Vec<Value>,
    pending: BTreeMap<String, (String, Value)>,
    materialized: Mutex<BTreeMap<String, Batch>>,
    gaps: Mutex<BTreeSet<Gap>>,
}

impl ArtifactStore {
    pub fn open(manifest_path: &Path) -> Result<Self> {
        let doc: Value = serde_json::from_slice(&fs::read(manifest_path)?)?;
        let name = doc
            .get("view")
            .and_then(Value::as_str)
            .ok_or_else(|| LinchpinError::Usage("manifest missing view name".to_string()))?
            .to_string();
        part(&name)?;
        let root = parent_or_dot(manifest_path).to_path_buf();
        let mut info = Vec::new();
        let mut pending = BTreeMap::new();
        let mut materialized = BTreeMap::new();

        for raw in doc
            .get("targets")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let (row, batch) = crate::ingestion::build_target(raw, &root, false)?;
            let bid = row["batch"].as_str().unwrap_or("").to_string();
            materialized.insert(bid.clone(), batch);
            pending.insert(bid, ("static".to_string(), raw.clone()));
            info.push(row);
        }
        for layer in ["supply", "runtime"] {
            if let Some(cfg) = doc.get(layer) {
                if !cfg.is_null() {
                    let bid = digest(&json!([name, layer, cfg]));
                    let row = json!({
                        "repo": format!("@{layer}"),
                        "target": layer,
                        "status": "evidence",
                        "commit": Value::Null,
                        "files": {},
                        "gaps": [],
                        "batch": bid,
                    });
                    pending.insert(bid, (layer.to_string(), cfg.clone()));
                    info.push(row);
                }
            }
        }
        crate::ingestion::validate_targets(&mut info)?;
        Ok(Self {
            name,
            root,
            info,
            pending,
            materialized: Mutex::new(materialized),
            gaps: Mutex::new(BTreeSet::new()),
        })
    }

    fn read_batch(&self, bid: &str) -> Result<Batch> {
        let mut mat = self
            .materialized
            .lock()
            .map_err(|_| LinchpinError::Storage("artifact store lock poisoned".to_string()))?;
        if let Some(b) = mat.get(bid) {
            return Ok(b.clone());
        }
        let Some((layer, raw)) = self.pending.get(bid) else {
            return Ok(Batch::default());
        };
        let batch = match layer.as_str() {
            "runtime" => read_runtime(raw, &self.root)?,
            "supply" => read_supply(raw, &self.root)?,
            _ => crate::ingestion::build_target(raw, &self.root, false)?.1,
        };
        self.gaps
            .lock()
            .map_err(|_| LinchpinError::Storage("artifact store lock poisoned".to_string()))?
            .extend(batch.gaps.iter().cloned());
        mat.insert(bid.to_string(), batch.clone());
        Ok(batch)
    }
}

fn layer_accepts_prefixes(layer: &str, prefixes: &BTreeSet<&str>) -> bool {
    let allowed: &[&str] = match layer {
        "static" => &["repo", "file", "scip", "pkg", "service"],
        "supply" => &["pkg", "sbom", "advisory", "build"],
        "runtime" => &["service", "contract"],
        _ => return false,
    };
    prefixes.iter().any(|p| allowed.contains(p))
}

impl Store for ArtifactStore {
    fn publish(&self, _: &str, _: &Value, _: &BTreeMap<String, Batch>) -> Result<()> {
        Err(LinchpinError::Usage(
            "LINCHPIN_MANIFEST is read-only. Unset it to publish to a database.".to_string(),
        ))
    }

    fn view(&self, name: &str) -> Result<Value> {
        if name != self.name {
            return Err(LinchpinError::NotFound(name.to_string()));
        }
        Ok(json!({
            "version": 1,
            "view": self.name,
            "targets": self.info,
            "mode": "artifacts",
        }))
    }

    fn list_views(&self) -> Result<Vec<String>> {
        Ok(vec![self.name.clone()])
    }

    fn resolve_view_name(&self, name: &str) -> Result<String> {
        if name == self.name {
            Ok(self.name.clone())
        } else {
            Err(LinchpinError::NotFound(name.to_string()))
        }
    }

    fn set_pointer(&self, _: &str, _: &str, _: Option<&str>) -> Result<PointerInfo> {
        Err(LinchpinError::Usage(
            "LINCHPIN_MANIFEST is read-only. Unset it to manage view pointers.".to_string(),
        ))
    }

    fn get_pointer(&self, alias: &str) -> Result<PointerInfo> {
        Err(LinchpinError::NotFound(alias.to_string()))
    }

    fn rollback_pointer(&self, _: &str, _: Option<&str>) -> Result<PointerInfo> {
        Err(LinchpinError::Usage(
            "LINCHPIN_MANIFEST is read-only. Unset it to manage view pointers.".to_string(),
        ))
    }

    fn lookup(
        &self,
        batch_ids: &[String],
        nodes: &[String],
        reverse: bool,
        kinds: Option<&[&str]>,
        limit: usize,
    ) -> Result<Vec<(String, Edge)>> {
        if batch_ids.is_empty() || nodes.is_empty() || kinds == Some(&[]) || limit == 0 {
            return Ok(Vec::new());
        }
        let wanted: BTreeSet<&str> = nodes.iter().map(String::as_str).collect();
        let wanted_keys: BTreeSet<String> = nodes
            .iter()
            .filter(|n| n.starts_with("scip:"))
            .map(|n| symbol_join_key(n))
            .collect();
        let prefixes: BTreeSet<&str> = wanted.iter().filter_map(|n| n.split(':').next()).collect();
        let mut matches = Vec::new();
        for bid in batch_ids {
            let Some((layer, _)) = self.pending.get(bid) else {
                continue;
            };
            if !layer_accepts_prefixes(layer, &prefixes) {
                continue;
            }
            for e in self.read_batch(bid)?.edges {
                let side = if reverse {
                    e.dst.as_str()
                } else {
                    e.src.as_str()
                };
                let hit = wanted.contains(side)
                    || (side.starts_with("scip:") && wanted_keys.contains(&symbol_join_key(side)));
                if hit && kinds.is_none_or(|ks| ks.contains(&e.kind.as_str())) {
                    matches.push((bid.clone(), e));
                }
            }
        }
        matches.sort_by(|a, b| {
            (&a.1.src, &a.1.kind, &a.1.dst, canonical(&a.1.proof), &a.0).cmp(&(
                &b.1.src,
                &b.1.kind,
                &b.1.dst,
                canonical(&b.1.proof),
                &b.0,
            ))
        });
        matches.truncate(limit);
        Ok(matches)
    }

    fn batch_package_versions(&self, batch_id: &str) -> Result<PackageVersionsMap> {
        let mut out = PackageVersionsMap::new();
        for e in self.read_batch(batch_id)?.edges {
            if e.kind == "references" {
                if let (Some(pk), Some(parsed)) =
                    (symbol_package_key(&e.dst), parse_scip_symbol(&e.dst))
                {
                    out.entry(pk)
                        .or_default()
                        .insert(parsed.version.to_string());
                }
            }
        }
        Ok(out)
    }

    fn symbol_meta_by_join_keys(
        &self,
        batch_ids: &[String],
        join_keys: &[String],
    ) -> Result<Vec<(String, crate::model::SymbolMeta)>> {
        let wanted: BTreeSet<&str> = join_keys.iter().map(String::as_str).collect();
        let mut out = Vec::new();
        for bid in batch_ids {
            for m in self.read_batch(bid)?.symbol_meta {
                if wanted.contains(m.join_key.as_str()) {
                    out.push((bid.clone(), m));
                }
            }
        }
        Ok(out)
    }

    fn symbol_meta_by_enclosing(
        &self,
        batch_ids: &[String],
        enclosing_types: &[String],
    ) -> Result<Vec<(String, crate::model::SymbolMeta)>> {
        let wanted: BTreeSet<&str> = enclosing_types.iter().map(String::as_str).collect();
        let mut out = Vec::new();
        for bid in batch_ids {
            for m in self.read_batch(bid)?.symbol_meta {
                if wanted.contains(m.enclosing_type.as_str()) {
                    out.push((bid.clone(), m));
                }
            }
        }
        Ok(out)
    }

    fn symbol_meta_by_method_names(
        &self,
        batch_ids: &[String],
        method_names: &[String],
    ) -> Result<Vec<(String, crate::model::SymbolMeta)>> {
        let wanted: BTreeSet<&str> = method_names.iter().map(String::as_str).collect();
        let mut out = Vec::new();
        for bid in batch_ids {
            for m in self.read_batch(bid)?.symbol_meta {
                if wanted.contains(m.method_name.as_str()) {
                    out.push((bid.clone(), m));
                }
            }
        }
        Ok(out)
    }

    fn symbol_meta_with_embeds(
        &self,
        batch_ids: &[String],
    ) -> Result<Vec<(String, crate::model::SymbolMeta)>> {
        let mut out = Vec::new();
        for bid in batch_ids {
            for m in self.read_batch(bid)?.symbol_meta {
                if !m.embedded_types.is_empty() {
                    out.push((bid.clone(), m));
                }
            }
        }
        Ok(out)
    }

    fn symbol_meta_by_files(
        &self,
        batch_ids: &[String],
        file_nodes: &[String],
    ) -> Result<Vec<(String, crate::model::SymbolMeta)>> {
        let wanted: BTreeSet<&str> = file_nodes.iter().map(String::as_str).collect();
        let mut out = Vec::new();
        for bid in batch_ids {
            for m in self.read_batch(bid)?.symbol_meta {
                if wanted.contains(m.def_file.as_str()) {
                    out.push((bid.clone(), m));
                }
            }
        }
        Ok(out)
    }

    fn skipped_files_for_batches(
        &self,
        batch_ids: &[String],
    ) -> Result<Vec<(String, crate::model::SkippedFileRecord)>> {
        let mut out = Vec::new();
        for bid in batch_ids {
            for sf in self.read_batch(bid)?.skipped_files {
                out.push((bid.clone(), sf));
            }
        }
        Ok(out)
    }

    fn find_indexed_targets_for_commit(&self, repo: &str, commit: &str) -> Result<Vec<Value>> {
        let mut out: Vec<Value> = self
            .info
            .iter()
            .filter(|t| {
                t.get("repo").and_then(Value::as_str) == Some(repo)
                    && t.get("commit").and_then(Value::as_str) == Some(commit)
                    && t.get("status").and_then(Value::as_str) == Some("indexed")
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            (
                a.get("target").and_then(Value::as_str).unwrap_or(""),
                a.get("batch").and_then(Value::as_str).unwrap_or(""),
            )
                .cmp(&(
                    b.get("target").and_then(Value::as_str).unwrap_or(""),
                    b.get("batch").and_then(Value::as_str).unwrap_or(""),
                ))
        });
        Ok(out)
    }

    fn extra_gaps(&self) -> Vec<Gap> {
        match self.gaps.lock() {
            Ok(gaps) => gaps.iter().cloned().collect(),
            Err(poisoned) => {
                let mut out: Vec<Gap> = poisoned.into_inner().iter().cloned().collect();
                out.push(Gap::new(
                    "INTERNAL_LOCK_POISONED",
                    &self.name,
                    "artifact store gap tracker lock poisoned",
                ));
                out
            }
        }
    }

    fn execution_stats(&self) -> Option<ExecutionStats> {
        let mat = self.materialized.lock().ok()?;
        let decoded_targets: Vec<[String; 2]> = self
            .info
            .iter()
            .filter(|r| {
                r.get("batch")
                    .and_then(Value::as_str)
                    .is_some_and(|b| mat.contains_key(b))
            })
            .map(|r| {
                [
                    r["repo"].as_str().unwrap_or("").to_string(),
                    r["target"].as_str().unwrap_or("").to_string(),
                ]
            })
            .collect();
        Some(ExecutionStats {
            decoded_targets,
            durable_graph: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poisoned_sqlite_postings_rebuilds_from_sqlite_and_clears_poison() {
        let store = SQLiteStore::open_memory().unwrap();
        let sym = "scip:test pkg 1.0 a().";
        let batch = Batch {
            edges: vec![Edge::new(
                "file:demo/a/index.ts",
                "references",
                sym,
                json!({}),
            )],
            gaps: vec![],
            ..Default::default()
        };
        let manifest = json!({"targets": [{"batch": "b1", "repo": "demo/a", "target": "ts"}]});
        store
            .publish(
                "v1",
                &manifest,
                &BTreeMap::from([("b1".to_string(), batch)]),
            )
            .unwrap();

        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                let mut g = store.postings.write().unwrap();
                // Insert bogus loaded batch entry without populating postings to simulate torn state.
                g.loaded_batches.insert("b1".to_string());
                panic!("intentional postings poison");
            })
            .join()
        });
        assert!(store.postings.is_poisoned());

        let got = store
            .candidate_ref_batches(&["b1".to_string()], sym)
            .unwrap();
        assert_eq!(got, vec!["b1".to_string()]);
        assert!(!store.postings.is_poisoned());
    }

    #[test]
    fn poisoned_artifact_store_locks_fail_closed_and_emit_gap() {
        let store = ArtifactStore::open(Path::new("examples/demo.json")).unwrap();
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                let _g = store.materialized.lock().unwrap();
                panic!("poison materialized");
            })
            .join()
        });
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                let _g = store.gaps.lock().unwrap();
                panic!("poison gaps");
            })
            .join()
        });
        assert!(matches!(
            store.read_batch("b-missing"),
            Err(LinchpinError::Storage(_))
        ));
        assert!(store.execution_stats().is_none());
        let gaps = store.extra_gaps();
        assert!(
            gaps.iter().any(|g| g.code == "INTERNAL_LOCK_POISONED"),
            "expected INTERNAL_LOCK_POISONED gap, got {gaps:?}"
        );
    }

    #[test]
    fn jiff_timestamp_formats_rfc3339_micros_utc() {
        let ts = format!("{:.6}", Timestamp::now());
        assert_eq!(ts.len(), 27, "ts={ts}");
        assert!(ts.ends_with('Z'), "ts={ts}");
        assert_eq!(ts.as_bytes()[10], b'T', "ts={ts}");
        assert_eq!(ts.as_bytes()[19], b'.', "ts={ts}");
    }
}

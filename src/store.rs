//! Immutable batch storage with bundled C SQLite, atomic view pointers (B7),
//! and an in-memory Roaring bitmap reverse-postings index for scoped intersection.

use crate::model::{canonical, digest, part, Batch, Edge, Gap, LinchpinError, Result};
use crate::runtime::read_runtime;
use crate::supply::read_supply;
use chrono::Utc;
use roaring::RoaringBitmap;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PointerInfo {
    pub alias: String,
    pub old_view: Option<String>,
    pub view: String,
    pub updated_at: String,
}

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
    /// after Roaring bitmap intersection `incoming(hash(symbol)) ∩ selected_batches`.
    /// Callers MUST always post-check the full SCIP descriptor bytes on fetched proofs.
    fn candidate_ref_batches(
        &self,
        selected_batches: &[String],
        _symbol: &str,
    ) -> Result<Vec<String>> {
        Ok(selected_batches.to_vec())
    }
    fn extra_gaps(&self) -> Vec<Gap> {
        Vec::new()
    }
    fn execution_stats(&self) -> Option<Value> {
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
    loaded_batches: usize,
}

impl RoaringPostings {
    fn sync(&mut self, conn: &Connection) -> Result<()> {
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM batches", [], |r| r.get(0))?;
        if count as usize == self.loaded_batches && !self.ord_to_batch.is_empty() {
            return Ok(());
        }
        let mut stmt = conn.prepare("SELECT id FROM batches ORDER BY id")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            let bid = row?;
            if !self.batch_to_ord.contains_key(&bid) {
                let ord = self.ord_to_batch.len() as u32;
                self.batch_to_ord.insert(bid.clone(), ord);
                self.ord_to_batch.push(bid);
            }
        }
        let mut rstmt = conn.prepare("SELECT dst, batch FROM facts WHERE kind = 'references'")?;
        let rrows =
            rstmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        self.incoming_refs.clear();
        for row in rrows {
            let (dst, bid) = row?;
            if let Some(&ord) = self.batch_to_ord.get(&bid) {
                self.incoming_refs
                    .entry(symbol_hash_u64(&dst))
                    .or_default()
                    .insert(ord);
            }
        }
        self.loaded_batches = self.ord_to_batch.len();
        Ok(())
    }

    fn intersect(&self, selected: &[String], symbol: &str) -> Vec<String> {
        let Some(incoming) = self.incoming_refs.get(&symbol_hash_u64(symbol)) else {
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
    conn: Mutex<Connection>,
    postings: Mutex<RoaringPostings>,
}

impl SQLiteStore {
    pub fn open(path: &str) -> Result<Self> {
        let is_uri = path.starts_with("file:");
        let is_ro = is_uri && path.contains("mode=ro");
        let flags = if is_ro {
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
        } else if is_uri {
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
        } else {
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
        };
        let conn = Connection::open_with_flags(path, flags)?;
        conn.busy_timeout(std::time::Duration::from_secs(20))?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        if !is_ro {
            ensure_schema(&conn)?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
            postings: Mutex::new(RoaringPostings::default()),
        })
    }

    pub fn open_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        ensure_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            postings: Mutex::new(RoaringPostings::default()),
        })
    }
}

fn ensure_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS batches(id TEXT PRIMARY KEY);
         CREATE TABLE IF NOT EXISTS facts(
             batch TEXT REFERENCES batches(id), src TEXT, kind TEXT, dst TEXT, proof TEXT,
             PRIMARY KEY (src, kind, dst, proof, batch)
         ) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS inbound ON facts(dst, kind, src, batch);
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
         );",
    )?;
    Ok(())
}

fn has_pointer_table(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='view_pointers'",
        [],
        |_| Ok(()),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

fn verify_view_batches(conn: &Connection, view_name: &str) -> Result<()> {
    let body: String = conn
        .query_row("SELECT body FROM views WHERE name = ?", [view_name], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| LinchpinError::NotFound(view_name.to_string()))?;
    let manifest: Value = serde_json::from_str(&body)?;
    for target in manifest
        .get("targets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(bid) = target.get("batch").and_then(Value::as_str) {
            let exists: Option<i64> = conn
                .query_row("SELECT 1 FROM batches WHERE id = ?", [bid], |r| r.get(0))
                .optional()?;
            if exists.is_none() {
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
    let view_collision: Option<i64> = conn
        .query_row("SELECT 1 FROM views WHERE name = ?", [alias], |r| r.get(0))
        .optional()?;
    if view_collision.is_some() {
        return Err(LinchpinError::Usage(format!(
            "pointer alias collides with immutable view name: {alias:?}"
        )));
    }
    let old: Option<String> = conn
        .query_row(
            "SELECT view_name FROM view_pointers WHERE alias = ?",
            [alias],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(expected) = expected_view {
        if old.as_deref() != Some(expected) {
            return Err(LinchpinError::Usage(format!(
                "CAS mismatch for {alias:?}: expected {expected:?}, found {old:?}"
            )));
        }
    }
    let ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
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
        let body = canonical(manifest);
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if has_pointer_table(&tx) {
            let ptr_collision: Option<i64> = tx
                .query_row("SELECT 1 FROM view_pointers WHERE alias = ?", [name], |r| {
                    r.get(0)
                })
                .optional()?;
            if ptr_collision.is_some() {
                return Err(LinchpinError::Usage(format!(
                    "immutable view name collides with existing pointer alias: {name:?}"
                )));
            }
        }
        let old: Option<String> = tx
            .query_row("SELECT body FROM views WHERE name = ?", [name], |r| {
                r.get(0)
            })
            .optional()?;
        if let Some(existing) = old {
            if existing != body {
                return Err(LinchpinError::Usage(format!(
                    "immutable view already exists: {name}"
                )));
            }
            return Ok(());
        }
        for (bid, batch) in batches {
            let inserted = tx.execute("INSERT OR IGNORE INTO batches(id) VALUES (?)", [bid])?;
            if inserted > 0 {
                let mut stmt = tx.prepare_cached(
                    "INSERT OR IGNORE INTO facts(batch, src, kind, dst, proof) VALUES (?, ?, ?, ?, ?)",
                )?;
                for e in &batch.edges {
                    stmt.execute(params![bid, e.src, e.kind, e.dst, canonical(&e.proof)])?;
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
                let found: Option<i64> = tx
                    .query_row("SELECT 1 FROM batches WHERE id = ?", [bid], |r| r.get(0))
                    .optional()?;
                if found.is_none() {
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
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let direct: Option<String> = conn
            .query_row("SELECT body FROM views WHERE name = ?", [name], |r| {
                r.get(0)
            })
            .optional()?;
        let body = match direct {
            Some(b) => Some(b),
            None if has_pointer_table(&conn) => conn
                .query_row(
                    "SELECT v.body FROM view_pointers p JOIN views v ON v.name = p.view_name WHERE p.alias = ?",
                    [name],
                    |r| r.get(0),
                )
                .optional()?,
            None => None,
        };
        match body {
            Some(s) => Ok(serde_json::from_str(&s)?),
            None => Err(LinchpinError::NotFound(name.to_string())),
        }
    }

    fn list_views(&self) -> Result<Vec<String>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare("SELECT name FROM views ORDER BY name")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn resolve_view_name(&self, name: &str) -> Result<String> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let direct: Option<String> = conn
            .query_row("SELECT name FROM views WHERE name = ?", [name], |r| {
                r.get(0)
            })
            .optional()?;
        if let Some(n) = direct {
            return Ok(n);
        }
        if has_pointer_table(&conn) {
            if let Some(n) = conn
                .query_row(
                    "SELECT view_name FROM view_pointers WHERE alias = ?",
                    [name],
                    |r| r.get(0),
                )
                .optional()?
            {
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
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let info = swap_pointer(&tx, alias, view_name, expected_view)?;
        tx.commit()?;
        Ok(info)
    }

    fn get_pointer(&self, alias: &str) -> Result<PointerInfo> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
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
        match row {
            Some((a, v, ts)) => Ok(PointerInfo {
                alias: a,
                old_view: None,
                view: v,
                updated_at: ts,
            }),
            None => Err(LinchpinError::NotFound(alias.to_string())),
        }
    }

    fn rollback_pointer(&self, alias: &str, target_view: Option<&str>) -> Result<PointerInfo> {
        validate_alias(alias)?;
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current: String = tx
            .query_row(
                "SELECT view_name FROM view_pointers WHERE alias = ?",
                [alias],
                |r| r.get(0),
            )
            .optional()?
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
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let nodes_json = canonical(&nodes);
        let batches_json = canonical(&batch_ids);
        let sql = if kinds.is_some() {
            format!(
                "SELECT batch, src, kind, dst, proof FROM facts
                 WHERE {side} IN (SELECT value FROM json_each(?1))
                   AND batch IN (SELECT value FROM json_each(?2))
                   AND kind IN (SELECT value FROM json_each(?3))
                 ORDER BY src, kind, dst, proof, batch LIMIT ?4"
            )
        } else {
            format!(
                "SELECT batch, src, kind, dst, proof FROM facts
                 WHERE {side} IN (SELECT value FROM json_each(?1))
                   AND batch IN (SELECT value FROM json_each(?2))
                 ORDER BY src, kind, dst, proof, batch LIMIT ?3"
            )
        };
        let mut stmt = conn.prepare(&sql)?;
        let map_row =
            |r: &rusqlite::Row<'_>| -> rusqlite::Result<(String, String, String, String, String)> {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            };
        let raw_rows: Vec<(String, String, String, String, String)> = if let Some(ks) = kinds {
            let kinds_json = canonical(&ks);
            stmt.query_map(
                params![nodes_json, batches_json, kinds_json, limit as i64],
                map_row,
            )?
            .collect::<rusqlite::Result<_>>()?
        } else {
            stmt.query_map(params![nodes_json, batches_json, limit as i64], map_row)?
                .collect::<rusqlite::Result<_>>()?
        };
        let mut out = Vec::with_capacity(raw_rows.len());
        for (bid, src, kind, dst, proof_s) in raw_rows {
            out.push((
                bid,
                Edge::new(src, kind, dst, serde_json::from_str(&proof_s)?),
            ));
        }
        Ok(out)
    }

    fn candidate_ref_batches(
        &self,
        selected_batches: &[String],
        symbol: &str,
    ) -> Result<Vec<String>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut postings = self.postings.lock().expect("postings lock poisoned");
        postings.sync(&conn)?;
        Ok(postings.intersect(selected_batches, symbol))
    }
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
        let root = manifest_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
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
        let mut mat = self.materialized.lock().expect("artifact lock poisoned");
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
            .expect("artifact gaps lock")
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
                if wanted.contains(side) && kinds.is_none_or(|ks| ks.contains(&e.kind.as_str())) {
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

    fn extra_gaps(&self) -> Vec<Gap> {
        self.gaps
            .lock()
            .expect("artifact gaps lock")
            .iter()
            .cloned()
            .collect()
    }

    fn execution_stats(&self) -> Option<Value> {
        let mat = self.materialized.lock().expect("artifact lock poisoned");
        let decoded: Vec<Value> = self
            .info
            .iter()
            .filter(|r| {
                r.get("batch")
                    .and_then(Value::as_str)
                    .is_some_and(|b| mat.contains_key(b))
            })
            .map(|r| json!([r["repo"], r["target"]]))
            .collect();
        Some(json!({"decoded_targets": decoded, "durable_graph": false}))
    }
}

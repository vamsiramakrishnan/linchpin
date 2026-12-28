//! Read-only `Store` over a manifest and its artifacts, decoding each target on first use.
//! It depends on ingestion, so it lives outside `store`, which ingestion depends on.

use crate::ingestion::{build_target, validate_targets};
use crate::model::{
    canonical, digest, parent_or_dot, parse_scip_symbol, part, symbol_join_key, symbol_package_key,
    Batch, Edge, Gap, LinchpinError, Result,
};
use crate::repos::{identify, IdentifiedManifest, RepoDirectory};
use crate::runtime::read_runtime;
use crate::store::{ExecutionStats, PackageVersionsMap, PointerInfo, Store};
use crate::supply::read_supply;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Read-only on-demand manifest store (via `LINCHPIN_MANIFEST`). Never writes to SQLite.
pub struct ArtifactStore {
    name: String,
    root: PathBuf,
    repos: RepoDirectory,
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

        let IdentifiedManifest {
            targets, directory, ..
        } = identify(&doc, RepoDirectory::default())?;
        for raw in &targets {
            let (row, batch) = build_target(raw, &root, false)?;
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
        validate_targets(&mut info)?;
        Ok(Self {
            name,
            root,
            repos: directory,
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
            _ => build_target(raw, &self.root, false)?.1,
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

    fn repos(&self) -> Result<RepoDirectory> {
        Ok(self.repos.clone())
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
        if kinds == Some(&[]) || limit == 0 {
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
}

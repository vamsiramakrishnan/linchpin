//! Read-only `Store` over a manifest and its artifacts, decoding each target on first use.
//! It depends on ingestion, so it lives outside `store`, which ingestion depends on.

use crate::facts::{FactFile, FactSource};
use crate::ingestion::{build_target, validate_targets};
use crate::model::{digest, parent_or_dot, part, Batch, Gap, LinchpinError, Result};
use crate::repos::{identify, IdentifiedManifest, RepoDirectory};
use crate::runtime::read_runtime;
use crate::store::{ExecutionStats, PointerInfo, Store};
use crate::supply::read_supply;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Read-only on-demand manifest store (via `LINCHPIN_MANIFEST`). Never writes to SQLite.
pub struct ArtifactStore {
    name: String,
    root: PathBuf,
    repos: RepoDirectory,
    info: Vec<Value>,
    pending: BTreeMap<String, (String, Value)>,
    materialized: Mutex<BTreeMap<String, Arc<FactFile>>>,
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
            let facts = FactFile::build(&FactSource::from_row(&row, &batch)?)?;
            materialized.insert(bid.clone(), Arc::new(facts));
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
}

fn layer_accepts_prefixes(layer: &str, prefixes: &BTreeSet<&str>) -> bool {
    let allowed: &[&str] = match layer {
        "static" => &["repo", "file", "scip", "scip-join", "pkg", "service"],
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

    fn facts(&self, bid: &str) -> Result<Arc<FactFile>> {
        let poisoned = |_| LinchpinError::Storage("artifact store lock poisoned".to_string());
        let mut open = self.materialized.lock().map_err(poisoned)?;
        if let Some(facts) = open.get(bid) {
            return Ok(facts.clone());
        }
        let evidence = self.pending.get(bid);
        let row = self.info.iter().find(|row| row["batch"] == bid);
        let (Some((layer, raw)), Some(row)) = (evidence, row) else {
            return Err(LinchpinError::Storage(format!("unknown batch {bid}")));
        };
        let batch = match layer.as_str() {
            "runtime" => read_runtime(raw, &self.root)?,
            _ => read_supply(raw, &self.root)?,
        };
        let facts = Arc::new(FactFile::build(&FactSource::from_row(row, &batch)?)?);
        let gaps = self.gaps.lock();
        gaps.map_err(|_| LinchpinError::Storage("artifact store lock poisoned".to_string()))?
            .extend(batch.gaps);
        open.insert(bid.to_string(), facts.clone());
        Ok(facts)
    }

    /// Supply and runtime evidence is read only for a node it can hold.
    fn candidates(
        &self,
        batch_ids: &[String],
        nodes: &[String],
        _reverse: bool,
    ) -> Result<Vec<String>> {
        let prefixes: BTreeSet<&str> = nodes.iter().filter_map(|n| n.split(':').next()).collect();
        let ids: BTreeSet<&String> = batch_ids.iter().collect();
        let accepts = |id: &&String| {
            let layer = self.pending.get(*id);
            layer.is_none_or(|(layer, _)| layer_accepts_prefixes(layer, &prefixes))
        };
        Ok(ids.into_iter().filter(accepts).cloned().collect())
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
            store.facts("b-missing"),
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

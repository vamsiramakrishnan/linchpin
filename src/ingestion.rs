//! Immutable view ingestion from trusted CI manifests with explicit UNINDEXED tombstones.

use crate::model::{
    canonical, digest, file_id, parent_or_dot, part, relative, repo_id, safe_join, service_id,
    sha256_hex, validate_edge_signature, validate_sha, Batch, Edge, Gap, LinchpinError, Result,
    SkippedFileRecord,
};
use crate::parallel::{cores, in_parallel};
use crate::repos::{identify, IdentifiedManifest};
use crate::runtime::read_runtime;
use crate::scip::read_scip_bytes_with_docs;
use crate::store::Store;
use crate::supply::{read_supply, require_purl};
use crate::syntax::{
    file_and_decl_ast_meta, indexed_language, summarize_skipped_file, FileAstMeta,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

fn attach_build_identities(row: &Value, batch: &mut Batch) -> Result<()> {
    let repo = row["repo"].as_str().unwrap_or("");
    let purl = row.get("purl").and_then(Value::as_str);
    if let Some(p) = purl {
        if require_purl(Some(p), None)? != p {
            return Err(LinchpinError::Usage(
                "expected a canonical, versioned PURL".to_string(),
            ));
        }
        batch.edges.push(Edge::new(
            p,
            "built_from",
            repo_id(repo)?,
            json!({"source": "build"}),
        ));
    }
    if let Some(props) = row.get("service").and_then(Value::as_object) {
        let ns = props
            .get("service.namespace")
            .and_then(Value::as_str)
            .ok_or_else(|| LinchpinError::Usage("service missing namespace".to_string()))?;
        let name = props
            .get("service.name")
            .and_then(Value::as_str)
            .ok_or_else(|| LinchpinError::Usage("service missing name".to_string()))?;
        let env = props
            .get("deployment.environment.name")
            .and_then(Value::as_str)
            .ok_or_else(|| LinchpinError::Usage("service missing environment".to_string()))?;
        let ver = props
            .get("service.version")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                LinchpinError::Usage("service mapping needs service.version".to_string())
            })?;
        let p = purl.ok_or_else(|| {
            LinchpinError::Usage("service mapping needs service.version and build PURL".to_string())
        })?;
        let sid = service_id(ns, name, env)?;
        batch.edges.push(Edge::new(
            sid,
            "runs",
            p,
            json!({"source": "deployment", "version": ver}),
        ));
    }
    Ok(())
}

pub(crate) fn freeze_target(row: &mut Value, batch: &mut Batch) -> Result<()> {
    for e in &batch.edges {
        validate_edge_signature(e)?;
    }
    let mut unique: BTreeMap<String, Edge> = BTreeMap::new();
    for e in batch.edges.drain(..) {
        unique.insert(canonical(&e), e);
    }
    let edge_keys: Vec<String> = unique.keys().cloned().collect();
    batch.edges = unique.into_values().collect();
    let mut gap_set: BTreeSet<Gap> = batch.gaps.drain(..).collect();
    let gaps_vec: Vec<Gap> = gap_set.iter().cloned().collect();
    batch.gaps = gaps_vec.clone();
    row["gaps"] = serde_json::to_value(&gaps_vec)?;
    // The store keeps one copy of the facts under each ID, so the ID must cover all of them.
    let bid = digest(&json!([
        2,
        row["repo"],
        row["target"],
        edge_keys,
        gaps_vec,
        batch.symbol_meta,
        batch.skipped_files,
        batch.between,
    ]));
    row["batch"] = json!(bid);
    gap_set.clear();
    Ok(())
}

fn unindexed_target(
    mut row: Value,
    repo: &str,
    target: &str,
    why: impl Into<String>,
) -> Result<(Value, Batch)> {
    let mut batch = Batch {
        edges: vec![],
        gaps: vec![Gap::new("UNINDEXED", format!("{repo}:{target}"), why)],
        ..Default::default()
    };
    freeze_target(&mut row, &mut batch)?;
    Ok((row, batch))
}

/// The files that a target's map covers only in part. They are read like files it leaves out, so
/// they need `sources`.
fn partial_files(raw: &Value) -> Result<BTreeSet<String>> {
    let Some(list) = raw.get("partial_files") else {
        return Ok(BTreeSet::new());
    };
    let usage = |why: &str| LinchpinError::Usage(why.to_string());
    if !raw.get("sources").is_some_and(Value::is_string) {
        return Err(usage("`partial_files` needs `sources`"));
    }
    let list = list.as_array();
    let list = list.ok_or_else(|| usage("`partial_files` must be a list of files"))?;
    list.iter()
        .map(|file| {
            let file = file.as_str();
            let file = file.ok_or_else(|| usage("`partial_files` must be a list of files"))?;
            relative(file)?;
            Ok(file.to_string())
        })
        .collect()
}

/// Build one target. [`crate::repos::identify`] has already replaced repo names with keys.
pub(crate) fn build_target(raw: &Value, root: &Path, preview: bool) -> Result<(Value, Batch)> {
    let repo = raw
        .get("repo")
        .and_then(Value::as_str)
        .ok_or_else(|| LinchpinError::Usage("target missing repo".to_string()))?;
    let target = raw
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| LinchpinError::Usage("target missing target name".to_string()))?;
    part(target)?;
    let commit = raw
        .get("commit")
        .and_then(Value::as_str)
        .ok_or_else(|| LinchpinError::Usage("target missing commit".to_string()))?;
    validate_sha(commit, true)?;
    if let Some(inputs) = raw.get("inputs").and_then(Value::as_str) {
        validate_sha(inputs, false)?;
    }
    let module_root = match raw.get("root") {
        None => None,
        Some(Value::String(folder)) => {
            relative(folder)?;
            Some(folder.as_str())
        }
        Some(_) => {
            let message = "`root` must be a folder in the repo";
            return Err(LinchpinError::Usage(message.to_string()));
        }
    };
    let partial = partial_files(raw)?;
    if let Some(pins) = raw.get("pins").and_then(Value::as_object) {
        for (name, rev) in pins {
            repo_id(name)?;
            crate::model::parse_pin_spec(name, rev.as_str().unwrap_or(""))?;
        }
    }
    let mut row_map = Map::new();
    for key in [
        "repo", "commit", "target", "indexer", "inputs", "purl", "service", "pins", "root",
    ] {
        if let Some(v) = raw.get(key) {
            row_map.insert(key.to_string(), v.clone());
        }
    }
    row_map.insert("status".to_string(), json!("unindexed"));
    row_map.insert("files".to_string(), json!({}));
    let mut row = Value::Object(row_map);
    if raw["status"] == "text" {
        // Without Go code there is nothing to map, so a missing map is no gap.
        row["status"] = json!("text");
        let mut batch = Batch::default();
        freeze_target(&mut row, &mut batch)?;
        return Ok((row, batch));
    }

    let scip_rel = raw.get("scip").and_then(Value::as_str);
    let indexer = raw.get("indexer").and_then(Value::as_str);
    let sha_expected = raw.get("sha256").and_then(Value::as_str);
    let (Some(scip_rel), Some(indexer), Some(expected_sha)) = (scip_rel, indexer, sha_expected)
    else {
        let reason = raw
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("build check, indexer or artifact missing");
        return unindexed_target(row, repo, target, reason);
    };
    if raw.get("status").and_then(Value::as_str) != Some("indexed")
        || raw.get("verified").and_then(Value::as_bool) != Some(true)
    {
        let reason = raw
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("build check, indexer or artifact missing");
        return unindexed_target(row, repo, target, reason);
    }
    let scip_path = safe_join(root, scip_rel)?;
    if !scip_path.is_file() {
        return unindexed_target(row, repo, target, "SCIP file absent");
    }
    if preview {
        if let Some(checksums) = raw.get("checksums").and_then(Value::as_object) {
            let mut files = Map::new();
            for (p, v) in checksums {
                let s = v.as_str().unwrap_or("");
                validate_sha(s, false)?;
                files.insert(file_id(repo, p)?, json!(s));
            }
            validate_sha(expected_sha, false)?;
            row["files"] = Value::Object(files);
            row["artifact"] = json!(expected_sha);
            row["status"] = json!("indexed");
            let mut empty = Batch::default();
            freeze_target(&mut row, &mut empty)?;
            return Ok((row, empty));
        }
    }
    let scip_bytes = fs::read(&scip_path)?;
    let actual_sha = sha256_hex(&scip_bytes);
    row["artifact"] = json!(actual_sha);
    if actual_sha != expected_sha {
        return unindexed_target(row, repo, target, "SCIP digest mismatch");
    }
    let (mut batch, docs) =
        match read_scip_bytes_with_docs(&scip_bytes, &scip_path, repo, module_root) {
            Ok(res) => res,
            Err(e) => return unindexed_target(row, repo, target, e.to_string()),
        };
    if docs.is_empty() {
        return unindexed_target(
            row,
            repo,
            target,
            "empty index, missing tool metadata or compiler diagnostic",
        );
    }
    if batch.edges.is_empty() && !batch.gaps.is_empty() {
        let mut fallback = Batch {
            edges: vec![],
            gaps: vec![Gap::new(
                "UNINDEXED",
                format!("{repo}:{target}"),
                "no eligible global occurrences",
            )],
            ..Default::default()
        };
        fallback.gaps.extend(batch.gaps);
        freeze_target(&mut row, &mut fallback)?;
        return Ok((row, fallback));
    }
    let expected_tool = raw
        .get("tool_name")
        .and_then(Value::as_str)
        .unwrap_or(indexer);
    if batch
        .edges
        .iter()
        .any(|e| e.proof.get("indexer").and_then(Value::as_str) != Some(expected_tool))
    {
        return unindexed_target(row, repo, target, "SCIP producer mismatch");
    }
    let mut hashes: BTreeMap<String, String> = raw
        .get("checksums")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
        .collect();
    if let Some(sources_rel) = raw.get("sources").and_then(Value::as_str) {
        let src_dir = safe_join(root, sources_rel)?;
        let mut def_lines_by_file: BTreeMap<String, Vec<(String, i32)>> = BTreeMap::new();
        for e in &batch.edges {
            if e.kind == "defined_in" {
                if let (Some(rel_p), Some(line_0)) = (
                    e.proof.get("path").and_then(Value::as_str),
                    e.proof
                        .get("range")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(Value::as_i64),
                ) {
                    def_lines_by_file
                        .entry(rel_p.to_string())
                        .or_default()
                        .push((crate::model::symbol_join_key(&e.src), line_0 as i32));
                }
            }
        }
        let meta_idx_by_jk: BTreeMap<String, usize> = batch
            .symbol_meta
            .iter()
            .enumerate()
            .map(|(i, m)| (m.join_key.clone(), i))
            .collect();
        let tool_version = batch
            .edges
            .iter()
            .find_map(|e| {
                e.proof
                    .get("version")
                    .and_then(Value::as_str)
                    .map(String::from)
            })
            .unwrap_or_default();
        type TypeOcc = (i32, i32, i32, i64, String);
        let mut ts_type_defs: BTreeMap<String, Vec<TypeOcc>> = BTreeMap::new();
        let mut ts_type_refs: BTreeMap<String, Vec<TypeOcc>> = BTreeMap::new();
        let mut seen_impl_pairs: BTreeSet<(String, String)> = BTreeSet::new();
        if indexer == "scip-typescript" {
            for e in &batch.edges {
                if e.kind == "implements" {
                    seen_impl_pairs.insert((
                        crate::model::symbol_join_key(&e.src),
                        crate::model::symbol_join_key(&e.dst),
                    ));
                    continue;
                }
                let (is_def, sym) = if e.kind == "defined_in" && e.src.ends_with('#') {
                    (true, &e.src)
                } else if e.kind == "references" && e.dst.ends_with('#') {
                    (false, &e.dst)
                } else {
                    continue;
                };
                let (Some(rel_p), Some(arr)) = (
                    e.proof.get("path").and_then(Value::as_str),
                    e.proof.get("range").and_then(Value::as_array),
                ) else {
                    continue;
                };
                if arr.len() != 4 {
                    continue;
                }
                let (Some(l0), Some(c0), Some(c1)) =
                    (arr[0].as_i64(), arr[1].as_i64(), arr[3].as_i64())
                else {
                    continue;
                };
                let enc = e
                    .proof
                    .get("position_encoding")
                    .and_then(Value::as_i64)
                    .unwrap_or(2);
                let occ = (l0 as i32, c0 as i32, c1 as i32, enc, sym.clone());
                if is_def {
                    ts_type_defs.entry(rel_p.to_string()).or_default().push(occ);
                } else {
                    ts_type_refs.entry(rel_p.to_string()).or_default().push(occ);
                }
            }
        }
        let mut extra_impl_edges: Vec<Edge> = Vec::new();
        let mut file_ast_hashes = Map::new();
        // Parsing is most of the work here, and each file is on its own.
        let read = |doc: &String| -> Result<Option<(String, Option<FileAstMeta>)>> {
            let f = safe_join(&src_dir, doc)?;
            if !f.is_file() {
                return Ok(None);
            }
            let bytes = fs::read(&f)?;
            let meta = std::str::from_utf8(&bytes).ok().map(|text| {
                let pairs = def_lines_by_file.get(doc).map(Vec::as_slice).unwrap_or(&[]);
                let lines: Vec<i32> = pairs.iter().map(|(_, ln)| *ln).collect();
                file_and_decl_ast_meta(doc, text, &lines)
            });
            Ok(Some((sha256_hex(&bytes), meta)))
        };
        for (doc, read) in docs.iter().zip(in_parallel(&docs, cores(), read)) {
            let Some((val, meta)) = read? else {
                return unindexed_target(
                    row,
                    repo,
                    target,
                    format!("missing indexed source: {doc}"),
                );
            };
            if let Some(prev) = hashes.get(doc) {
                if prev != &val {
                    return unindexed_target(
                        row,
                        repo,
                        target,
                        format!("source checksum mismatch: {doc}"),
                    );
                }
            }
            hashes.insert(doc.clone(), val);
            if let Some(meta) = meta {
                let pairs = def_lines_by_file.get(doc).map(Vec::as_slice).unwrap_or(&[]);
                if let Some(fh) = meta.file_hash {
                    if let Ok(fnode) = file_id(repo, doc) {
                        file_ast_hashes.insert(fnode, json!(fh));
                    }
                }
                for (jk, ln) in pairs {
                    if let (Some(idx), Some(dm)) = (meta_idx_by_jk.get(jk), meta.decls.get(ln)) {
                        if let Some(m) = batch.symbol_meta.get_mut(*idx) {
                            if m.ast_hash.is_empty() {
                                m.ast_hash = dm.ast_hash.clone();
                                m.access_modifier = dm.access_modifier.clone();
                            }
                        }
                    }
                }
                if indexer == "scip-typescript" && !meta.ts_extends.is_empty() {
                    let defs_here = ts_type_defs.get(doc).map(Vec::as_slice).unwrap_or(&[]);
                    let refs_here = ts_type_refs.get(doc).map(Vec::as_slice).unwrap_or(&[]);
                    fn match_occ(
                        occs: &[TypeOcc],
                        line_0: i32,
                        col_u8: i32,
                        col_u16: i32,
                    ) -> Option<&str> {
                        occs.iter().find_map(|(l0, c0, c1, enc, sym)| {
                            let col = if *enc == 1 { col_u8 } else { col_u16 };
                            (*l0 == line_0 && *c0 <= col && col < *c1).then_some(sym.as_str())
                        })
                    }
                    for ext in &meta.ts_extends {
                        let Some(iface_sym) = match_occ(
                            defs_here,
                            ext.iface_line,
                            ext.iface_col_u8,
                            ext.iface_col_u16,
                        ) else {
                            continue;
                        };
                        let iface_jk = crate::model::symbol_join_key(iface_sym);
                        for &(bl, bu8, bu16) in &ext.bases {
                            let Some(base_sym) = match_occ(refs_here, bl, bu8, bu16) else {
                                continue;
                            };
                            let base_jk = crate::model::symbol_join_key(base_sym);
                            if iface_jk == base_jk {
                                continue;
                            }
                            if seen_impl_pairs.insert((iface_jk.clone(), base_jk)) {
                                extra_impl_edges.push(Edge::new(
                                    iface_sym.to_string(),
                                    "implements",
                                    base_sym.to_string(),
                                    json!({
                                        "source": "ts-extends",
                                        "is_reference": true,
                                        "indexer": expected_tool,
                                        "version": tool_version,
                                    }),
                                ));
                            }
                        }
                    }
                }
            }
        }
        batch.edges.extend(extra_impl_edges);
        if !file_ast_hashes.is_empty() {
            row["file_ast_hashes"] = Value::Object(file_ast_hashes);
        }
    }
    let doc_set: BTreeSet<String> = docs.iter().cloned().collect();
    let hash_keys: BTreeSet<String> = hashes.keys().cloned().collect();
    if hash_keys != doc_set {
        return unindexed_target(
            row,
            repo,
            target,
            "indexed document inventory differs from build checksums",
        );
    }
    let mut files = Map::new();
    for doc in &docs {
        let sha = &hashes[doc];
        validate_sha(sha, false)?;
        let node = file_id(repo, doc)?;
        files.insert(node.clone(), json!(sha));
        batch.edges.push(Edge::new(
            repo_id(repo)?,
            "includes",
            node,
            json!({"path": doc}),
        ));
    }
    row["files"] = Value::Object(files);
    if let Some(sources_rel) = raw.get("sources").and_then(Value::as_str) {
        let src_dir = safe_join(root, sources_rel)?;
        if indexer == "scip-go" {
            let module_dir = match module_root {
                Some(folder) => safe_join(&src_dir, folder)?,
                None => src_dir.clone(),
            };
            if let Some(go_mod) = read_go_module_path(&module_dir) {
                row["go_module"] = json!(go_mod);
            }
        }
        let whole: BTreeSet<String> = doc_set.difference(&partial).cloned().collect();
        let mut skipped = collect_skipped_files(&src_dir, module_root, indexer, &whole)?;
        for file in &mut skipped {
            if doc_set.contains(&file.path) {
                file.reason = "partial_map".to_string();
            }
        }
        if let Some(file) = partial
            .iter()
            .find(|f| !skipped.iter().any(|s| s.path == **f))
        {
            let message = format!("`partial_files` names {file}, which is not a source file here");
            return Err(LinchpinError::Usage(message));
        }
        if !skipped.is_empty() {
            let summary: Vec<Value> = skipped
                .iter()
                .map(|sf| {
                    json!({
                        "path": sf.path,
                        "language": sf.language,
                        "reason": sf.reason,
                    })
                })
                .collect();
            row["skipped_files"] = json!(summary);
            batch.skipped_files = skipped;
        }
    }
    if let Some(file) = raw.get("between").and_then(Value::as_str) {
        batch.between = Some(serde_json::from_slice(&fs::read(safe_join(root, file)?)?)?);
    }
    attach_build_identities(&row, &mut batch)?;
    row["status"] = json!("indexed");
    freeze_target(&mut row, &mut batch)?;
    Ok((row, batch))
}

const MAX_SKIPPED_BYTES: u64 = 2 * 1024 * 1024;
const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "vendor",
    "testdata",
    "dist",
    "build",
    "target",
];

/// Whether an indexer passes over folders with this name.
pub(crate) fn skips_folder(indexer: &str, name: &str) -> bool {
    if indexer == "scip-go" {
        return name.starts_with(['.', '_'])
            || ["vendor", "testdata", "node_modules"].contains(&name);
    }
    SKIP_DIRS.contains(&name)
}

pub(crate) fn read_go_module_path(src_dir: &Path) -> Option<String> {
    let gomod = safe_join(src_dir, "go.mod").ok()?;
    let text = fs::read_to_string(gomod).ok()?;
    for line in text.lines() {
        let trimmed = line.split("//").next().unwrap_or("").trim();
        if let Some(rest) = trimmed.strip_prefix("module ") {
            let mod_path = rest.trim().trim_matches('"');
            if !mod_path.is_empty() {
                return Some(mod_path.to_string());
            }
        }
    }
    None
}

fn target_matches_source(indexer: &str, file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    match indexer {
        "scip-go" => lower.ends_with(".go"),
        "scip-typescript" => {
            !lower.ends_with(".d.ts")
                && [".ts", ".tsx", ".js", ".jsx", ".mts", ".cts"]
                    .iter()
                    .any(|ext| lower.ends_with(ext))
        }
        "scip-python" => lower.ends_with(".py"),
        "rust-analyzer" => lower.ends_with(".rs"),
        _ => false,
    }
}

/// A source file that is too large to read or is not text. Nothing is known about its content.
fn unread_file(path: String, language: &str) -> SkippedFileRecord {
    SkippedFileRecord {
        path,
        language: language.to_string(),
        reason: "unindexed_source".to_string(),
        flags: vec!["oversized_or_binary".to_string()],
        ..SkippedFileRecord::default()
    }
}

fn collect_skipped_files(
    src_dir: &Path,
    root: Option<&str>,
    indexer: &str,
    doc_set: &BTreeSet<String>,
) -> Result<Vec<SkippedFileRecord>> {
    let Some(language) = indexed_language(indexer) else {
        return Ok(Vec::new());
    };
    let top = root.unwrap_or_default();
    let mut stack = vec![top.to_string()];
    let mut out = Vec::new();
    while let Some(rel_dir) = stack.pop() {
        let abs_dir = if rel_dir.is_empty() {
            src_dir.to_path_buf()
        } else {
            let candidate = safe_join(src_dir, &rel_dir)?;
            // A folder with its own `go.mod` is another module, which has its own target.
            if rel_dir != top && indexer == "scip-go" && candidate.join("go.mod").is_file() {
                continue;
            }
            candidate
        };
        let Ok(rd) = fs::read_dir(&abs_dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            let rel = if rel_dir.is_empty() {
                name.to_string()
            } else {
                format!("{rel_dir}/{name}")
            };
            if ft.is_dir() {
                if !skips_folder(indexer, name) {
                    stack.push(rel);
                }
                continue;
            }
            if !ft.is_file() || !target_matches_source(indexer, name) || doc_set.contains(&rel) {
                continue;
            }
            let full = safe_join(src_dir, &rel)?;
            let meta = fs::metadata(&full)?;
            if meta.len() > MAX_SKIPPED_BYTES {
                out.push(unread_file(rel, language));
                continue;
            }
            match String::from_utf8(fs::read(&full)?) {
                Ok(text) => out.push(summarize_skipped_file(&rel, &text)),
                Err(_) => out.push(unread_file(rel, language)),
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

fn build_aux(layer: &str, cfg: &Value, root: &Path) -> Result<(Value, Batch)> {
    let mut batch = match layer {
        "runtime" => read_runtime(cfg, root)?,
        _ => read_supply(cfg, root)?,
    };
    let mut row = json!({
        "repo": format!("@{layer}"),
        "target": layer,
        "commit": Value::Null,
        "status": "evidence",
        "files": {},
    });
    freeze_target(&mut row, &mut batch)?;
    Ok((row, batch))
}

pub(crate) fn validate_targets(targets: &mut [Value]) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut commits: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut files: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut providers: BTreeMap<String, String> = BTreeMap::new();
    let mut deployments: BTreeMap<String, (String, String)> = BTreeMap::new();
    for t in targets.iter() {
        let repo = t["repo"].as_str().unwrap_or("").to_string();
        let target = t["target"].as_str().unwrap_or("").to_string();
        let commit = t.get("commit").and_then(Value::as_str).map(String::from);
        if t.get("status").and_then(Value::as_str) == Some("indexed") {
            let purl = t.get("purl").and_then(Value::as_str);
            if let Some(p) = purl {
                if let Some(prev) = providers.insert(p.to_string(), repo.clone()) {
                    if prev != repo {
                        return Err(LinchpinError::Usage(format!("multiple providers for {p}")));
                    }
                }
            }
            if let Some(props) = t.get("service").and_then(Value::as_object) {
                let sid = service_id(
                    props["service.namespace"].as_str().unwrap_or(""),
                    props["service.name"].as_str().unwrap_or(""),
                    props["deployment.environment.name"].as_str().unwrap_or(""),
                )?;
                let binding = (
                    props["service.version"].as_str().unwrap_or("").to_string(),
                    purl.unwrap_or("").to_string(),
                );
                if let Some(prev) = deployments.insert(sid.clone(), binding.clone()) {
                    if prev != binding {
                        return Err(LinchpinError::Usage(format!(
                            "multiple deployments for {sid}, use separate views"
                        )));
                    }
                }
            }
        }
        if !seen.insert((repo.clone(), target)) {
            return Err(LinchpinError::Usage(
                "duplicate target or inconsistent repository commits".to_string(),
            ));
        }
        if let Some(prev) = commits.insert(repo.clone(), commit.clone()) {
            if prev != commit {
                return Err(LinchpinError::Usage(
                    "duplicate target or inconsistent repository commits".to_string(),
                ));
            }
        }
        if let Some(fmap) = t.get("files").and_then(Value::as_object) {
            for (f, sha) in fmap {
                let pair = (repo.clone(), sha.as_str().unwrap_or("").to_string());
                if let Some(prev) = files.insert(f.clone(), pair.clone()) {
                    if prev != pair {
                        return Err(LinchpinError::Usage(
                            "conflicting file identities".to_string(),
                        ));
                    }
                }
            }
        }
    }
    targets.sort_by(|a, b| {
        (
            a["repo"].as_str().unwrap_or(""),
            a["target"].as_str().unwrap_or(""),
        )
            .cmp(&(
                b["repo"].as_str().unwrap_or(""),
                b["target"].as_str().unwrap_or(""),
            ))
    });
    Ok(())
}

/// Publish an immutable view from a trusted JSON manifest, optionally inheriting from `base`.
pub fn ingest(store: &dyn Store, manifest_path: &Path, base: Option<&str>) -> Result<Value> {
    let doc: Value = serde_json::from_slice(&fs::read(manifest_path)?)?;
    let name = doc
        .get("view")
        .and_then(Value::as_str)
        .ok_or_else(|| LinchpinError::Usage("manifest missing view name".to_string()))?;
    part(name)?;
    let mut parent: Vec<Value> = match base {
        Some(b) => store.view(b)?["targets"]
            .as_array()
            .cloned()
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let root = parent_or_dot(manifest_path);
    let IdentifiedManifest {
        targets: items,
        records,
        directory,
    } = identify(&doc, store.repos()?)?;
    let mut updates: BTreeSet<String> = items
        .iter()
        .filter_map(|r| r.get("repo").and_then(Value::as_str).map(String::from))
        .collect();
    for row in &mut parent {
        directory.update_keys(row, &updates);
    }
    let aux: Vec<&str> = ["supply", "runtime"]
        .into_iter()
        .filter(|l| doc.get(*l).is_some())
        .collect();
    for l in &aux {
        updates.insert(format!("@{l}"));
    }
    if updates.is_empty() {
        return Err(LinchpinError::Usage("empty update".to_string()));
    }
    let mut targets: Vec<Value> = parent
        .iter()
        .filter(|r| !updates.contains(r["repo"].as_str().unwrap_or("")))
        .cloned()
        .collect();
    let old_batches: BTreeSet<String> = parent
        .iter()
        .filter_map(|r| r.get("batch").and_then(Value::as_str).map(String::from))
        .collect();
    let mut new_batches: BTreeMap<String, Batch> = BTreeMap::new();

    let mut append = |row: Value, batch: Batch| {
        let bid = row["batch"].as_str().unwrap_or("").to_string();
        if !old_batches.contains(&bid) {
            new_batches.insert(bid, batch);
        }
        targets.push(row);
    };

    let incoming: BTreeSet<(String, String)> = items
        .iter()
        .map(|r| {
            (
                r["repo"].as_str().unwrap_or("").to_string(),
                r["target"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    let revisions: BTreeMap<String, Value> = items
        .iter()
        .map(|r| {
            (
                r["repo"].as_str().unwrap_or("").to_string(),
                r["commit"].clone(),
            )
        })
        .collect();
    for old in &parent {
        let repo = old["repo"].as_str().unwrap_or("");
        let target = old["target"].as_str().unwrap_or("");
        if let Some(rev) = revisions.get(repo) {
            if !incoming.contains(&(repo.to_string(), target.to_string())) {
                let omitted = json!({
                    "repo": repo,
                    "commit": rev,
                    "target": target,
                    "reason": "target omitted from replacement manifest",
                });
                let (r, b) = build_target(&omitted, root, false)?;
                append(r, b);
            }
        }
    }
    for raw in &items {
        let (r, b) = build_target(raw, root, false)?;
        append(r, b);
    }
    for layer in aux {
        if let Some(cfg) = doc.get(layer) {
            if !cfg.is_null() {
                let (r, b) = build_aux(layer, cfg, root)?;
                append(r, b);
            }
        }
    }
    validate_targets(&mut targets)?;
    let manifest = json!({"version": 2, "view": name, "repos": records, "targets": targets});
    store.publish(name, &manifest, &new_batches)?;
    let updated_count = targets
        .iter()
        .filter(|r| updates.contains(r["repo"].as_str().unwrap_or("")))
        .count();
    let unindexed: Vec<String> = targets
        .iter()
        .filter(|r| r["status"].as_str() == Some("unindexed"))
        .map(|r| {
            format!(
                "{}:{}",
                r["repo"].as_str().unwrap_or(""),
                r["target"].as_str().unwrap_or("")
            )
        })
        .collect();
    let gaps: Vec<Value> = targets
        .iter()
        .flat_map(|r| r["gaps"].as_array().cloned().unwrap_or_default())
        .collect();
    Ok(directory.render(json!({
        "view": name,
        "targets": targets.len(),
        "updated": updates.into_iter().collect::<Vec<_>>(),
        "inherited": targets.len() - updated_count,
        "new_to_base": new_batches.len(),
        "unindexed": unindexed,
        "gaps": gaps,
    })))
}

//! Higher-order agent primitives over immutable Linchpin views:
//! `capsule`, `overlay`, `wave`, and `bisect`.

use crate::auth::AuthorizedScope;
use crate::engine::{diff, Investigation, WalkOptions};
use crate::model::{
    canonical, digest, file_id, repo_id, safe_join, service_id, sha256_hex, Gap, LinchpinError,
    Result,
};
use crate::search::resolve_refs;
use crate::store::Store;
use regex::Regex;
use serde_json::{json, Value};
use similar::TextDiff;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

const DEFAULT_INCLUDE: &[&str] = &["callers", "pins", "design_invariants", "tests", "gaps"];

static TS_EXPORT_FN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^\s*export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)",
    )
    .unwrap()
});
static TS_EXPORT_VAR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*export\s+(?:const|let|var|class|interface|type)\s+([A-Za-z_$][\w$]*)")
        .unwrap()
});
static RS_PUB_FN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*pub(?:\([^)]*\))?\s+(?:async\s+)?fn\s+([A-Za-z_][\w]*)\s*\(([^)]*)\)")
        .unwrap()
});
static RS_PUB_TYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*pub(?:\([^)]*\))?\s+(?:struct|enum|trait|type)\s+([A-Za-z_][\w]*)")
        .unwrap()
});
static PY_DEF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^(?:async\s+)?def\s+([A-Za-z_][\w]*)\s*\(([^)]*)\)").unwrap()
});
static GUARD_PAT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z_$][\w$]*\s*(?:<=|>=|<|>|===|!==|==|!=)\s*0|throw\s+new\s+\w+|panic!\s*\(")
        .unwrap()
});
static CURSOR_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(.+):(\d+):(\d+)$").unwrap());
static SCIP_PARAM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z_$][\w$]*)\(\)\.\(([^)]+)\)$").unwrap());
static SCIP_FN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z_$][\w$]*)\(\)\.$").unwrap());

fn find_file_owner(work: &Investigation<'_>, spec: &str) -> Option<(String, String)> {
    for row in work.rows.values() {
        if row.get("status").and_then(Value::as_str) != Some("indexed") {
            continue;
        }
        let repo = row.get("repo").and_then(Value::as_str).unwrap_or("");
        let prefix = format!("{repo}/");
        if let Some(rel) = spec.strip_prefix(&prefix) {
            if let Ok(fid) = file_id(repo, rel) {
                if row
                    .get("files")
                    .and_then(Value::as_object)
                    .is_some_and(|m| m.contains_key(&fid))
                {
                    return Some((repo.to_string(), rel.to_string()));
                }
            }
        }
    }
    None
}

fn resolve_hash_focus(work: &mut Investigation<'_>, spec: &str) -> Result<Option<String>> {
    let Some((file_part, sym_name)) = spec.rsplit_once('#') else {
        return Ok(None);
    };
    let Some((repo, rel)) = find_file_owner(work, file_part) else {
        work.gaps.insert(Gap::new(
            "UNKNOWN_NODE",
            spec,
            "file or symbol absent from selected view",
        ));
        return Ok(None);
    };
    if sym_name.is_empty() {
        work.gaps
            .insert(Gap::new("UNKNOWN_NODE", spec, "empty symbol fragment"));
        return Ok(None);
    }
    let node = file_id(&repo, &rel)?;
    let bids: Vec<String> = work
        .repos
        .get(&repo_id(&repo)?)
        .into_iter()
        .flatten()
        .filter(|r| r.get("status").and_then(Value::as_str) == Some("indexed"))
        .filter_map(|r| r.get("batch").and_then(Value::as_str).map(String::from))
        .collect();
    let defs = work.take(
        std::slice::from_ref(&node),
        true,
        Some(&["defined_in"]),
        Some(&bids),
        None,
    )?;
    let needle = sym_name.to_ascii_lowercase();
    let mut matches = BTreeSet::new();
    for (_, edge) in defs {
        let tail = edge
            .src
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let base = tail
            .strip_suffix("().")
            .or_else(|| tail.strip_suffix("()"))
            .unwrap_or(&tail);
        if base == needle || tail == needle {
            matches.insert(edge.src);
        }
    }
    if matches.len() == 1 {
        return Ok(matches.into_iter().next());
    }
    let code = if matches.is_empty() {
        "UNKNOWN_NODE"
    } else {
        "AMBIGUOUS_FOCUS"
    };
    work.gaps.insert(Gap::new(
        code,
        spec,
        format!("{} matching definitions for #{sym_name}", matches.len()),
    ));
    Ok(None)
}

fn resolve_cursor_focus(work: &mut Investigation<'_>, spec: &str) -> Result<Option<String>> {
    let Some(caps) = CURSOR_RE.captures(spec) else {
        work.gaps.insert(Gap::new(
            "UNKNOWN_NODE",
            spec,
            "invalid cursor focus format",
        ));
        return Ok(None);
    };
    let path_spec = &caps[1];
    let line: usize = caps[2].parse().unwrap_or(0);
    let col: usize = caps[3].parse().unwrap_or(0);
    let Some((repo, rel)) = find_file_owner(work, path_spec) else {
        work.gaps.insert(Gap::new(
            "UNKNOWN_NODE",
            spec,
            "file absent from selected view",
        ));
        return Ok(None);
    };
    let bids: Vec<String> = work
        .repos
        .get(&repo_id(&repo)?)
        .into_iter()
        .flatten()
        .filter(|r| r.get("status").and_then(Value::as_str) == Some("indexed"))
        .filter_map(|r| r.get("batch").and_then(Value::as_str).map(String::from))
        .collect();
    let resolved = resolve_refs(work, &bids, &repo, &rel, line, col, None)?;
    Ok(resolved.and_then(|v| v.get("symbol").and_then(Value::as_str).map(String::from)))
}

fn resolve_focus(work: &mut Investigation<'_>, focus: &str) -> Result<Option<String>> {
    if focus.starts_with("scip:") {
        return Ok(if work.exists(focus)? {
            Some(focus.to_string())
        } else {
            None
        });
    }
    if focus.contains('#') {
        return resolve_hash_focus(work, focus);
    }
    if CURSOR_RE.is_match(focus) {
        return resolve_cursor_focus(work, focus);
    }
    work.gaps.insert(Gap::new(
        "UNKNOWN_NODE",
        focus,
        "expected scip:ID, repo/path#symbol, or repo/path:L:C",
    ));
    Ok(None)
}

fn read_snippet(workspace_root: Option<&Path>, rel_path: &str, line: usize) -> Option<String> {
    let root = workspace_root?;
    let path = safe_join(root, rel_path).ok()?;
    if !path.is_file() {
        return None;
    }
    let content = fs::read_to_string(path).ok()?;
    let line_str = content.lines().nth(line.checked_sub(1)?)?;
    Some(line_str.trim().chars().take(160).collect())
}

fn load_design_docs(workspace_root: Option<&Path>, symbol_hint: &str) -> Vec<String> {
    let Some(root) = workspace_root else {
        return Vec::new();
    };
    let Ok(canon_root) = root.canonicalize() else {
        return Vec::new();
    };
    let designs = canon_root.join("docs/designs");
    if !designs.is_dir() {
        return Vec::new();
    }
    let needle: String = symbol_hint
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let mut hits = Vec::new();
    if let Ok(entries) = fs::read_dir(&designs) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("md") {
                if let Ok(txt) = fs::read_to_string(&p) {
                    if needle.is_empty() || txt.to_ascii_lowercase().contains(&needle) {
                        if let Ok(rel) = p.strip_prefix(&canon_root) {
                            hits.push(rel.to_string_lossy().to_string());
                        }
                    }
                }
            }
        }
    }
    hits.sort();
    hits.truncate(10);
    hits
}

fn mapped_checks(policy_path: Option<&Path>, repos: &[String]) -> Vec<String> {
    let Some(path) = policy_path else {
        return Vec::new();
    };
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(doc) = toml::from_str::<toml::Value>(&raw) else {
        return Vec::new();
    };
    let mut chosen = Vec::new();
    let mut push_unique = |s: &str| {
        if !chosen.iter().any(|x| x == s) {
            chosen.push(s.to_string());
        }
    };
    for m in doc
        .get("mandatory")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_str)
    {
        push_unique(m);
    }
    if let Some(repo_tbl) = doc.get("repos").and_then(toml::Value::as_table) {
        for repo in repos {
            for name in repo_tbl
                .get(repo)
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(toml::Value::as_str)
            {
                push_unique(name);
            }
        }
    }
    chosen
}

fn est_tokens(val: &Value) -> usize {
    (canonical(val).len() / 4).max(1)
}

fn fit_token_budget(payload: &mut Value, max_tokens: usize) {
    if est_tokens(payload) <= max_tokens {
        return;
    }
    if let Some(callers) = payload
        .get_mut("verified_callers")
        .and_then(Value::as_array_mut)
    {
        for c in callers.iter_mut() {
            if let Some(obj) = c.as_object_mut() {
                obj.remove("snippet");
            }
        }
    }
    if est_tokens(payload) <= max_tokens {
        return;
    }
    loop {
        if est_tokens(payload) <= max_tokens {
            break;
        }
        let popped = payload
            .get_mut("verified_callers")
            .and_then(Value::as_array_mut)
            .and_then(Vec::pop)
            .is_some();
        payload["truncated"] = json!(true);
        if !popped {
            break;
        }
    }
}

pub struct CapsuleOptions<'a> {
    pub view: &'a str,
    pub focus: &'a str,
    pub radius_hops: usize,
    pub max_tokens: usize,
    pub include: Option<&'a [String]>,
    pub workspace_root: Option<&'a Path>,
    pub presubmit_policy: Option<&'a Path>,
}

pub fn capsule(
    store: &dyn Store,
    opts: &CapsuleOptions<'_>,
    scope: &AuthorizedScope,
) -> Result<Value> {
    if !(1..=4).contains(&opts.radius_hops) || !(256..=32000).contains(&opts.max_tokens) {
        return Err(LinchpinError::Usage(
            "radius_hops must be 1..4 and max_tokens must be 256..32000".to_string(),
        ));
    }
    let wanted: BTreeSet<&str> = match opts.include {
        Some(list) => list.iter().map(String::as_str).collect(),
        None => DEFAULT_INCLUDE.iter().copied().collect(),
    };
    let mut work = Investigation::open(store, opts.view, 500, scope)?;
    let symbol = resolve_focus(&mut work, opts.focus)?;
    let mut definition = Value::Null;
    let mut callers = Vec::new();
    let mut pins_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut repos: Vec<String> = Vec::new();

    if let Some(ref sym) = symbol {
        let mut sset = BTreeSet::new();
        sset.insert(sym.clone());
        work.resolve(&sset)?;
        if let Some(Some((def_bid, def_edge))) = work.definitions.get(sym).cloned() {
            let def_row = work.rows[&def_bid].clone();
            let def_repo = def_row["repo"].as_str().unwrap_or("").to_string();
            let def_sha = def_row["commit"].as_str().unwrap_or("").to_string();
            let def_path = def_edge.proof["path"].as_str().unwrap_or("");
            let r = |i: usize| {
                def_edge.proof["range"]
                    .as_array()
                    .and_then(|a| a.get(i))
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    + 1
            };
            definition = json!({
                "repo": def_repo,
                "sha": def_sha,
                "file": def_path,
                "span": format!("{def_path}:{}:{}..{}:{}", r(0), r(1), r(2), r(3)),
            });
            repos.push(def_repo.clone());
            if wanted.contains("callers") || wanted.contains("pins") {
                let raw_refs = work.take_symbol_refs(sym, None)?;
                let mut refs = work.checked(raw_refs)?;
                refs.sort_by(|a, b| {
                    let ra = a.1.proof["range"].to_string();
                    let rb = b.1.proof["range"].to_string();
                    (&a.1.src, ra, &a.0).cmp(&(&b.1.src, rb, &b.0))
                });
                let mut extra_repos = BTreeSet::new();
                for (bid, edge) in refs {
                    let row = &work.rows[&bid];
                    let c_repo = row["repo"].as_str().unwrap_or("").to_string();
                    let c_sha = row["commit"].as_str().unwrap_or("").to_string();
                    let c_file = edge.proof["path"].as_str().unwrap_or("");
                    let pin = row
                        .get("pins")
                        .and_then(Value::as_object)
                        .and_then(|m| m.get(&def_repo))
                        .and_then(Value::as_str);
                    let er = |i: usize| {
                        edge.proof["range"]
                            .as_array()
                            .and_then(|a| a.get(i))
                            .and_then(Value::as_i64)
                            .unwrap_or(0)
                            + 1
                    };
                    let mut item = json!({
                        "repo": c_repo,
                        "sha": c_sha,
                        "pin": pin,
                        "file": c_file,
                        "line": er(0),
                        "column": er(1),
                        "end_line": er(2),
                        "end_column": er(3),
                    });
                    if let Some(snip) = read_snippet(opts.workspace_root, c_file, er(0) as usize) {
                        item["snippet"] = json!(snip);
                    }
                    callers.push(item);
                    if c_repo != def_repo {
                        extra_repos.insert(c_repo.clone());
                        pins_map.insert(
                            c_repo.clone(),
                            json!({
                                "repo": c_repo,
                                "provider": def_repo,
                                "pinned_sha": pin,
                                "provider_sha": def_sha,
                                "status": if pin == Some(def_sha.as_str()) { "MATCH" } else { "PIN_MISMATCH" },
                            }),
                        );
                    }
                }
                repos.extend(extra_repos);
            }
        }
    }

    let summary = work.summary();
    let gaps = summary["gaps"].as_array().cloned().unwrap_or_default();
    let blind_spots: Vec<String> = gaps
        .iter()
        .map(|g| {
            format!(
                "{}:{}",
                g["code"].as_str().unwrap_or(""),
                g["target"].as_str().unwrap_or("")
            )
        })
        .collect();
    let sym_hint = symbol
        .as_deref()
        .map(|s| s.rsplit('/').next().unwrap_or(s).trim_end_matches("()."))
        .unwrap_or(opts.focus);
    let mut payload = json!({
        "view": opts.view,
        "focus": opts.focus,
        "symbol": symbol,
        "coverage": summary["coverage"],
        "truncated": summary["truncated"],
        "definition": definition,
        "verified_callers": if wanted.contains("callers") { callers } else { Vec::new() },
        "pins": if wanted.contains("pins") { pins_map.into_values().collect::<Vec<_>>() } else { Vec::new() },
        "design_docs": if wanted.contains("design_invariants") { load_design_docs(opts.workspace_root, sym_hint) } else { Vec::new() },
        "mapped_checks": if wanted.contains("tests") { mapped_checks(opts.presubmit_policy, &repos) } else { Vec::new() },
        "blind_spots": blind_spots,
        "gaps": gaps,
    });
    fit_token_budget(&mut payload, opts.max_tokens);
    if payload["truncated"].as_bool() == Some(true)
        && payload["coverage"].as_str() == Some("indexed_scope")
    {
        payload["coverage"] = json!("partial");
    }
    payload["capsule_sha256"] = json!(digest(&payload));
    Ok(payload)
}

pub fn extract_exports(path: &str, text: &str) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    let parse_params = |raw: &str| -> Vec<String> {
        raw.split(',')
            .filter_map(|p| {
                let name = p.split(':').next()?.trim();
                let clean = name.strip_prefix("...").unwrap_or(name).trim();
                if clean.is_empty() || clean == "self" || clean == "&self" || clean == "&mut self" {
                    None
                } else {
                    Some(clean.to_string())
                }
            })
            .collect()
    };
    if path.ends_with(".py") {
        for cap in PY_DEF.captures_iter(text) {
            let name = &cap[1];
            if !name.starts_with('_') {
                out.insert(name.to_string(), parse_params(&cap[2]));
            }
        }
    } else if path.ends_with(".rs") {
        for cap in RS_PUB_FN.captures_iter(text) {
            out.insert(cap[1].to_string(), parse_params(&cap[2]));
        }
        for cap in RS_PUB_TYPE.captures_iter(text) {
            out.entry(cap[1].to_string()).or_default();
        }
    } else {
        for cap in TS_EXPORT_FN.captures_iter(text) {
            out.insert(cap[1].to_string(), parse_params(&cap[2]));
        }
        for cap in TS_EXPORT_VAR.captures_iter(text) {
            out.entry(cap[1].to_string()).or_default();
        }
    }
    out
}

fn infer_overlay_repo(work: &Investigation<'_>, rel_paths: &[String]) -> Result<String> {
    let mut cands = BTreeSet::new();
    for row in work.rows.values() {
        if row.get("status").and_then(Value::as_str) != Some("indexed") {
            continue;
        }
        let repo = row.get("repo").and_then(Value::as_str).unwrap_or("");
        let files = row.get("files").and_then(Value::as_object);
        let all_present = rel_paths.iter().all(|rel| {
            file_id(repo, rel)
                .ok()
                .is_some_and(|fid| files.is_some_and(|m| m.contains_key(&fid)))
        });
        if all_present {
            cands.insert(repo.to_string());
        }
    }
    if cands.len() != 1 {
        return Err(LinchpinError::Usage(format!(
            "cannot uniquely infer repo for {rel_paths:?}; found {cands:?}"
        )));
    }
    Ok(cands.into_iter().next().unwrap())
}

fn git_head_text(workspace_root: &Path, rel: &str) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .arg("show")
        .arg(format!("HEAD:{rel}"))
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        None
    }
}

fn base_params_from_scip(defs: &[(String, crate::model::Edge)]) -> BTreeMap<String, Vec<String>> {
    let mut params: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut names = BTreeSet::new();
    for (_, edge) in defs {
        let tail = edge.src.rsplit('/').next().unwrap_or("");
        if let Some(c) = SCIP_PARAM_RE.captures(tail) {
            params
                .entry(c[1].to_string())
                .or_default()
                .push(c[2].to_string());
        } else if let Some(c) = SCIP_FN_RE.captures(tail) {
            names.insert(c[1].to_string());
        }
    }
    let mut out = BTreeMap::new();
    for n in names {
        let mut ps = params.remove(&n).unwrap_or_default();
        ps.sort();
        out.insert(n, ps);
    }
    out
}

pub struct OverlayOptions<'a> {
    pub base_view: &'a str,
    pub workspace_root: &'a Path,
    pub dirty_paths: &'a [String],
    pub repo: Option<&'a str>,
    pub check_contracts: bool,
}

pub fn overlay(
    store: &dyn Store,
    opts: &OverlayOptions<'_>,
    scope: &AuthorizedScope,
) -> Result<Value> {
    if !opts.workspace_root.is_dir() {
        return Err(LinchpinError::Usage(format!(
            "workspace_root is not a directory: {:?}",
            opts.workspace_root
        )));
    }
    if opts.dirty_paths.is_empty() {
        return Err(LinchpinError::Usage(
            "dirty_paths must be non-empty".to_string(),
        ));
    }
    let mut checked_files = Vec::new();
    for rel in opts.dirty_paths {
        let full = safe_join(opts.workspace_root, rel)?;
        if !full.is_file() {
            return Err(LinchpinError::Usage(format!(
                "dirty file does not exist: {rel:?}"
            )));
        }
        checked_files.push((rel.clone(), full));
    }
    let mut work = Investigation::open(store, opts.base_view, 500, scope)?;
    let target_repo = match opts.repo {
        Some(r) => r.to_string(),
        None => infer_overlay_repo(&work, opts.dirty_paths)?,
    };
    let bids: Vec<String> = work
        .repos
        .get(&repo_id(&target_repo)?)
        .into_iter()
        .flatten()
        .filter(|r| r.get("status").and_then(Value::as_str) == Some("indexed"))
        .filter_map(|r| r.get("batch").and_then(Value::as_str).map(String::from))
        .collect();
    if bids.is_empty() {
        work.gaps.insert(Gap::new(
            "UNINDEXED",
            &target_repo,
            "repository not indexed in base view",
        ));
    }

    let mut file_hashes = BTreeMap::new();
    let mut sig_deltas = BTreeMap::new();
    let mut behavioral = BTreeSet::new();
    let mut exposed: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (rel, full) in checked_files {
        let raw = fs::read(&full)?;
        let cur_text = String::from_utf8_lossy(&raw).to_string();
        file_hashes.insert(rel.clone(), sha256_hex(&raw));
        let fnode = file_id(&target_repo, &rel)?;
        let defs = work.take(
            std::slice::from_ref(&fnode),
            true,
            Some(&["defined_in"]),
            Some(&bids),
            None,
        )?;
        let scip_params = base_params_from_scip(&defs);
        let base_text = git_head_text(opts.workspace_root, &rel);
        let base_exports = match &base_text {
            Some(bt) => extract_exports(&rel, bt),
            None => scip_params,
        };
        let cur_exports = extract_exports(&rel, &cur_text);
        for (sym, params) in cur_exports {
            let status = match base_exports.get(&sym) {
                None => "added".to_string(),
                Some(bp) => {
                    let mut a = bp.clone();
                    let mut b = params.clone();
                    a.sort();
                    b.sort();
                    if a == b {
                        "unchanged".to_string()
                    } else {
                        format!("changed ({bp:?} -> {params:?})")
                    }
                }
            };
            sig_deltas.insert(sym, status);
        }
        match &base_text {
            Some(bt) => {
                let d = TextDiff::from_lines(bt.as_str(), cur_text.as_str());
                for change in d.iter_all_changes() {
                    if change.tag() == similar::ChangeTag::Insert {
                        for m in GUARD_PAT.find_iter(change.value()) {
                            behavioral.insert(m.as_str().to_string());
                        }
                    }
                }
            }
            None => {
                for m in GUARD_PAT.find_iter(&cur_text) {
                    behavioral.insert(m.as_str().to_string());
                }
            }
        }
        let symbols: BTreeSet<String> = defs.into_iter().map(|(_, e)| e.src).collect();
        for sym in symbols {
            let raw_refs = work.take_symbol_refs(&sym, None)?;
            for (r_bid, r_edge) in work.checked(raw_refs)? {
                let consumer = work.rows[&r_bid]["repo"].as_str().unwrap_or("");
                if consumer != target_repo {
                    exposed
                        .entry(consumer.to_string())
                        .or_default()
                        .insert(r_edge.proof["path"].as_str().unwrap_or("").to_string());
                }
            }
        }
    }
    let summary = work.summary();
    let ov_id = format!(
        "ov_{}",
        &digest(&json!([opts.base_view, target_repo, file_hashes]))[..12]
    );
    let exposed_list: Vec<Value> = exposed
        .into_iter()
        .map(|(repo, files)| {
            json!({
                "repo": repo,
                "status": "PIN_MISMATCH_ON_PUBLISH",
                "files": files.into_iter().collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(json!({
        "overlay_id": ov_id,
        "base_view": opts.base_view,
        "repo": target_repo,
        "dirty_files": file_hashes,
        "symbol_signature_delta": sig_deltas,
        "behavioral_deltas": behavioral.into_iter().collect::<Vec<_>>(),
        "exposed_external_pins": exposed_list,
        "boundary_ratchet": if opts.check_contracts { "NOT_RUN" } else { "SKIPPED" },
        "coverage": summary["coverage"],
        "gaps": summary["gaps"],
        "recommended_next_call": format!("linchpin check rebuild --overlay {ov_id}"),
    }))
}

pub struct WaveOptions<'a> {
    pub view: &'a str,
    pub target_symbol: &'a str,
    pub intent: &'a str,
    pub max_lines_per_pr: usize,
    pub design_doc_threshold: usize,
}

pub fn wave(store: &dyn Store, opts: &WaveOptions<'_>, scope: &AuthorizedScope) -> Result<Value> {
    if !(10..=1000).contains(&opts.max_lines_per_pr) {
        return Err(LinchpinError::Usage(
            "max_lines_per_pr must be 10..1000".to_string(),
        ));
    }
    let mut work = Investigation::open(store, opts.view, 500, scope)?;
    let symbol = resolve_focus(&mut work, opts.target_symbol)?.ok_or_else(|| {
        LinchpinError::Usage(format!(
            "cannot resolve target symbol {:?}",
            opts.target_symbol
        ))
    })?;
    let mut sset = BTreeSet::new();
    sset.insert(symbol.clone());
    work.resolve(&sset)?;
    let Some(Some((def_bid, _))) = work.definitions.get(&symbol).cloned() else {
        return Err(LinchpinError::Usage(format!(
            "symbol definition unavailable or ambiguous: {symbol:?}"
        )));
    };
    let provider_repo = work.rows[&def_bid]["repo"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let raw_refs = work.take_symbol_refs(&symbol, None)?;
    let checked_refs = work.checked(raw_refs)?;
    let mut by_repo: BTreeMap<String, (BTreeSet<String>, usize)> = BTreeMap::new();
    for (bid, edge) in checked_refs {
        let consumer = work.rows[&bid]["repo"].as_str().unwrap_or("");
        if consumer != provider_repo {
            let entry = by_repo.entry(consumer.to_string()).or_default();
            entry
                .0
                .insert(edge.proof["path"].as_str().unwrap_or("").to_string());
            entry.1 += 1;
        }
    }
    let summary = work.summary();
    let blocked = !summary["gaps"].as_array().is_none_or(Vec::is_empty)
        || summary["truncated"].as_bool().unwrap_or(false);
    let reach = by_repo.len();
    let mut waves = vec![json!({
        "wave": 1,
        "repo": provider_repo,
        "kind": "additive_api",
        "max_lines": opts.max_lines_per_pr,
        "proof": format!("Backwards-compatible additive change for intent={}", opts.intent),
    })];
    for (idx, (consumer, (files, count))) in by_repo.into_iter().enumerate() {
        waves.push(json!({
            "wave": idx + 2,
            "repo": consumer,
            "kind": "caller_migration",
            "files": files.into_iter().collect::<Vec<_>>(),
            "ref_count": count,
            "max_lines": opts.max_lines_per_pr,
            "proof": "Pin advanced and sibling candidate rebuild green",
        }));
    }
    waves.push(json!({
        "wave": waves.len() + 1,
        "repo": provider_repo,
        "kind": "retire_deprecated",
        "max_lines": opts.max_lines_per_pr,
        "gate": format!("UNLOCKED_WHEN certified_refs({symbol}) == 0 && gaps == 0"),
        "blocked_by_gaps": blocked,
    }));
    Ok(json!({
        "view": opts.view,
        "symbol": symbol,
        "provider_repo": provider_repo,
        "intent": opts.intent,
        "max_lines_per_pr": opts.max_lines_per_pr,
        "reach_repos": reach,
        "requires_design_doc": reach >= opts.design_doc_threshold,
        "coverage": summary["coverage"],
        "gaps": summary["gaps"],
        "waves": waves,
    }))
}

fn collect_runtime_repos(
    store: &dyn Store,
    view_name: &str,
    service: &str,
    fault_span: Option<&str>,
    depth: usize,
    scope: &AuthorizedScope,
) -> Result<(BTreeSet<String>, Vec<Value>, Vec<Value>)> {
    let mut work = Investigation::open(store, view_name, 500, scope)?;
    if !work.exists(service)? {
        let g = work
            .gaps
            .iter()
            .map(|x| serde_json::to_value(x).unwrap())
            .collect();
        return Ok((BTreeSet::new(), Vec::new(), g));
    }
    let opts = WalkOptions {
        reverse: false,
        depth,
        kinds: Some(&[
            "runs",
            "observed_rpc",
            "observed_event",
            "consumes",
            "depends_on",
            "built_from",
        ]),
        to: None,
        projection: false,
        one_hop: false,
    };
    let res = work.walk(&[service.to_string()], &opts)?;
    let mut repos = BTreeSet::new();
    let mut matched_spans = Vec::new();
    for edge in res["edges"].as_array().into_iter().flatten() {
        if let Some(dst) = edge.get("dst").and_then(Value::as_str) {
            if let Some(r) = dst.strip_prefix("repo:") {
                repos.insert(r.to_string());
            }
        }
        if let Some(span) = fault_span {
            let kind = edge.get("kind").and_then(Value::as_str).unwrap_or("");
            if matches!(kind, "observed_rpc" | "observed_event") {
                let proof = &edge["proof"];
                let s1 = proof.get("span_id").and_then(Value::as_str);
                let s2 = proof.get("peer_span_id").and_then(Value::as_str);
                if s1 == Some(span) || s2 == Some(span) {
                    matched_spans.push(proof.clone());
                }
            }
        }
    }
    let nodes: BTreeSet<String> = res["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect();
    for row in work.rows.values() {
        if row.get("status").and_then(Value::as_str) == Some("evidence") {
            continue;
        }
        let rname = row.get("repo").and_then(Value::as_str).unwrap_or("");
        if let Some(p) = row.get("purl").and_then(Value::as_str) {
            if nodes.contains(p) {
                repos.insert(rname.to_string());
            }
        }
        if let Some(props) = row.get("service").and_then(Value::as_object) {
            if let (Some(ns), Some(name), Some(env)) = (
                props.get("service.namespace").and_then(Value::as_str),
                props.get("service.name").and_then(Value::as_str),
                props
                    .get("deployment.environment.name")
                    .and_then(Value::as_str),
            ) {
                if let Ok(sid) = service_id(ns, name, env) {
                    if nodes.contains(&sid) {
                        repos.insert(rname.to_string());
                    }
                }
            }
        }
    }
    let gaps = res["gaps"].as_array().cloned().unwrap_or_default();
    Ok((repos, matched_spans, gaps))
}

pub fn bisect(
    store: &dyn Store,
    base_view: &str,
    head_view: &str,
    service: &str,
    fault_span: Option<&str>,
    depth: usize,
    scope: &AuthorizedScope,
) -> Result<Value> {
    if !service.starts_with("service:") {
        return Err(LinchpinError::Usage(
            "service must start with 'service:'".to_string(),
        ));
    }
    let (head_repos, head_spans, head_gaps) =
        collect_runtime_repos(store, head_view, service, fault_span, depth, scope)?;
    let (base_repos, base_spans, base_gaps) =
        collect_runtime_repos(store, base_view, service, fault_span, depth, scope)?;
    let implicated: Vec<String> = head_repos.union(&base_repos).cloned().collect();
    let base_work = Investigation::open(store, base_view, 500, scope)?;
    let mut rollback_commits = BTreeMap::new();
    for repo in &implicated {
        if let Ok(rid) = repo_id(repo) {
            if let Some(row) = base_work.repos.get(&rid).and_then(|v| v.first()) {
                if let Some(c) = row.get("commit").and_then(Value::as_str) {
                    rollback_commits.insert(repo.clone(), c.to_string());
                }
            }
        }
    }
    let mut suspects = Vec::new();
    for repo in &implicated {
        let d = diff(store, base_view, head_view, repo, depth, 500, scope)?;
        let mut codes = BTreeSet::new();
        for side in ["base", "head"] {
            for g in d[side]["gaps"].as_array().into_iter().flatten() {
                if let Some(c) = g.get("code").and_then(Value::as_str) {
                    codes.insert(c.to_string());
                }
            }
        }
        let changed = d["changed"].as_array().cloned().unwrap_or_default();
        let score: i64 =
            (if changed.is_empty() { 0 } else { 10 }) + (if codes.is_empty() { 0 } else { 5 });
        suspects.push((
            -score,
            repo.clone(),
            json!({
                "repo": repo,
                "score": score,
                "changed_files": changed,
                "gap_codes": codes.into_iter().collect::<Vec<_>>(),
                "coverage": d["coverage"],
            }),
        ));
    }
    suspects.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let suspect_changes: Vec<Value> = suspects.into_iter().map(|s| s.2).collect();
    let coverage = if implicated.is_empty()
        || suspect_changes
            .iter()
            .any(|s| s["coverage"].as_str() == Some("partial"))
    {
        "partial"
    } else {
        "indexed_scope"
    };
    let mut all_gaps = head_gaps;
    for g in base_gaps {
        if !all_gaps.contains(&g) {
            all_gaps.push(g);
        }
    }
    Ok(json!({
        "service": service,
        "fault_span": fault_span,
        "matched_spans": if head_spans.is_empty() { base_spans } else { head_spans },
        "base_view": base_view,
        "head_view": head_view,
        "implicated_repos": implicated,
        "suspect_changes": suspect_changes,
        "rollback_target": {"view": base_view, "commits": rollback_commits},
        "coverage": coverage,
        "gaps": all_gaps,
    }))
}

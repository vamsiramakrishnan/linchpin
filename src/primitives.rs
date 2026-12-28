//! Higher-order agent primitives over immutable Linchpin views:
//! `capsule`, `overlay`, `wave`, and `bisect`.

use crate::auth::AuthorizedScope;
use crate::engine::{diff, Investigation, WalkOptions};
use crate::model::{
    canonical, digest, file_id, repo_id, scip_descriptor_tail, sha256_hex, ConfinedDir, Gap,
    LinchpinError, Result,
};
use crate::repos::RepoDirectory;
use crate::search::resolve_refs;
use crate::store::Store;
use crate::syntax::extract_behavioral_guards;
pub use crate::syntax::extract_exports;
use petgraph::algo::{condensation, dijkstra, toposort};
use petgraph::graphmap::DiGraphMap;
use petgraph::Direction;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

const DEFAULT_INCLUDE: &[&str] = &["callers", "pins", "design_invariants", "tests", "gaps"];

#[expect(
    clippy::expect_used,
    reason = "compile-time constant regex literal verified by tests"
)]
static CURSOR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(.+):(\d+):(\d+)$").expect("valid static regex literal"));
#[expect(
    clippy::expect_used,
    reason = "compile-time constant regex literal verified by tests"
)]
static SCIP_PARAM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z_$][\w$]*)\(\)\.\(([^)]+)\)$").expect("valid static regex literal")
});
#[expect(
    clippy::expect_used,
    reason = "compile-time constant regex literal verified by tests"
)]
static SCIP_FN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z_$][\w$]*)\(\)\.$").expect("valid static regex literal")
});

fn indexed_batches(work: &Investigation<'_>, repo: &str) -> Result<Vec<String>> {
    Ok(work
        .repos
        .get(&repo_id(repo)?)
        .into_iter()
        .flatten()
        .filter(|r| r.get("status").and_then(Value::as_str) == Some("indexed"))
        .filter_map(|r| r.get("batch").and_then(Value::as_str).map(String::from))
        .collect())
}

fn range_1based(proof: &Value, i: usize) -> i64 {
    proof["range"]
        .as_array()
        .and_then(|a| a.get(i))
        .and_then(Value::as_i64)
        .unwrap_or(0)
        + 1
}

/// The repo and path that `<repo>/<path>` or `<repo>//<path>` names. Repo names can nest, so a
/// single slash can fit two repos. That is reported as a gap, not guessed.
fn find_file_owner(work: &mut Investigation<'_>, spec: &str) -> Option<(String, String)> {
    let mut owners = BTreeSet::new();
    for row in work.rows.values() {
        if row.get("status").and_then(Value::as_str) != Some("indexed") {
            continue;
        }
        let repo = row.get("repo").and_then(Value::as_str).unwrap_or("");
        let files = row.get("files").and_then(Value::as_object);
        for name in work.names.spellings(repo) {
            let Some(rest) = spec.strip_prefix(&format!("{name}/")) else {
                continue;
            };
            let rel = rest.strip_prefix('/').unwrap_or(rest);
            if file_id(repo, rel).is_ok_and(|id| files.is_some_and(|m| m.contains_key(&id))) {
                owners.insert((repo.to_string(), rel.to_string()));
            }
        }
    }
    if owners.len() > 1 {
        work.gaps.insert(Gap::new(
            "AMBIGUOUS_FOCUS",
            spec,
            "path fits more than one repository, write it as repo//path",
        ));
        return None;
    }
    owners.pop_first()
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
    let bids = indexed_batches(work, &repo)?;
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
        let tail = scip_descriptor_tail(&edge.src).to_ascii_lowercase();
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

fn resolve_cursor_focus(work: &mut Investigation<'_>, spec: &str) -> Result<Vec<String>> {
    let Some(caps) = CURSOR_RE.captures(spec) else {
        work.gaps.insert(Gap::new(
            "UNKNOWN_NODE",
            spec,
            "invalid cursor focus format",
        ));
        return Ok(Vec::new());
    };
    let (line, col) = (caps[2].parse().unwrap_or(0), caps[3].parse().unwrap_or(0));
    let Some((repo, rel)) = find_file_owner(work, &caps[1]) else {
        work.gaps.insert(Gap::new(
            "UNKNOWN_NODE",
            spec,
            "file absent from selected view",
        ));
        return Ok(Vec::new());
    };
    let bids = indexed_batches(work, &repo)?;
    Ok(resolve_refs(work, &bids, &repo, &rel, line, col, None)?
        .and_then(|v| v.get("symbols").and_then(Value::as_array).cloned())
        .into_iter()
        .flatten()
        .filter_map(|s| s.get("symbol").and_then(Value::as_str).map(String::from))
        .collect())
}

fn resolve_focus(work: &mut Investigation<'_>, focus: &str) -> Result<Vec<String>> {
    if focus.starts_with("scip:") {
        return Ok(if work.exists(focus)? {
            vec![focus.to_string()]
        } else {
            Vec::new()
        });
    }
    if focus.contains('#') {
        return Ok(resolve_hash_focus(work, focus)?.into_iter().collect());
    }
    if CURSOR_RE.is_match(focus) {
        return resolve_cursor_focus(work, focus);
    }
    work.gaps.insert(Gap::new(
        "UNKNOWN_NODE",
        focus,
        "expected scip:ID, repo/path#symbol, or repo/path:L:C",
    ));
    Ok(Vec::new())
}

fn read_snippet(workspace_root: Option<&Path>, rel_path: &str, line: usize) -> Option<String> {
    let text = ConfinedDir::open(workspace_root?)
        .ok()?
        .read_to_string(rel_path)
        .ok()?;
    Some(
        text.lines()
            .nth(line.checked_sub(1)?)?
            .trim()
            .chars()
            .take(160)
            .collect(),
    )
}

fn load_design_docs(workspace_root: Option<&Path>, symbol_hint: &str) -> Vec<String> {
    let Ok(confined) = ConfinedDir::open(workspace_root.unwrap_or_else(|| Path::new(""))) else {
        return Vec::new();
    };
    let Ok(designs) = confined.resolve_path("docs/designs") else {
        return Vec::new();
    };
    let needle: String = symbol_hint
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let mut hits = Vec::new();
    for entry in fs::read_dir(&designs).into_iter().flatten().flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("md") {
            if let Ok(txt) = fs::read_to_string(&p) {
                if needle.is_empty() || txt.to_ascii_lowercase().contains(&needle) {
                    if let Ok(rel) = p.strip_prefix(confined.root()) {
                        hits.push(rel.to_string_lossy().to_string());
                    }
                }
            }
        }
    }
    hits.sort();
    hits.truncate(10);
    hits
}

fn mapped_checks(
    policy_path: Option<&Path>,
    names: &RepoDirectory,
    repos: &[String],
) -> Vec<String> {
    let Some(doc) = policy_path
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|raw| toml::from_str::<toml::Value>(&raw).ok())
    else {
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
                .iter()
                .filter(|(name, _)| names.key(name) == *repo)
                .filter_map(|(_, checks)| checks.as_array())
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
    while est_tokens(payload) > max_tokens {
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
    let wanted: BTreeSet<&str> = opts
        .include
        .map(|l| l.iter().map(String::as_str).collect())
        .unwrap_or_else(|| DEFAULT_INCLUDE.iter().copied().collect());
    let mut work = Investigation::open(store, opts.view, 500, scope)?;
    let symbols = resolve_focus(&mut work, opts.focus)?;
    let (mut definitions, mut callers, mut pins_map, mut repos) =
        (Vec::new(), Vec::new(), BTreeMap::new(), Vec::new());
    let mut seen_repos = BTreeSet::new();

    if !symbols.is_empty() {
        let sym_set: BTreeSet<String> = symbols.iter().cloned().collect();
        work.resolve(&sym_set)?;
        for sym in &symbols {
            if let Some(Some((def_bid, def_edge))) = work.definitions.get(sym).cloned() {
                let def_row = &work.rows[&def_bid];
                let def_repo = def_row["repo"].as_str().unwrap_or("").to_string();
                let def_sha = def_row["commit"].as_str().unwrap_or("").to_string();
                let def_path = def_edge.proof["path"].as_str().unwrap_or("");
                let r = |i| range_1based(&def_edge.proof, i);
                definitions.push(json!({
                    "symbol": sym,
                    "repo": def_repo, "sha": def_sha, "file": def_path,
                    "span": format!("{def_path}:{}:{}..{}:{}", r(0), r(1), r(2), r(3)),
                }));
                if seen_repos.insert(def_repo.clone()) {
                    repos.push(def_repo.clone());
                }
                if wanted.contains("callers") || wanted.contains("pins") {
                    work.asked_symbol_gaps(sym)?;
                    let raw_refs = work.take_symbol_refs(sym, None)?;
                    let mut refs = work.checked(raw_refs)?;
                    refs.sort_by(|a, b| {
                        (&a.1.src, a.1.proof["range"].to_string(), &a.0).cmp(&(
                            &b.1.src,
                            b.1.proof["range"].to_string(),
                            &b.0,
                        ))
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
                        let er = |i| range_1based(&edge.proof, i);
                        let mut item = json!({
                            "symbol": sym,
                            "repo": c_repo, "sha": c_sha, "pin": pin, "file": c_file,
                            "line": er(0), "column": er(1), "end_line": er(2), "end_column": er(3),
                        });
                        if let Some(snip) =
                            read_snippet(opts.workspace_root, c_file, er(0) as usize)
                        {
                            item["snippet"] = json!(snip);
                        }
                        callers.push(item);
                        if c_repo != def_repo {
                            extra_repos.insert(c_repo.clone());
                            let status = if pin == Some(def_sha.as_str()) {
                                "MATCH"
                            } else if work
                                .upgrade_consumers
                                .contains_key(&(c_repo.clone(), def_repo.clone()))
                            {
                                "PINNED_OLDER_INDEXED"
                            } else {
                                "PIN_MISMATCH"
                            };
                            pins_map.insert(
                                work.names.name(&c_repo),
                                json!({
                                    "repo": c_repo, "provider": def_repo, "pinned_sha": pin, "provider_sha": def_sha,
                                    "status": status,
                                }),
                            );
                        }
                    }
                    for r in extra_repos {
                        if seen_repos.insert(r.clone()) {
                            repos.push(r);
                        }
                    }
                    if let Some(ctor_sym) = crate::search::ts_constructor_symbol(sym) {
                        let ctor_raw = work.take_symbol_refs(&ctor_sym, None)?;
                        if !ctor_raw.is_empty() {
                            let eff_owner = work.lookup_def_owner(&ctor_sym)?.or_else(|| {
                                work.definitions.get(sym).and_then(|o| o.as_ref()).cloned()
                            });
                            if let Some(owner) = eff_owner {
                                for (_, e) in &ctor_raw {
                                    if crate::engine::edge_allowed(
                                        e,
                                        &work.scope,
                                        &work.denied_nodes,
                                    ) {
                                        work.definitions
                                            .entry(e.dst.clone())
                                            .or_insert_with(|| Some(owner.clone()));
                                    }
                                }
                            }
                            let mut ctor_refs = work.checked(ctor_raw)?;
                            ctor_refs.sort_by(|a, b| {
                                (&a.1.src, a.1.proof["range"].to_string(), &a.0).cmp(&(
                                    &b.1.src,
                                    b.1.proof["range"].to_string(),
                                    &b.0,
                                ))
                            });
                            for (bid, edge) in ctor_refs {
                                let row = &work.rows[&bid];
                                let c_repo = row["repo"].as_str().unwrap_or("").to_string();
                                let c_sha = row["commit"].as_str().unwrap_or("").to_string();
                                let c_file = edge.proof["path"].as_str().unwrap_or("");
                                let pin = row
                                    .get("pins")
                                    .and_then(Value::as_object)
                                    .and_then(|m| m.get(&def_repo))
                                    .and_then(Value::as_str);
                                let er = |i| range_1based(&edge.proof, i);
                                let mut item = json!({
                                    "symbol": edge.dst,
                                    "relation": "constructor",
                                    "repo": c_repo, "sha": c_sha, "pin": pin, "file": c_file,
                                    "line": er(0), "column": er(1), "end_line": er(2), "end_column": er(3),
                                });
                                if let Some(snip) =
                                    read_snippet(opts.workspace_root, c_file, er(0) as usize)
                                {
                                    item["snippet"] = json!(snip);
                                }
                                callers.push(item);
                                if c_repo != def_repo && seen_repos.insert(c_repo.clone()) {
                                    repos.push(c_repo);
                                }
                            }
                        }
                    }
                    let is_type = crate::model::parse_scip_symbol(sym)
                        .is_some_and(|p| p.descriptor.ends_with('#'))
                        || sym.ends_with('#');
                    if !is_type {
                        let (impls, ifaces) = work.related_implements(sym)?;
                        for rel_sym in impls.into_iter().chain(ifaces) {
                            let rel_raw = work.take_symbol_refs(&rel_sym, None)?;
                            let mut rel_refs = work.checked(rel_raw)?;
                            rel_refs.sort_by(|a, b| {
                                (&a.1.src, a.1.proof["range"].to_string(), &a.0).cmp(&(
                                    &b.1.src,
                                    b.1.proof["range"].to_string(),
                                    &b.0,
                                ))
                            });
                            for (bid, edge) in rel_refs {
                                let row = &work.rows[&bid];
                                let c_repo = row["repo"].as_str().unwrap_or("").to_string();
                                let c_sha = row["commit"].as_str().unwrap_or("").to_string();
                                let c_file = edge.proof["path"].as_str().unwrap_or("");
                                let er = |i| range_1based(&edge.proof, i);
                                let mut item = json!({
                                    "symbol": rel_sym,
                                    "relation": "implements",
                                    "repo": c_repo, "sha": c_sha, "pin": Value::Null, "file": c_file,
                                    "line": er(0), "column": er(1), "end_line": er(2), "end_column": er(3),
                                });
                                if let Some(snip) =
                                    read_snippet(opts.workspace_root, c_file, er(0) as usize)
                                {
                                    item["snippet"] = json!(snip);
                                }
                                callers.push(item);
                                if c_repo != def_repo && seen_repos.insert(c_repo.clone()) {
                                    repos.push(c_repo);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let first_symbol = symbols.first().cloned();
    let first_def = definitions
        .first()
        .map(|d| {
            json!({
                "repo": d["repo"],
                "sha": d["sha"],
                "file": d["file"],
                "span": d["span"],
            })
        })
        .unwrap_or(Value::Null);
    let reached: BTreeSet<String> = repos.iter().cloned().collect();
    if !reached.is_empty() {
        work.check_pins_reaching(&reached)?;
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
    let sym_hint = first_symbol
        .as_deref()
        .map(|s| scip_descriptor_tail(s).trim_end_matches("()."))
        .unwrap_or(opts.focus);
    let payload = json!({
        "view": opts.view,
        "focus": opts.focus,
        "symbol": first_symbol,
        "symbols": symbols,
        "coverage": summary["coverage"],
        "scope_restricted": summary["scope_restricted"],
        "truncated": summary["truncated"],
        "definition": first_def,
        "definitions": definitions,
        "verified_callers": if wanted.contains("callers") { callers } else { Vec::new() },
        "pins": if wanted.contains("pins") { pins_map.into_values().collect::<Vec<_>>() } else { Vec::new() },
        "design_docs": if wanted.contains("design_invariants") { load_design_docs(opts.workspace_root, sym_hint) } else { Vec::new() },
        "mapped_checks": if wanted.contains("tests") { mapped_checks(opts.presubmit_policy, &work.names, &repos) } else { Vec::new() },
        "blind_spots": blind_spots,
        "gaps": gaps,
    });
    // The budget and the digest both describe the answer as printed.
    let mut payload = work.names.render(payload);
    fit_token_budget(&mut payload, opts.max_tokens);
    if payload["truncated"].as_bool() == Some(true)
        && payload["coverage"].as_str() == Some("indexed_scope")
    {
        payload["coverage"] = json!("partial");
    }
    payload["capsule_sha256"] = json!(digest(&payload));
    Ok(payload)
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
            cands.insert(work.names.name(repo));
        }
    }
    let mut it = cands.iter().cloned();
    if let (Some(only), None) = (it.next(), it.next()) {
        return Ok(work.names.key(&only));
    }
    Err(LinchpinError::Usage(format!(
        "cannot uniquely infer repo for {rel_paths:?}; found {cands:?}"
    )))
}

fn git_head_text(workspace_root: &Path, rel: &str) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .env(
            "GIT_CEILING_DIRECTORIES",
            workspace_root.parent().unwrap_or(workspace_root),
        )
        .arg("show")
        .arg(format!("HEAD:./{rel}"))
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).to_string())
}

fn base_params_from_scip(defs: &[(String, crate::model::Edge)]) -> BTreeMap<String, Vec<String>> {
    let mut params: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut names = BTreeSet::new();
    for (_, edge) in defs {
        let tail = scip_descriptor_tail(&edge.src);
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

struct OverlayAcc {
    file_hashes: BTreeMap<String, String>,
    sig_deltas: BTreeMap<String, String>,
    behavioral: BTreeSet<String>,
    exposed: BTreeMap<String, BTreeSet<String>>,
}

fn analyze_dirty_file(
    work: &mut Investigation<'_>,
    workspace_root: &Path,
    target_repo: &str,
    bids: &[String],
    rel: &str,
    full: &Path,
    acc: &mut OverlayAcc,
) -> Result<()> {
    let raw = fs::read(full)?;
    let cur_text = String::from_utf8_lossy(&raw).to_string();
    acc.file_hashes.insert(rel.to_string(), sha256_hex(&raw));
    let fnode = file_id(target_repo, rel)?;
    let defs = work.take(
        std::slice::from_ref(&fnode),
        true,
        Some(&["defined_in"]),
        Some(bids),
        None,
    )?;
    let scip_params = base_params_from_scip(&defs);
    let base_text = git_head_text(workspace_root, rel);
    let base_exports = match &base_text {
        Some(bt) => extract_exports(rel, bt),
        None => scip_params,
    };
    let cur_exports = extract_exports(rel, &cur_text);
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
        acc.sig_deltas.insert(sym, status);
    }
    for sym in base_exports.keys() {
        acc.sig_deltas
            .entry(sym.clone())
            .or_insert_with(|| "removed".to_string());
    }
    let inserted_lines = base_text
        .as_deref()
        .map(|bt| crate::syntax::changed_lines(Some(bt), &cur_text));
    acc.behavioral.extend(extract_behavioral_guards(
        rel,
        &cur_text,
        inserted_lines.as_ref(),
    ));
    let symbols: BTreeSet<String> = defs.into_iter().map(|(_, e)| e.src).collect();
    for sym in symbols {
        let raw_refs = work.take_symbol_refs(&sym, None)?;
        for (r_bid, r_edge) in work.checked(raw_refs)? {
            let consumer = work.rows[&r_bid]["repo"].as_str().unwrap_or("");
            if consumer != target_repo {
                acc.exposed
                    .entry(work.names.name(consumer))
                    .or_default()
                    .insert(r_edge.proof["path"].as_str().unwrap_or("").to_string());
            }
        }
    }
    Ok(())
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
    let ws = ConfinedDir::open(opts.workspace_root)?;
    for rel in opts.dirty_paths {
        let full = ws.resolve_path(rel)?;
        if !full.is_file() {
            return Err(LinchpinError::Usage(format!(
                "dirty file does not exist: {rel:?}"
            )));
        }
        checked_files.push((rel.clone(), full));
    }
    let mut work = Investigation::open(store, opts.base_view, 500, scope)?;
    let target_repo = match opts.repo {
        Some(r) => work.names.key(r),
        None => infer_overlay_repo(&work, opts.dirty_paths)?,
    };
    let bids = indexed_batches(&work, &target_repo)?;
    if bids.is_empty() {
        work.gaps.insert(Gap::new(
            "UNINDEXED",
            &target_repo,
            "repository not indexed in base view",
        ));
    }

    let mut acc = OverlayAcc {
        file_hashes: BTreeMap::new(),
        sig_deltas: BTreeMap::new(),
        behavioral: BTreeSet::new(),
        exposed: BTreeMap::new(),
    };
    for (rel, full) in checked_files {
        analyze_dirty_file(
            &mut work,
            opts.workspace_root,
            &target_repo,
            &bids,
            &rel,
            &full,
            &mut acc,
        )?;
    }
    work.check_pins_reaching(&BTreeSet::from([target_repo.clone()]))?;
    let summary = work.summary();
    let ov_id = format!(
        "ov_{}",
        &digest(&json!([opts.base_view, target_repo, acc.file_hashes]))[..12]
    );
    let exposed_list: Vec<Value> = acc
        .exposed
        .into_iter()
        .map(|(repo, files)| {
            json!({
                "repo": repo,
                "status": "PIN_MISMATCH_ON_PUBLISH",
                "files": files.into_iter().collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(work.names.render(json!({
        "overlay_id": ov_id,
        "base_view": opts.base_view,
        "repo": target_repo,
        "dirty_files": acc.file_hashes,
        "symbol_signature_delta": acc.sig_deltas,
        "behavioral_deltas": acc.behavioral.into_iter().collect::<Vec<_>>(),
        "exposed_external_pins": exposed_list,
        "boundary_ratchet": if opts.check_contracts { "NOT_RUN" } else { "SKIPPED" },
        "coverage": summary["coverage"],
        "gaps": summary["gaps"],
        "recommended_next_call": format!("linchpin check rebuild --overlay {ov_id}"),
    })))
}

pub struct WaveOptions<'a> {
    pub view: &'a str,
    pub target_symbol: &'a str,
    pub intent: &'a str,
    pub max_lines_per_pr: usize,
    pub design_doc_threshold: usize,
}

fn direct_repo_consumers(
    work: &mut Investigation<'_>,
    repo: &str,
) -> Result<(BTreeSet<String>, bool)> {
    let mut out = BTreeSet::new();
    let Ok(rid) = repo_id(repo) else {
        return Ok((out, false));
    };
    // 1) Package-level reverse consumers: repo <- built_from - pkg <- depends_on - consumer_pkg - built_from -> consumer_repo
    let built_raw = work.take(
        std::slice::from_ref(&rid),
        true,
        Some(&["built_from"]),
        None,
        None,
    )?;
    let mut frontier: Vec<String> = work
        .checked(built_raw)?
        .into_iter()
        .map(|(_, e)| e.src)
        .collect();
    let mut seen_pkgs: BTreeSet<String> = frontier.iter().cloned().collect();
    let mut hops = 0usize;
    while !frontier.is_empty() && hops < 4 {
        let deps_raw = work.take(&frontier, true, Some(&["depends_on"]), None, None)?;
        let mut step_pkgs = Vec::new();
        for (_, e) in work.checked(deps_raw)? {
            if seen_pkgs.insert(e.src.clone()) {
                step_pkgs.push(e.src);
            }
        }
        if step_pkgs.is_empty() {
            frontier.clear();
            break;
        }
        let owners = work.take(&step_pkgs, false, Some(&["built_from"]), None, None)?;
        let mut owned = BTreeSet::new();
        for (_, e) in work.checked(owners)? {
            if let Some(r) = e.dst.strip_prefix("repo:") {
                if r != repo {
                    out.insert(r.to_string());
                    owned.insert(e.src);
                }
            }
        }
        // Only traverse further through unowned (3P) packages so A -> B -> C preserves per-hop edges.
        frontier = step_pkgs
            .into_iter()
            .filter(|p| !owned.contains(p))
            .collect();
        hops += 1;
    }
    let truncated = hops == 4 && !frontier.is_empty();
    // 2) SCIP symbol-level consumers: file -> defined_in <- scip <- references - other_file
    let (file_ids, bids): (Vec<String>, Vec<String>) = work
        .repos
        .get(&rid)
        .into_iter()
        .flatten()
        .filter(|r| r.get("status").and_then(Value::as_str) == Some("indexed"))
        .fold((Vec::new(), Vec::new()), |(mut fs, mut bs), r| {
            if let Some(b) = r.get("batch").and_then(Value::as_str) {
                bs.push(b.to_string());
            }
            if let Some(obj) = r.get("files").and_then(Value::as_object) {
                fs.extend(obj.keys().cloned());
            }
            (fs, bs)
        });
    if !file_ids.is_empty() && !bids.is_empty() {
        let defs = work.take(&file_ids, true, Some(&["defined_in"]), Some(&bids), None)?;
        let syms: BTreeSet<String> = defs.into_iter().map(|(_, e)| e.src).collect();
        for sym in syms {
            let refs = work.take_symbol_refs(&sym, None)?;
            for (r_bid, _) in work.checked(refs)? {
                let consumer = work.rows[&r_bid]["repo"].as_str().unwrap_or("");
                if !consumer.is_empty() && consumer != repo {
                    out.insert(consumer.to_string());
                }
            }
        }
    }
    Ok((out, truncated))
}

struct ConsumerGraph {
    nodes: BTreeSet<String>,
    edges: BTreeSet<(String, String)>,
}

fn build_consumer_graph(
    work: &mut Investigation<'_>,
    provider_repo: &str,
    initial_consumers: &BTreeMap<String, (BTreeSet<String>, usize)>,
) -> Result<ConsumerGraph> {
    let mut all_nodes = BTreeSet::new();
    all_nodes.insert(provider_repo.to_string());
    let mut edges: BTreeSet<(String, String)> = BTreeSet::new();
    let mut queue: Vec<String> = Vec::new();
    for consumer in initial_consumers.keys() {
        all_nodes.insert(consumer.clone());
        edges.insert((provider_repo.to_string(), consumer.clone()));
        queue.push(consumer.clone());
    }
    let mut expanded: BTreeSet<String> = BTreeSet::new();
    expanded.insert(provider_repo.to_string());
    let mark_trunc = |w: &mut Investigation<'_>, target: &str, detail: &str| {
        w.truncated = true;
        w.gaps.insert(Gap::new("WAVE_TRUNCATED", target, detail));
    };
    while let Some(cur) = queue.pop() {
        if expanded.contains(&cur) {
            continue;
        }
        if all_nodes.len() >= 128 {
            mark_trunc(
                work,
                provider_repo,
                "consumer graph exceeded 128-node bound",
            );
            break;
        }
        expanded.insert(cur.clone());
        let (downstream_repos, hops_truncated) = direct_repo_consumers(work, &cur)?;
        if hops_truncated {
            mark_trunc(work, &cur, "reverse package traversal exceeded 4-hop bound");
        }
        for downstream in downstream_repos {
            if !all_nodes.contains(&downstream) && all_nodes.len() >= 128 {
                mark_trunc(
                    work,
                    provider_repo,
                    "consumer graph exceeded 128-node bound",
                );
                continue;
            }
            all_nodes.insert(downstream.clone());
            edges.insert((cur.clone(), downstream.clone()));
            if !expanded.contains(&downstream) {
                queue.push(downstream);
            }
        }
    }
    Ok(ConsumerGraph {
        nodes: all_nodes,
        edges,
    })
}

fn compute_scc_layers(
    work: &mut Investigation<'_>,
    provider_repo: &str,
    graph: &ConsumerGraph,
) -> (BTreeSet<String>, BTreeMap<String, usize>, Vec<String>) {
    let mut dag: DiGraphMap<&str, ()> = DiGraphMap::new();
    for n in &graph.nodes {
        dag.add_node(n.as_str());
    }
    for (u, v) in &graph.edges {
        dag.add_edge(u.as_str(), v.as_str(), ());
    }
    let self_loops: BTreeSet<&str> = graph
        .edges
        .iter()
        .filter(|(u, v)| u == v)
        .map(|(u, _)| u.as_str())
        .collect();
    let cond = condensation(dag.into_graph::<u32>(), true);
    let mut cyclic_nodes: BTreeSet<String> = BTreeSet::new();
    let mut node_scc = BTreeMap::new();
    for idx in cond.node_indices() {
        let members = &cond[idx];
        if members.len() > 1 || (members.len() == 1 && self_loops.contains(members[0])) {
            let mut sorted: Vec<&str> = members.clone();
            sorted.sort_unstable();
            work.gaps.insert(Gap::new(
                "CYCLE_DETECTED",
                provider_repo,
                format!("dependency cycle: {}", sorted.join(" -> ")),
            ));
            cyclic_nodes.extend(sorted.into_iter().map(String::from));
        }
        for &m in members {
            node_scc.insert(m.to_string(), idx);
        }
    }
    // Topological longest-path layering over the condensed DAG so downstream nodes always trail cycles.
    let prov_scc = node_scc.get(provider_repo).copied();
    let mut scc_layer = BTreeMap::new();
    if let Some(p) = prov_scc {
        scc_layer.insert(p, 0);
    }
    for idx in toposort(&cond, None).unwrap_or_else(|_| cond.node_indices().collect()) {
        if Some(idx) != prov_scc {
            if let Some(max_pred) = cond
                .neighbors_directed(idx, Direction::Incoming)
                .filter_map(|pred| scc_layer.get(&pred).copied())
                .max()
            {
                scc_layer.insert(idx, max_pred + 1);
            }
        }
    }
    let max_acyclic = scc_layer.values().copied().max().unwrap_or(0);
    let consumers: Vec<String> = graph
        .nodes
        .iter()
        .filter(|n| n.as_str() != provider_repo)
        .cloned()
        .collect();
    let layer: BTreeMap<String, usize> = consumers
        .iter()
        .map(|c| {
            (
                c.clone(),
                node_scc
                    .get(c)
                    .and_then(|idx| scc_layer.get(idx).copied())
                    .unwrap_or(max_acyclic + 1),
            )
        })
        .collect();
    (cyclic_nodes, layer, consumers)
}

pub fn wave(store: &dyn Store, opts: &WaveOptions<'_>, scope: &AuthorizedScope) -> Result<Value> {
    if !(10..=1000).contains(&opts.max_lines_per_pr) {
        return Err(LinchpinError::Usage(
            "max_lines_per_pr must be 10..1000".to_string(),
        ));
    }
    let mut work = Investigation::open(store, opts.view, 500, scope)?;
    let focused = resolve_focus(&mut work, opts.target_symbol)?;
    let symbol = match focused.as_slice() {
        [only] => only.clone(),
        [] => {
            return Err(LinchpinError::Usage(format!(
                "cannot resolve target symbol {:?}",
                opts.target_symbol
            )))
        }
        _ => {
            return Err(LinchpinError::Usage(format!(
                "ambiguous cursor focus {:?} matched {} symbols; pass an explicit scip: ID",
                opts.target_symbol,
                focused.len()
            )))
        }
    };
    work.resolve(&BTreeSet::from([symbol.clone()]))?;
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
    let mut by_repo: BTreeMap<String, (BTreeSet<String>, usize)> = BTreeMap::new();
    for (bid, edge) in work.checked(raw_refs)? {
        let consumer = work.rows[&bid]["repo"].as_str().unwrap_or("");
        if consumer != provider_repo && !consumer.is_empty() {
            let entry = by_repo.entry(consumer.to_string()).or_default();
            entry
                .0
                .insert(edge.proof["path"].as_str().unwrap_or("").to_string());
            entry.1 += 1;
        }
    }

    let graph = build_consumer_graph(&mut work, &provider_repo, &by_repo)?;
    let (cyclic_nodes, layer, consumers) = compute_scc_layers(&mut work, &provider_repo, &graph);

    work.check_pins_reaching(&BTreeSet::from([provider_repo.clone()]))?;
    let summary = work.summary();
    let blocked = !summary["gaps"].as_array().is_none_or(Vec::is_empty)
        || summary["truncated"].as_bool().unwrap_or(false);
    let reach = consumers.len();
    let mut waves = vec![json!({
        "wave": 1, "repo": provider_repo, "kind": "additive_api", "max_lines": opts.max_lines_per_pr,
        "proof": format!("Backwards-compatible additive change for intent={}", opts.intent),
    })];
    let mut ordered: Vec<(usize, String, &String)> = consumers
        .iter()
        .map(|c| (layer.get(c).copied().unwrap_or(1), work.names.name(c), c))
        .collect();
    ordered.sort();
    for (hop, _, consumer) in ordered {
        let (files, count) = by_repo
            .get(consumer)
            .map(|(fs, cnt)| (fs.iter().cloned().collect::<Vec<_>>(), *cnt))
            .unwrap_or_default();
        waves.push(json!({
            "wave": hop + 1, "repo": consumer, "kind": "caller_migration", "hop": hop,
            "transitive": hop > 1, "cyclic": cyclic_nodes.contains(consumer), "files": files,
            "ref_count": count, "max_lines": opts.max_lines_per_pr, "proof": "Pin advanced and sibling candidate rebuild green",
        }));
    }
    let retire_wave = waves
        .iter()
        .filter_map(|w| w["wave"].as_u64())
        .max()
        .unwrap_or(1)
        + 1;
    waves.push(json!({
        "wave": retire_wave, "repo": provider_repo, "kind": "retire_deprecated", "max_lines": opts.max_lines_per_pr,
        "gate": format!("UNLOCKED_WHEN certified_refs({symbol}) == 0 && gaps == 0"), "blocked_by_gaps": blocked,
    }));
    Ok(work.names.render(json!({
        "view": opts.view, "symbol": symbol, "provider_repo": provider_repo, "intent": opts.intent,
        "max_lines_per_pr": opts.max_lines_per_pr, "reach_repos": reach,
        "requires_design_doc": reach >= opts.design_doc_threshold,
        "coverage": summary["coverage"], "gaps": summary["gaps"], "waves": waves,
    })))
}

struct RuntimeRepos {
    repos: BTreeMap<String, usize>,
    spans: Vec<Value>,
    gaps: Vec<Value>,
    truncated: bool,
}

fn collect_runtime_repos(
    store: &dyn Store,
    view_name: &str,
    service: &str,
    fault_span: Option<&str>,
    depth: usize,
    scope: &AuthorizedScope,
) -> Result<RuntimeRepos> {
    let mut work = Investigation::open(store, view_name, 500, scope)?;
    if !work.exists(service)? {
        let g = work
            .gaps
            .iter()
            .map(serde_json::to_value)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        return Ok(RuntimeRepos {
            repos: BTreeMap::new(),
            spans: Vec::new(),
            gaps: g,
            truncated: work.truncated,
        });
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
    let (mut repos, mut matched_spans, mut g_edges) = (BTreeSet::new(), Vec::new(), Vec::new());
    for edge in res["edges"].as_array().into_iter().flatten() {
        if let (Some(src), Some(dst)) = (
            edge.get("src").and_then(Value::as_str),
            edge.get("dst").and_then(Value::as_str),
        ) {
            g_edges.push((src.to_string(), dst.to_string()));
            if let Some(r) = dst.strip_prefix("repo:") {
                repos.insert(r.to_string());
            }
        }
        if let Some(span) = fault_span {
            let kind = edge.get("kind").and_then(Value::as_str).unwrap_or("");
            if matches!(kind, "observed_rpc" | "observed_event") {
                let proof = &edge["proof"];
                if proof.get("span_id").and_then(Value::as_str) == Some(span)
                    || proof.get("peer_span_id").and_then(Value::as_str) == Some(span)
                {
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
        let Ok(rnode) = repo_id(rname) else { continue };
        for id in row
            .get("purl")
            .and_then(Value::as_str)
            .map(String::from)
            .into_iter()
            .chain(crate::engine::row_service_id(row))
        {
            if nodes.contains(&id) {
                repos.insert(rname.to_string());
                g_edges.push((id, rnode.clone()));
            }
        }
    }
    let mut graph: DiGraphMap<&str, u32> = DiGraphMap::new();
    graph.add_node(service);
    for (s, d) in &g_edges {
        graph.add_edge(s.as_str(), d.as_str(), 1);
    }
    let distances = dijkstra(&graph, service, None, |e| *e.2);
    let mut repo_dists = BTreeMap::new();
    for r in repos {
        let Ok(rnode) = repo_id(&r) else {
            continue;
        };
        let hop = distances
            .get(rnode.as_str())
            .map(|&d| d as usize)
            .unwrap_or(depth);
        repo_dists.insert(r, hop);
    }
    let gaps = res["gaps"].as_array().cloned().unwrap_or_default();
    let truncated = res["truncated"].as_bool().unwrap_or(false)
        || res["frontier_remaining"].as_bool().unwrap_or(false);
    Ok(RuntimeRepos {
        repos: repo_dists,
        spans: matched_spans,
        gaps,
        truncated,
    })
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
    if !(1..=32).contains(&depth) {
        return Err(LinchpinError::Usage("depth must be in 1..=32".to_string()));
    }
    if !service.starts_with("service:") {
        return Err(LinchpinError::Usage(
            "service must start with 'service:'".to_string(),
        ));
    }
    let head = collect_runtime_repos(store, head_view, service, fault_span, depth, scope)?;
    let base = collect_runtime_repos(store, base_view, service, fault_span, depth, scope)?;
    let mut repo_hops: BTreeMap<String, usize> = base.repos;
    for (r, d) in head.repos {
        repo_hops
            .entry(r)
            .and_modify(|cur| *cur = (*cur).min(d))
            .or_insert(d);
    }
    let implicated: Vec<String> = repo_hops.keys().cloned().collect();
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
        let hop_distance = repo_hops.get(repo).copied().unwrap_or(depth);
        suspects.push((
            -score,
            hop_distance,
            base_work.names.name(repo),
            json!({
                "repo": repo,
                "score": score,
                "hop_distance": hop_distance,
                "changed_files": changed,
                "gap_codes": codes.into_iter().collect::<Vec<_>>(),
                "coverage": d["coverage"],
            }),
        ));
    }
    suspects.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
    let suspect_changes: Vec<Value> = suspects.into_iter().map(|s| s.3).collect();
    let coverage = if implicated.is_empty()
        || head.truncated
        || base.truncated
        || suspect_changes
            .iter()
            .any(|s| s["coverage"].as_str() == Some("partial"))
    {
        "partial"
    } else {
        "indexed_scope"
    };
    let mut all_gaps = head.gaps;
    for g in base.gaps {
        if !all_gaps.contains(&g) {
            all_gaps.push(g);
        }
    }
    Ok(base_work.names.render(json!({
        "service": service,
        "fault_span": fault_span,
        "matched_spans": if head.spans.is_empty() { base.spans } else { head.spans },
        "base_view": base_view,
        "head_view": head_view,
        "implicated_repos": implicated,
        "suspect_changes": suspect_changes,
        "rollback_target": {"view": base_view, "commits": rollback_commits},
        "coverage": coverage,
        "gaps": all_gaps,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_regexes_compile_and_match() {
        assert!(CURSOR_RE.is_match("src/lib.rs:10:4"));
        assert!(SCIP_PARAM_RE.is_match("price().(amount)"));
        assert!(SCIP_FN_RE.is_match("price()."));
    }

    #[test]
    fn mapped_checks_are_the_mandatory_ones_and_those_of_the_given_repos() {
        let mut names = RepoDirectory::default();
        for (key, name) in [("rk_shop", "acme/shop"), ("rk_api", "acme/api")] {
            let name = crate::repos::RepoName::parse(name).unwrap();
            names.add_alias(key, name, true, true);
        }
        let dir = tempfile::tempdir().unwrap();
        let policy = dir.path().join("policy.toml");
        let text = "mandatory = [\"unit\"]\n[repos]\n\"acme/shop\" = [\"e2e\", \"unit\"]\n\"acme/api\" = [\"api\"]\n";
        fs::write(&policy, text).unwrap();
        let checks = |repos: &[&str]| {
            let repos: Vec<String> = repos.iter().map(|r| r.to_string()).collect();
            mapped_checks(Some(&policy), &names, &repos)
        };
        assert_eq!(checks(&["rk_shop"]), ["unit", "e2e"]);
        assert_eq!(checks(&["rk_api"]), ["unit", "api"]);
        assert_eq!(checks(&[]), ["unit"]);
        assert!(mapped_checks(None, &names, &[]).is_empty());
    }
}

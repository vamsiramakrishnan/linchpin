//! Query-time scoped graph investigation engine (Invariants B1, B2, B5, B7).
//! All intermediate maps, including repository dependency projections, die with each query.

use crate::artifact_store::ArtifactStore;
use crate::auth::AuthorizedScope;
use crate::model::{
    decode_fixed, env_get, file_id, is_valid_edge_kind, parse_scip_symbol, repo_id, service_id,
    split_file_id, symbol_join_key, symbol_package_key, Edge, EpistemicCoverage, Gap,
    LinchpinError, NodeId, Operation, PackageVersionsMap, Result,
};
use crate::repos::RepoDirectory;
use crate::store::{SQLiteStore, Store};
use crate::syntax::indexed_language;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

fn open_store_mode(readonly: bool) -> Result<Box<dyn Store>> {
    if let Some(manifest) = env_get("MANIFEST") {
        return Ok(Box::new(ArtifactStore::open(Path::new(&manifest))?));
    }
    let db = env_get("DB").unwrap_or_else(|| "linchpin.sqlite".to_string());
    if !readonly {
        return Ok(Box::new(SQLiteStore::open(&db)?));
    }
    let uri = if db.starts_with("file:") {
        let mut parsed = url::Url::parse(&db)
            .map_err(|e| LinchpinError::Usage(format!("invalid SQLite URI {db:?}: {e}")))?;
        let kept: Vec<(String, String)> = parsed
            .query_pairs()
            .filter(|(k, _)| k != "mode")
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        parsed
            .query_pairs_mut()
            .clear()
            .extend_pairs(kept)
            .append_pair("mode", "ro");
        parsed.to_string()
    } else {
        let enc = db
            .replace('%', "%25")
            .replace('?', "%3F")
            .replace('#', "%23");
        format!("file:{enc}?mode=ro")
    };
    Ok(Box::new(SQLiteStore::open(&uri)?))
}

pub fn open_store() -> Result<Box<dyn Store>> {
    open_store_mode(false)
}

/// Opens the configured store strictly read-only (never creates an empty SQLite file).
pub fn open_store_readonly() -> Result<Box<dyn Store>> {
    open_store_mode(true)
}

/// What is known about the files that the maps leave out, such as those for another operating system.
pub(crate) fn outside_note(files: usize, may_use: usize, what: &str) -> String {
    let left_out = format!(
        "Files left out of the maps, for example because they are for another operating system: \
         {files}. Their code was searched for {what} too"
    );
    match (files, may_use) {
        (0, _) => String::new(),
        (_, 0) => format!(" {left_out}, and none of them uses it."),
        _ => format!(
            " {left_out}. Files that may use it: {may_use}, see SKIPPED_FILE_MATCH in the gaps."
        ),
    }
}

pub(crate) fn is_evidence_row(r: &Value) -> bool {
    r.get("status").and_then(Value::as_str) == Some("evidence")
        && r.get("repo")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with('@'))
}

fn denied_from_targets(
    raw_targets: &[Value],
    scope: &AuthorizedScope,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut denied_nodes = BTreeSet::new();
    let mut denied_repos = BTreeSet::new();
    for r in raw_targets {
        let repo_name = r.get("repo").and_then(Value::as_str).unwrap_or("");
        if !scope.is_unrestricted() && !is_evidence_row(r) && !scope.allows_repo(repo_name) {
            if !repo_name.is_empty() {
                denied_repos.insert(repo_name.to_string());
                if let Ok(rid) = repo_id(repo_name) {
                    denied_nodes.insert(rid);
                }
            }
            denied_nodes.extend(target_identities(r));
        }
    }
    (denied_nodes, denied_repos)
}

/// A stored view as this caller may see it, with repos named by `host/path`.
pub fn scoped_view(store: &dyn Store, name: &str, scope: &AuthorizedScope) -> Result<Value> {
    let (view, repos) = stored_view(store, name)?;
    let scope = scope.resolve(&repos);
    let view = filter_view_for_scope(view, &scope);
    Ok(repos.visible_to(&scope).render(view))
}

/// Load a view and every repo known, with the view's pins resolved against those repos.
///
/// The view is read first. If a pointer moves between the two reads, the repos then still include
/// every repo in the view, so none of them can escape scrubbing.
fn stored_view(store: &dyn Store, name: &str) -> Result<(Value, RepoDirectory)> {
    let mut view = store.view(name)?;
    let repos = store.repos()?;
    if let Some(fields) = view.as_object_mut() {
        fields.remove("repos");
    }
    for target in view["targets"].as_array_mut().into_iter().flatten() {
        repos.resolve_pins(target);
    }
    Ok((view, repos))
}

/// The key of a repo that the caller names, if the caller may see it.
pub(crate) fn require_repo(
    repos: &RepoDirectory,
    repo: &str,
    scope: &AuthorizedScope,
) -> Result<String> {
    let key = repos.visible_to(scope).key(repo);
    repo_id(&key)?;
    if scope.resolve(repos).allows_repo(&key) {
        return Ok(key);
    }
    Err(LinchpinError::Forbidden(format!(
        "repository {repo:?} outside caller authorization scope"
    )))
}

/// The rows of a view that belong to one repo, as the caller may see them, by key.
pub(crate) fn scoped_rows(
    store: &dyn Store,
    view: &str,
    repo: &str,
    scope: &AuthorizedScope,
) -> Result<(String, Vec<Value>)> {
    require_repo(&store.repos()?, repo, scope)?;
    let (data, repos) = stored_view(store, view)?;
    let key = require_repo(&repos, repo, scope)?;
    let mut data = filter_view_for_scope(data, &scope.resolve(&repos));
    let mut rows = data["targets"]
        .as_array_mut()
        .map(std::mem::take)
        .unwrap_or_default();
    rows.retain(|t| t["repo"].as_str() == Some(key.as_str()));
    Ok((key, rows))
}

/// Whether this stands for code that has no map. Its text can be searched.
pub(crate) fn is_text_row(row: &Value) -> bool {
    row["status"] == "text"
}

/// The commits in a view that the caller may see: each repo's name, its key and the commit.
pub(crate) fn scoped_commits(
    store: &dyn Store,
    view: &str,
    repo: Option<&str>,
    scope: &AuthorizedScope,
) -> Result<BTreeSet<(String, String, String)>> {
    let (data, repos) = stored_view(store, view)?;
    let scope = scope.resolve(&repos);
    let names = repos.visible_to(&scope);
    let only = repo.map(|r| names.key(r));
    let text = |row: &Value, field: &str| row[field].as_str().map(String::from);
    let rows = data["targets"].as_array().into_iter().flatten();
    Ok(rows
        .filter(|row| !is_evidence_row(row))
        .filter_map(|row| Some((text(row, "repo")?, text(row, "commit")?)))
        .filter(|(key, _)| scope.allows_repo(key))
        .filter(|(key, _)| only.as_ref().is_none_or(|only| only == key))
        .map(|(key, commit)| (names.name(&key), key, commit))
        .collect())
}

/// Removes unauthorized targets, unauthorized provider entries in `pins`, denied `files`,
/// and denied-referencing or malformed gaps (Invariant B5).
///
/// The scope must name repos the way the rows do: see [`AuthorizedScope::resolve`].
pub fn filter_view_for_scope(mut data: Value, scope: &AuthorizedScope) -> Value {
    if scope.is_unrestricted() {
        return data;
    }
    if let Some(targets) = data.get_mut("targets").and_then(Value::as_array_mut) {
        let (denied_nodes, denied_repos) = denied_from_targets(targets, scope);
        targets.retain(|t| {
            is_evidence_row(t)
                || scope.allows_repo(t.get("repo").and_then(Value::as_str).unwrap_or(""))
        });
        for t in targets.iter_mut() {
            if let Some(pins) = t.get_mut("pins").and_then(Value::as_object_mut) {
                pins.retain(|provider, raw| {
                    scope.allows_repo(provider)
                        && match crate::model::parse_pin_spec(provider, raw.as_str().unwrap_or(""))
                        {
                            Ok(crate::model::PinSpec::ExactCommit { repo, .. }) => {
                                scope.allows_repo(&repo)
                            }
                            _ => true,
                        }
                });
            }
            if let Some(files) = t.get_mut("files").and_then(Value::as_object_mut) {
                files.retain(|k, _| node_allowed(k, scope, &denied_nodes));
            }
            if t.get("gaps").is_some_and(Value::is_array) {
                let gaps: Vec<Gap> = visible_gaps(t, scope, &denied_nodes, &denied_repos).collect();
                t["gaps"] = json!(gaps);
            }
        }
    }
    data
}

pub(crate) fn check_bounds(depth: usize, limit: usize) -> Result<()> {
    if !(1..=32).contains(&depth) || !(1..=5000).contains(&limit) {
        return Err(LinchpinError::Usage(
            "depth must be 1..32 and limit must be 1..5000".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn row_service_id(row: &Value) -> Option<String> {
    let props = row.get("service")?.as_object()?;
    let get = |k: &str| props.get(k).and_then(Value::as_str);
    service_id(
        get("service.namespace")?,
        get("service.name")?,
        get("deployment.environment.name")?,
    )
    .ok()
}

fn target_identities(row: &Value) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    ids.extend(row.get("purl").and_then(Value::as_str).map(String::from));
    ids.extend(row_service_id(row));
    ids
}

fn is_denied_node(id: &str, denied_nodes: &BTreeSet<String>) -> bool {
    let dec = decode_fixed(id);
    denied_nodes
        .iter()
        .any(|d| d == id || decode_fixed(d) == dec)
}

pub fn node_allowed(node: &str, scope: &AuthorizedScope, denied_nodes: &BTreeSet<String>) -> bool {
    if scope.is_unrestricted() {
        return true;
    }
    if is_denied_node(node, denied_nodes) {
        return false;
    }
    match NodeId::parse(node) {
        NodeId::Repo(r) => scope.allows_repo(decode_fixed(&r).strip_prefix("repo:").unwrap_or("")),
        NodeId::File(f) => split_file_id(&f).is_some_and(|(repo, _)| scope.allows_repo(&repo)),
        NodeId::Contract {
            provider_service, ..
        } => {
            let Some(rest) = provider_service.strip_prefix("service:") else {
                return false;
            };
            let parts: Vec<&str> = rest.split('/').collect();
            parts.len() == 3
                && parts.iter().all(|p| !p.is_empty())
                && node_allowed(&provider_service, scope, denied_nodes)
        }
        NodeId::Package(p) | NodeId::Service(p) => !is_denied_node(&p, denied_nodes),
        NodeId::Scip(_) | NodeId::Advisory(_) | NodeId::Other(_) => true,
    }
}

fn detail_tokens_allowed(
    text: &str,
    scope: &AuthorizedScope,
    denied_nodes: &BTreeSet<String>,
) -> bool {
    let is_end = |c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ',' | ';' | '(' | ')' | '[' | ']' | '<' | '>' | '{' | '}' | '"' | '\'' | '=' | '`'
            )
    };
    for prefix in ["service:", "repo:", "file:", "pkg:", "contract:"] {
        for (idx, _) in text.match_indices(prefix) {
            let tail = &text[idx..];
            let end = tail.find(is_end).unwrap_or(tail.len());
            let tok = &tail[..end];
            if !node_allowed(tok, scope, denied_nodes) {
                return false;
            }
        }
    }
    true
}

/// Replaces a detail that names something hidden.
const HIDDEN_DETAIL: &str = "mentions something outside your grants";

/// The gaps stored with a row that the caller may see, as the caller may see them.
///
/// A gap about something hidden is dropped, so that it looks as if it did not exist. A gap in one
/// of the caller's own repos always stays, because without it an incomplete answer would look
/// complete: only its detail is withheld. Evidence rows cover many repos, so theirs is dropped.
fn visible_gaps<'a>(
    row: &'a Value,
    scope: &'a AuthorizedScope,
    denied_nodes: &'a BTreeSet<String>,
    denied_repos: &'a BTreeSet<String>,
) -> impl Iterator<Item = Gap> + 'a {
    let repo = row.get("repo").and_then(Value::as_str).unwrap_or("");
    let own = !is_evidence_row(row);
    let gaps = row.get("gaps").and_then(Value::as_array);
    gaps.into_iter().flatten().filter_map(move |g| {
        let mut gap = serde_json::from_value::<Gap>(g.clone()).ok()?;
        let about_own = own && {
            let target = gap.target.strip_prefix(repo);
            target.is_some_and(|rest| rest.starts_with(':'))
                || (matches!(
                    NodeId::parse(&gap.target),
                    NodeId::Repo(_) | NodeId::File(_)
                ) && node_allowed(&gap.target, scope, denied_nodes))
        };
        if about_own {
            if !text_allowed(&gap.detail, scope, denied_nodes, denied_repos) {
                gap.detail = HIDDEN_DETAIL.to_string();
            }
            return Some(gap);
        }
        gap_allowed(&gap, scope, denied_nodes, denied_repos).then_some(gap)
    })
}

/// Whether a caller may see a gap that comes from data about many repos.
///
/// Do not use this for gaps that a query finds in what the caller can already see. A name there
/// may match a hidden repo by chance, and dropping the gap would tell the caller that it exists.
fn gap_allowed(
    gap: &Gap,
    scope: &AuthorizedScope,
    denied_nodes: &BTreeSet<String>,
    denied_repos: &BTreeSet<String>,
) -> bool {
    if scope.is_unrestricted() {
        return true;
    }
    let target_dec = decode_fixed(&gap.target);
    [&gap.target, &target_dec].into_iter().all(|target| {
        !scope.mentions_denied_repo(target) && node_allowed(target, scope, denied_nodes)
    }) && !denied_repos.iter().any(|r| decode_fixed(r) == target_dec)
        && text_allowed(&gap.detail, scope, denied_nodes, denied_repos)
}

/// Whether free text names nothing that is hidden from the caller.
fn text_allowed(
    text: &str,
    scope: &AuthorizedScope,
    denied_nodes: &BTreeSet<String>,
    denied_repos: &BTreeSet<String>,
) -> bool {
    if scope.is_unrestricted() {
        return true;
    }
    let decoded = decode_fixed(text);
    let names_denied = |d: &String| {
        !d.is_empty() && (text.contains(d.as_str()) || decoded.contains(&decode_fixed(d)))
    };
    [text, &decoded]
        .into_iter()
        .all(|t| !scope.mentions_denied_repo(t) && detail_tokens_allowed(t, scope, denied_nodes))
        && !denied_nodes.iter().chain(denied_repos).any(names_denied)
}

pub(crate) fn edge_allowed(
    edge: &Edge,
    scope: &AuthorizedScope,
    denied_nodes: &BTreeSet<String>,
) -> bool {
    node_allowed(&edge.src, scope, denied_nodes) && node_allowed(&edge.dst, scope, denied_nodes)
}

pub fn edge_to_json(bid: &str, e: &Edge, row: &Value) -> Value {
    json!({
        "src": e.src,
        "kind": e.kind,
        "dst": e.dst,
        "proof": e.proof,
        "batch": bid,
        "repo": row["repo"],
        "commit": row["commit"],
        "target": row["target"],
    })
}

pub(crate) enum PinBindingStatus {
    Immediate,
    VerifiedAtPinnedCommit {
        eff_prov: String,
        pinned_sha: String,
        historical_batches: Vec<String>,
    },
    Unverified {
        unauthorized: bool,
    },
}

pub struct Investigation<'a> {
    pub store: &'a dyn Store,
    pub name: String,
    pub limit: usize,
    /// The caller's grants, by repo key.
    pub scope: AuthorizedScope,
    /// The names of repos in scope.
    pub names: RepoDirectory,
    pub truncated: bool,
    pub gaps: BTreeSet<Gap>,
    pub definitions: BTreeMap<String, Option<(String, Edge)>>,
    pub rows: BTreeMap<String, Value>,
    pub repos: BTreeMap<String, Vec<Value>>,
    pub batches: Vec<String>,
    pub scip_batches: Vec<String>,
    pub denied_nodes: BTreeSet<String>,
    pub denied_repos: BTreeSet<String>,
    max_scan: usize,
    deployment_versions: BTreeMap<String, BTreeSet<String>>,
    batch_pkg_versions: BTreeMap<String, PackageVersionsMap>,
    embed_cache: Option<BTreeMap<String, Vec<String>>>,
    embed_rev_cache: Option<BTreeMap<String, Vec<String>>>,
    embed_sym_cache: Option<BTreeMap<String, String>>,
    non_alias_type_cache: BTreeMap<String, Option<bool>>,
    skipped_files_cache: Option<Vec<(String, Arc<Vec<crate::model::SkippedFileRecord>>)>>,
    /// Files outside the maps that were searched, and whether they may use a name asked about.
    outside: BTreeMap<String, bool>,
    pub owners: BTreeMap<String, Option<String>>,
    pub(crate) kept_rows: Vec<Value>,
    historical_cache: BTreeMap<(String, String), Vec<Value>>,
    pub upgrade_consumers: BTreeMap<(String, String), String>,
    checked_pins: BTreeSet<(String, String, String)>,
}

pub(crate) fn go_pkg_of(join_key_or_sym: &str) -> String {
    let raw = join_key_or_sym
        .strip_prefix("scip-join:")
        .or_else(|| join_key_or_sym.strip_prefix("scip:"))
        .unwrap_or(join_key_or_sym);
    let bytes = raw.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut spaces = 0usize;
    let needed = if join_key_or_sym.starts_with("scip-join:") {
        3
    } else {
        4
    };
    while i < bytes.len() && spaces < needed {
        if bytes[i] == b' ' {
            if bytes.get(i + 1) == Some(&b' ') {
                i += 2;
                continue;
            }
            spaces += 1;
            start = i + 1;
        }
        i += 1;
    }
    let desc = &raw[start..];
    let mut in_bt = false;
    let mut last_slash = 0usize;
    let mut chars = desc.char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        if in_bt {
            if c == '`' {
                if chars.peek().is_some_and(|(_, n)| *n == '`') {
                    chars.next();
                } else {
                    in_bt = false;
                }
            }
        } else if c == '`' {
            in_bt = true;
        } else if c == '/' {
            last_slash = idx;
        }
    }
    desc[..last_slash].trim_matches('`').to_string()
}

pub(crate) fn go_is_exported(name: &str) -> bool {
    name.chars().next().is_some_and(char::is_uppercase)
}

fn short_type_name(sym: &str) -> String {
    let pkg = go_pkg_of(sym);
    let pkg_short = pkg.rsplit('/').next().unwrap_or(&pkg);
    let ty = crate::model::scip_descriptor_tail(sym)
        .trim_end_matches('#')
        .trim_matches('`');
    if pkg_short.is_empty() {
        ty.to_string()
    } else {
        format!("{pkg_short}.{ty}")
    }
}

pub(crate) fn scip_symbol_ident_and_role(sym: &str) -> (String, bool, bool) {
    let is_pkg = sym.ends_with('/');
    if is_pkg {
        return (String::new(), false, true);
    }
    let tail = crate::model::scip_descriptor_tail(sym);
    let (is_member, raw_member) = if let Some((_, after)) = tail.rsplit_once('#') {
        if after.is_empty() {
            (false, tail)
        } else {
            (true, after)
        }
    } else {
        (false, tail)
    };
    let ident = raw_member
        .strip_suffix("().")
        .or_else(|| raw_member.strip_suffix("()"))
        .or_else(|| raw_member.strip_suffix('.'))
        .or_else(|| raw_member.strip_suffix('#'))
        .unwrap_or(raw_member)
        .trim_matches('`')
        .to_string();
    (ident, is_member, false)
}

/// The file of a TypeScript symbol, and the names below it: `K.m` for `` src/`a.ts`/K#m(). ``. Compiling a
/// file changes its path, not these names. Two exceptions are undone here: a constructor
/// parameter that is also a property, and the count in `typeLiteral3:`. A file has no names.
fn ts_name_path(sym: &str) -> (&str, Vec<String>) {
    let Some(parsed) = parse_scip_symbol(sym) else {
        return ("", Vec::new());
    };
    // The last quoted part that ends in `/` is the file.
    let (file, below) = match parsed.descriptor.rfind("`/") {
        Some(at) => parsed.descriptor.split_at(at + 2),
        None => ("", parsed.descriptor),
    };
    let mut names: Vec<String> = Vec::new();
    let mut quoted = false;
    let mut start = true;
    for c in below.chars() {
        match c {
            '`' => quoted = !quoted,
            '#' | '.' | ':' | '/' | '(' | ')' if !quoted => start = true,
            _ => {
                if start {
                    names.push(String::new());
                }
                start = false;
                if let Some(name) = names.last_mut() {
                    name.push(c);
                }
            }
        }
    }
    if let Some(at) = names.iter().position(|n| n == "<constructor>") {
        if at + 1 < names.len() {
            names.remove(at);
        }
    }
    for name in &mut names {
        let literal = name.strip_prefix("typeLiteral");
        if literal.is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit())) {
            *name = "typeLiteral".to_string();
        }
    }
    (file, names)
}

/// `name` without the `$1` or `_2` that tools which merge files add to a name that would
/// otherwise appear twice.
fn without_count(name: &str) -> &str {
    match name.rsplit_once(['$', '_']) {
        Some((start, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => start,
        _ => name,
    }
}

/// Whether `file`, as [`ts_name_path`] gives it, can come out of a TypeScript compiler. It can't be
/// an imported `.json` file.
fn is_ts_code(file: &str) -> bool {
    let name = file.trim_end_matches("`/");
    [".ts", ".mts", ".cts", ".tsx", ".js", ".mjs", ".cjs", ".jsx"]
        .iter()
        .any(|ext| name.ends_with(ext))
}

/// Whether `used`, a name from a package's compiled files, may be `source`, one from its source.
fn may_be_compiled_from(used: &[String], source: &[String]) -> bool {
    let same = |used: &String, source: &String| used == source || without_count(used) == source;
    let unnamed = |path: &[String]| path.iter().any(|n| n == "typeLiteral");
    if unnamed(used) || unnamed(source) {
        // An unnamed type can move to another owner, so only the last name counts.
        return match (used.last(), source.last()) {
            (Some(u), Some(s)) => same(u, s),
            _ => false,
        };
    }
    used.len() == source.len() && used.iter().zip(source).all(|(u, s)| same(u, s))
}

fn strip_ts_ext_and_index(path: &str) -> &str {
    let mut s = path;
    for ext in [
        ".d.ts", ".mts", ".cts", ".mjs", ".cjs", ".tsx", ".jsx", ".ts", ".js",
    ] {
        if let Some(stem) = s.strip_suffix(ext) {
            s = stem;
            break;
        }
    }
    s.strip_suffix("/index").unwrap_or(s)
}

fn ts_import_matches_file(sf_path: &str, imp: &str, target_rel: &str) -> bool {
    if !imp.starts_with("./") && !imp.starts_with("../") {
        return false;
    }
    let mut parts: Vec<&str> = match sf_path.rsplit_once('/') {
        Some((dir, _)) => dir.split('/').filter(|p| !p.is_empty()).collect(),
        None => Vec::new(),
    };
    for seg in imp.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let norm = parts.join("/");
    strip_ts_ext_and_index(&norm) == strip_ts_ext_and_index(target_rel)
}

fn method_join_key_for_type(type_join_key: &str, method_name: &str) -> String {
    format!("{type_join_key}{method_name}.")
}

/// Split `s` on commas at nesting depth 0 across `()`, `[]`, `{}`.
fn go_split_top_level(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let seg = s[start..i].trim();
                if !seg.is_empty() {
                    parts.push(seg);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn find_matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, c) in s[open_idx..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open_idx + offset);
                }
            }
            _ => {}
        }
    }
    None
}

/// Count Go parameters/results accounting for grouped names like `a, b int` and variadic `...T`.
/// In Go, either all items in a param list are unnamed types or each named group carries its type
/// on the last comma-separated segment of that group.
fn count_go_params(inner: &str) -> (usize, bool) {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return (0, false);
    }
    let parts = go_split_top_level(trimmed);
    if parts.is_empty() {
        return (0, false);
    }
    let variadic = parts.last().is_some_and(|p| {
        p.starts_with("...")
            || p.split_whitespace()
                .last()
                .is_some_and(|t| t.starts_with("..."))
    });
    (parts.len(), variadic)
}

fn go_pkg_prefix(join_key_or_sym: &str) -> String {
    let tail = crate::model::scip_descriptor_tail(join_key_or_sym);
    match join_key_or_sym.strip_suffix(tail) {
        Some(prefix) if prefix.ends_with('/') => prefix.to_string(),
        _ => String::new(),
    }
}

struct GoMethodSig {
    param_count: usize,
    variadic: bool,
    result_count: usize,
    result_types: Vec<Option<(String, String)>>,
}

fn is_go_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_go_wrapper_and_ident(raw: &str) -> Option<(String, String)> {
    let mut rest = raw.trim();
    if rest.is_empty()
        || rest.contains('.')
        || rest.contains('(')
        || rest.contains('{')
        || rest.contains(' ')
        || rest.contains('\t')
        || rest.starts_with("map[")
        || rest.starts_with("chan")
        || rest.starts_with("func")
        || rest.starts_with("struct")
        || rest.starts_with("interface")
    {
        return None;
    }
    let mut wrapper = String::new();
    loop {
        if let Some(after) = rest.strip_prefix('*') {
            wrapper.push('*');
            rest = after;
        } else if let Some(after) = rest.strip_prefix("[]") {
            wrapper.push_str("[]");
            rest = after;
        } else {
            break;
        }
    }
    if !is_go_ident(rest) {
        return None;
    }
    Some((wrapper, rest.to_string()))
}

fn parse_go_result_types(ret: &str) -> (usize, Vec<Option<(String, String)>>) {
    if ret.is_empty() {
        return (0, Vec::new());
    }
    if !ret.starts_with('(') {
        return (1, vec![parse_go_wrapper_and_ident(ret)]);
    }
    let Some(rclose) = find_matching_paren(ret, 0) else {
        return (0, Vec::new());
    };
    let parts = go_split_top_level(&ret[1..rclose]);
    if parts.is_empty() {
        return (0, Vec::new());
    }
    let has_named = parts.iter().any(|p| p.contains(char::is_whitespace));
    if !has_named {
        let parsed = parts
            .iter()
            .map(|p| parse_go_wrapper_and_ident(p))
            .collect();
        return (parts.len(), parsed);
    }
    // Named result list (e.g. `(n int, err error)` or `(a, b int)`): propagate trailing types right-to-left.
    let mut out = vec![None; parts.len()];
    let mut current_type: Option<(String, String)> = None;
    for (idx, part) in parts.iter().enumerate().rev() {
        let trimmed = part.trim();
        let toks: Vec<&str> = trimmed.split_whitespace().collect();
        if toks.len() >= 2 {
            // Complex multi-token types fail closed.
            let ty_tok = if toks.len() == 2 && is_go_ident(toks[0]) {
                parse_go_wrapper_and_ident(toks[1])
            } else {
                None
            };
            current_type = ty_tok.clone();
            out[idx] = ty_tok;
        } else if toks.len() == 1 && is_go_ident(toks[0]) {
            out[idx] = current_type.clone();
        } else {
            current_type = None;
            out[idx] = None;
        }
    }
    (parts.len(), out)
}

/// Parse arity and simple nominal return types from a Go `scip-go` method signature such as
/// `func (*DB).Delete(ctx context.Context, mint, maxt int64, ms ...*labels.Matcher) error`.
/// Returns `None` on unrecognized syntax (callers must fail closed and treat as compatible).
fn go_method_sig_info(sig: &str) -> Option<GoMethodSig> {
    let rest = sig.trim().strip_prefix("func ")?.trim_start();
    // Skip receiver `(...)` if present and require `func (Recv).Method(...)` syntax.
    if !rest.starts_with('(') {
        return None;
    }
    let close = find_matching_paren(rest, 0)?;
    let after_recv = rest[close + 1..].trim_start();
    if !after_recv.starts_with('.') {
        return None;
    }
    let params_open = after_recv.find('(')?;
    let params_close = find_matching_paren(after_recv, params_open)?;
    let params_inner = &after_recv[params_open + 1..params_close];
    let (param_count, variadic) = count_go_params(params_inner);
    let ret = after_recv[params_close + 1..].trim();
    if ret.starts_with('(') && find_matching_paren(ret, 0).is_none() {
        return None;
    }
    let (result_count, result_types) = parse_go_result_types(ret);
    Some(GoMethodSig {
        param_count,
        variadic,
        result_count,
        result_types,
    })
}

fn canonical_go_builtin(name: &str) -> Option<&'static str> {
    match name {
        "bool" => Some("bool"),
        "string" => Some("string"),
        "error" => Some("error"),
        "int" => Some("int"),
        "int8" => Some("int8"),
        "int16" => Some("int16"),
        "int32" | "rune" => Some("int32"),
        "int64" => Some("int64"),
        "uint" => Some("uint"),
        "uint8" | "byte" => Some("uint8"),
        "uint16" => Some("uint16"),
        "uint32" => Some("uint32"),
        "uint64" => Some("uint64"),
        "uintptr" => Some("uintptr"),
        "float32" => Some("float32"),
        "float64" => Some("float64"),
        "complex64" => Some("complex64"),
        "complex128" => Some("complex128"),
        _ => None,
    }
}

fn is_defined_nominal_go_type(sig: &str, name: &str) -> bool {
    let first = sig.lines().next().unwrap_or("").trim();
    let Some(after) = first
        .strip_prefix("type ")
        .and_then(|s| s.strip_prefix(name))
    else {
        return false;
    };
    if after
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return false;
    }
    let rest = after.trim_start();
    if rest.is_empty() || rest.starts_with('=') {
        return false;
    }
    let before_brace = rest.split('{').next().unwrap_or(rest);
    !before_brace.contains(" = ")
}

/// Sound Go interface-method signature compatibility check: returns `false` only when BOTH
/// signatures parse cleanly and either their `(param_count, variadic, result_count)` differ or
/// a return slot holds provably distinct unshadowed builtins or local non-alias defined types
/// in the same defining Go package. Fails closed (`true`) on aliases, `any`, and complex syntax.
fn go_sigs_compatible(
    iface_sig: &str,
    iface_pkg_prefix: &str,
    impl_sig: &str,
    impl_pkg_prefix: &str,
    type_cache: &BTreeMap<String, Option<bool>>,
) -> bool {
    let (Some(a), Some(b)) = (go_method_sig_info(iface_sig), go_method_sig_info(impl_sig)) else {
        return true;
    };
    if (a.param_count, a.variadic, a.result_count) != (b.param_count, b.variadic, b.result_count) {
        return false;
    }
    for (ra, rb) in a.result_types.iter().zip(b.result_types.iter()) {
        let (Some((wa, na)), Some((wb, nb))) = (ra, rb) else {
            continue;
        };
        let ka = if iface_pkg_prefix.is_empty() {
            String::new()
        } else {
            format!("{iface_pkg_prefix}{na}#")
        };
        let kb = if impl_pkg_prefix.is_empty() {
            String::new()
        } else {
            format!("{impl_pkg_prefix}{nb}#")
        };
        let st_a = type_cache.get(&ka).copied().flatten();
        let st_b = type_cache.get(&kb).copied().flatten();
        if let (Some(ca), Some(cb)) = (canonical_go_builtin(na), canonical_go_builtin(nb)) {
            if st_a.is_none() && st_b.is_none() && (wa != wb || ca != cb) {
                return false;
            }
        }
        if !iface_pkg_prefix.is_empty()
            && iface_pkg_prefix == impl_pkg_prefix
            && st_a == Some(true)
            && st_b == Some(true)
            && (wa != wb || na != nb)
        {
            return false;
        }
    }
    true
}

fn split_type_and_member_tail(sym: &str) -> Option<(String, String)> {
    let parsed = parse_scip_symbol(sym)?;
    let desc = parsed.descriptor;
    let mut in_bt = false;
    let mut last_hash = None;
    let mut chars = desc.char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        if in_bt {
            if c == '`' {
                if chars.peek().is_some_and(|(_, next)| *next == '`') {
                    chars.next();
                } else {
                    in_bt = false;
                }
            }
        } else if c == '`' {
            in_bt = true;
        } else if c == '#' {
            last_hash = Some(idx);
        }
    }
    let hash_idx = last_hash?;
    let tail = &desc[hash_idx + 1..];
    if tail.is_empty() {
        return None;
    }
    let enc_type_sym = format!(
        "scip:{} {} {} {} {}#",
        parsed.scheme,
        parsed.manager,
        parsed.package_name,
        parsed.version,
        &desc[..hash_idx]
    );
    Some((enc_type_sym, tail.to_string()))
}

fn matches_ts_obj_lit_key(sym: &str, prop_name: &str) -> bool {
    let Some(parsed) = parse_scip_symbol(sym) else {
        return false;
    };
    if parsed.scheme != "scip-typescript" || !parsed.descriptor.ends_with(':') {
        return false;
    }
    let Some(stripped) = sym.strip_suffix(':') else {
        return false;
    };
    let tail = crate::model::scip_descriptor_tail(stripped);
    let Some(seg) = tail.rsplit(['#', '.', ')']).next() else {
        return false;
    };
    let clean = seg.trim_matches('`');
    clean
        .strip_prefix(prop_name)
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn is_ts_same_file_overload(sym: &str, exact: &[(String, Edge)]) -> bool {
    if exact.len() < 2 || !parse_scip_symbol(sym).is_some_and(|p| p.scheme == "scip-typescript") {
        return false;
    }
    let (first_bid, first_file) = (&exact[0].0, &exact[0].1.dst);
    exact
        .iter()
        .all(|(b, e)| b == first_bid && &e.dst == first_file)
}

fn collect_promoted_methods(
    root: &str,
    direct: &BTreeMap<String, BTreeMap<String, (String, String)>>,
    fwd: Option<&BTreeMap<String, Vec<String>>>,
) -> BTreeMap<String, (String, String)> {
    let mut out = BTreeMap::new();
    let mut visited = BTreeSet::from([root.to_string()]);
    let mut stack = vec![root.to_string()];
    for _ in 0..8 {
        if stack.is_empty() {
            break;
        }
        let mut next = Vec::new();
        for cur in stack {
            if let Some(ms) = direct.get(&cur) {
                for (mn, val) in ms {
                    out.entry(mn.clone()).or_insert_with(|| val.clone());
                }
            }
            if let Some(children) = fwd.and_then(|m| m.get(&cur)) {
                for c in children {
                    if visited.insert(c.clone()) {
                        next.push(c.clone());
                    }
                }
            }
        }
        stack = next;
    }
    out
}

impl<'a> Investigation<'a> {
    /// Requires a verified `AuthorizedScope` (compile-time Invariant B5).
    pub fn open(
        store: &'a dyn Store,
        name: &str,
        limit: usize,
        scope: &AuthorizedScope,
    ) -> Result<Self> {
        let (view, names) = stored_view(store, name)?;
        let scope = scope.resolve(&names);
        let names = names.visible_to(&scope);
        let raw_targets = view
            .get("targets")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let (denied_nodes, denied_repos) = denied_from_targets(&raw_targets, &scope);
        let mut kept = Vec::new();
        let mut rows = BTreeMap::new();
        for r in raw_targets {
            let repo_name = r.get("repo").and_then(Value::as_str).unwrap_or("");
            if scope.is_unrestricted() || is_evidence_row(&r) || scope.allows_repo(repo_name) {
                if let Some(bid) = r.get("batch").and_then(Value::as_str) {
                    rows.insert(bid.to_string(), r.clone());
                }
                kept.push(r);
            }
        }
        let mut repos: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        let mut batches = Vec::new();
        let mut scip_batches = Vec::new();
        let mut owners: BTreeMap<String, Option<String>> = BTreeMap::new();
        let mut gaps = BTreeSet::new();

        for r in &kept {
            let bid_opt = r.get("batch").and_then(Value::as_str);
            if let Some(bid) = bid_opt {
                batches.push(bid.to_string());
            }
            let mut row_had_gap = false;
            for gap in visible_gaps(r, &scope, &denied_nodes, &denied_repos) {
                row_had_gap = true;
                gaps.insert(gap);
            }
            if is_evidence_row(r) {
                continue;
            }
            let rname = r.get("repo").and_then(Value::as_str).unwrap_or("");
            repos.entry(repo_id(rname)?).or_default().push(r.clone());
            if let Some(commit) = r.get("commit").and_then(Value::as_str) {
                owners.insert(rname.to_string(), Some(commit.to_string()));
            } else {
                owners.entry(rname.to_string()).or_insert(None);
            }
            let status = r.get("status").and_then(Value::as_str);
            if status == Some("indexed") {
                if let Some(bid) = bid_opt {
                    scip_batches.push(bid.to_string());
                }
            } else if !row_had_gap && !is_text_row(r) {
                let target_name = r.get("target").and_then(Value::as_str).unwrap_or("unknown");
                let status_str = status.unwrap_or("missing");
                gaps.insert(Gap::new(
                    "UNINDEXED",
                    format!("{rname}:{target_name}"),
                    format!("target status is {status_str}"),
                ));
            }
        }
        Ok(Self {
            store,
            name: name.to_string(),
            limit,
            scope,
            names,
            truncated: false,
            gaps,
            definitions: BTreeMap::new(),
            rows,
            repos,
            batches,
            scip_batches,
            denied_nodes,
            denied_repos,
            max_scan: (limit.saturating_mul(10)).max(1000),
            deployment_versions: BTreeMap::new(),
            batch_pkg_versions: BTreeMap::new(),
            embed_cache: None,
            embed_rev_cache: None,
            embed_sym_cache: None,
            non_alias_type_cache: BTreeMap::new(),
            skipped_files_cache: None,
            outside: BTreeMap::new(),
            owners,
            kept_rows: kept,
            historical_cache: BTreeMap::new(),
            upgrade_consumers: BTreeMap::new(),
            checked_pins: BTreeSet::new(),
        })
    }

    pub fn take(
        &mut self,
        nodes: &[String],
        reverse: bool,
        kinds: Option<&[&str]>,
        bids: Option<&[String]>,
        count: Option<usize>,
    ) -> Result<Vec<(String, Edge)>> {
        if nodes.is_empty() {
            return Ok(Vec::new());
        }
        let n = count.unwrap_or(self.max_scan);
        let mut sorted_nodes = nodes.to_vec();
        sorted_nodes.sort();
        let target_batches = bids.unwrap_or(&self.batches);
        const MAX_FETCH: usize = 1_000_000;
        let mut fetch = (n.saturating_add(1)).min(MAX_FETCH);
        loop {
            let raw = self
                .store
                .lookup(target_batches, &sorted_nodes, reverse, kinds, fetch)?;
            let exhausted = raw.len() < fetch;
            let mut allowed: Vec<(String, Edge)> = raw
                .into_iter()
                .filter(|(_, e)| edge_allowed(e, &self.scope, &self.denied_nodes))
                .collect();
            if allowed.len() > n {
                self.truncated = true;
                allowed.truncate(n);
                return Ok(allowed);
            }
            if exhausted || fetch >= MAX_FETCH {
                if !exhausted {
                    self.truncated = true;
                }
                return Ok(allowed);
            }
            fetch = fetch.saturating_mul(4).min(MAX_FETCH);
        }
    }

    /// Every reference to `symbol`, in any version. Adds a gap for each use that may exist but
    /// that the indexes can't prove.
    pub fn take_symbol_refs(
        &mut self,
        symbol: &str,
        count: Option<usize>,
    ) -> Result<Vec<(String, Edge)>> {
        self.compiled_package_gaps(&BTreeSet::from([symbol.to_string()]))?;
        self.skipped_file_gaps(symbol)?;
        self.linked_symbol_refs(symbol, count)
    }

    /// Checks that are too slow for every symbol of a deep answer, so they run only for the symbols
    /// that the caller asked about.
    pub(crate) fn asked_symbol_gaps(&mut self, symbol: &str) -> Result<()> {
        self.ts_structural_gaps(symbol)?;
        let (implementers, interfaces) = self.related_implements(symbol)?;
        let linked = implementers.iter().chain(&interfaces);
        self.missing_impl_gaps(symbol, &linked.map(|s| symbol_join_key(s)).collect())
    }

    fn linked_symbol_refs(
        &mut self,
        symbol: &str,
        count: Option<usize>,
    ) -> Result<Vec<(String, Edge)>> {
        let batches = self.scip_batches.clone();
        self.take(
            &[symbol.to_string()],
            true,
            Some(&["references"]),
            Some(&batches),
            count,
        )
    }

    pub fn resolve(&mut self, symbols: &BTreeSet<String>) -> Result<()> {
        let unseen: Vec<String> = symbols
            .iter()
            .filter(|s| !self.definitions.contains_key(*s))
            .cloned()
            .collect();
        if unseen.is_empty() {
            return Ok(());
        }
        // Check ALL matching definitions; never hide a duplicate behind LIMIT.
        let scip = self.scip_batches.clone();
        let found = self.store.lookup(
            &scip,
            &unseen,
            false,
            Some(&["defined_in"]),
            self.max_scan + 1,
        )?;
        if found.len() > self.max_scan {
            self.truncated = true;
            self.gaps.insert(Gap::new(
                "DEFINITION_BUDGET",
                self.name.clone(),
                "narrow the query",
            ));
            for sym in unseen {
                self.definitions.insert(sym, None);
            }
            return Ok(());
        }
        type DefKey = (String, String, String);
        let mut choices: BTreeMap<String, BTreeMap<DefKey, (String, Edge)>> = BTreeMap::new();
        for (bid, e) in found {
            let range_key = e
                .proof
                .get("range")
                .map(|v| v.to_string())
                .unwrap_or_default();
            choices
                .entry(symbol_join_key(&e.src))
                .or_default()
                .insert((bid.clone(), e.dst.clone(), range_key), (bid, e));
        }
        for sym in unseen {
            let key = symbol_join_key(&sym);
            let candidates = choices.get(&key);
            let count = candidates.map_or(0, BTreeMap::len);
            if count == 1 {
                if let Some(val) = candidates.and_then(|m| m.values().next()).cloned() {
                    self.definitions.insert(sym, Some(val));
                    continue;
                }
            }
            if count > 1 {
                let exact: Vec<(String, Edge)> = candidates
                    .into_iter()
                    .flat_map(BTreeMap::values)
                    .filter(|(_, e)| e.src == sym)
                    .cloned()
                    .collect();
                if exact.len() == 1 {
                    self.definitions.insert(sym, Some(exact[0].clone()));
                    continue;
                }
                let is_go_init = parse_scip_symbol(&sym)
                    .is_some_and(|p| p.manager == "gomod" && p.descriptor.ends_with("/init()."));
                if is_go_init && !exact.is_empty() {
                    let first_bid = &exact[0].0;
                    if exact.iter().all(|(b, _)| b == first_bid) {
                        self.definitions.insert(sym, Some(exact[0].clone()));
                        continue;
                    }
                }
                if is_ts_same_file_overload(&sym, &exact) {
                    self.definitions.insert(sym, Some(exact[0].clone()));
                    continue;
                }
            }
            let code = if count == 0 {
                "UNINDEXED_SYMBOL"
            } else {
                "AMBIGUOUS_DEFINITION"
            };
            self.gaps.insert(Gap::new(
                code,
                sym.clone(),
                format!("{count} definitions in selected targets"),
            ));
            self.definitions.insert(sym, None);
        }
        Ok(())
    }

    pub(crate) fn resolve_historical_targets(
        &mut self,
        provider_repo: &str,
        pinned_sha: &str,
    ) -> Result<Vec<Value>> {
        if !self.scope.allows_repo(provider_repo) {
            return Ok(Vec::new());
        }
        let key = (provider_repo.to_string(), pinned_sha.to_string());
        if let Some(cached) = self.historical_cache.get(&key) {
            return Ok(cached.clone());
        }
        let found = self
            .store
            .find_indexed_targets_for_commit(provider_repo, pinned_sha)?;
        self.historical_cache.insert(key, found.clone());
        Ok(found)
    }

    fn symbol_defined_in_batches(&self, batches: &[String], sym: &str) -> Result<bool> {
        if batches.is_empty() {
            return Ok(false);
        }
        let found =
            self.store
                .lookup(batches, &[sym.to_string()], false, Some(&["defined_in"]), 8)?;
        Ok(found
            .into_iter()
            .any(|(_, e)| edge_allowed(&e, &self.scope, &self.denied_nodes)))
    }

    pub(crate) fn find_pin_key_for_provider(
        src_row: &Value,
        prov_repo: &str,
    ) -> Option<(String, String)> {
        let pins = src_row.get("pins")?.as_object()?;
        if let Some(v) = pins.get(prov_repo).and_then(Value::as_str) {
            let redirected = matches!(
                crate::model::parse_pin_spec(prov_repo, v),
                Ok(crate::model::PinSpec::ExactCommit { ref repo, .. }) if repo != prov_repo
            );
            if !redirected {
                return Some((prov_repo.to_string(), v.to_string()));
            }
        }
        for (k, v) in pins {
            let Some(raw) = v.as_str() else { continue };
            if let Ok(crate::model::PinSpec::ExactCommit { repo, .. }) =
                crate::model::parse_pin_spec(k, raw)
            {
                if repo == prov_repo {
                    return Some((k.clone(), raw.to_string()));
                }
            }
        }
        None
    }

    /// The pin that says which commit of `provider` the code in `source` uses. A target always uses
    /// its own code. Another target of the same repo may be a module that is used by release.
    fn pin_between(source: &Value, provider: &Value) -> Option<(String, String)> {
        let repo = provider.get("repo").and_then(Value::as_str)?;
        let same_target =
            source["repo"] == provider["repo"] && source["target"] == provider["target"];
        if same_target {
            return None;
        }
        Self::find_pin_key_for_provider(source, repo)
    }

    pub(crate) fn check_pin_binding(
        &mut self,
        src_repo: &str,
        prov_key: &str,
        raw_val: Option<&str>,
    ) -> Result<PinBindingStatus> {
        if src_repo == prov_key && raw_val.is_none() {
            return Ok(PinBindingStatus::Immediate);
        }
        if !self.scope.allows_repo(prov_key) {
            self.gaps.insert(Gap::new(
                "UNVERIFIED_BINDING",
                src_repo,
                "external dependency outside caller grant scope",
            ));
            return Ok(PinBindingStatus::Unverified { unauthorized: true });
        }
        let Some(raw) = raw_val else {
            let view_commit = self
                .owners
                .get(prov_key)
                .and_then(Option::as_deref)
                .unwrap_or("");
            self.gaps.insert(Gap::new(
                "UNVERIFIED_BINDING",
                src_repo,
                format!("no matching build pin for {prov_key}@{view_commit}"),
            ));
            return Ok(PinBindingStatus::Unverified {
                unauthorized: false,
            });
        };
        let spec = match crate::model::parse_pin_spec(prov_key, raw) {
            Ok(s) => s,
            Err(_) => {
                self.gaps.insert(Gap::new(
                    "UNVERIFIED_BINDING",
                    src_repo,
                    format!("invalid build pin spec for {prov_key}: {raw}"),
                ));
                return Ok(PinBindingStatus::Unverified {
                    unauthorized: false,
                });
            }
        };
        match spec {
            crate::model::PinSpec::Immediate { .. } => Ok(PinBindingStatus::Immediate),
            crate::model::PinSpec::UnpinnedRange { expr } => {
                self.gaps.insert(Gap::new(
                    "UNPINNED_RANGE",
                    src_repo,
                    format!("unpinned version range for {prov_key}: {expr}"),
                ));
                Ok(PinBindingStatus::Unverified {
                    unauthorized: false,
                })
            }
            crate::model::PinSpec::ExactCommit {
                repo: eff_prov,
                sha,
            } => {
                if !self.scope.allows_repo(&eff_prov) {
                    self.gaps.insert(Gap::new(
                        "UNVERIFIED_BINDING",
                        src_repo,
                        "external dependency outside caller grant scope",
                    ));
                    return Ok(PinBindingStatus::Unverified { unauthorized: true });
                }
                if self.owners.get(&eff_prov).and_then(Option::as_deref) == Some(sha.as_str()) {
                    return Ok(PinBindingStatus::Immediate);
                }
                let hist = self.resolve_historical_targets(&eff_prov, &sha)?;
                if !hist.is_empty() {
                    let historical_batches: Vec<String> = hist
                        .into_iter()
                        .filter_map(|t| t.get("batch").and_then(Value::as_str).map(String::from))
                        .collect();
                    return Ok(PinBindingStatus::VerifiedAtPinnedCommit {
                        eff_prov,
                        pinned_sha: sha,
                        historical_batches,
                    });
                }
                self.gaps.insert(Gap::new(
                    "PIN_MISMATCH",
                    src_repo,
                    format!("requires {eff_prov}@{sha}"),
                ));
                Ok(PinBindingStatus::Unverified {
                    unauthorized: false,
                })
            }
        }
    }

    /// Check pins on targets that either consume a repo in `reached_repos` or belong to a repo
    /// in `reached_repos` (Decision A2 #1 + B5/C-2 reachability-scoped pin verification).
    pub fn check_pins_reaching(&mut self, reached_repos: &BTreeSet<String>) -> Result<()> {
        if reached_repos.is_empty() {
            return Ok(());
        }
        let mut to_check: Vec<(String, String, String)> = Vec::new();
        for r in &self.kept_rows {
            let src_repo = r.get("repo").and_then(Value::as_str).unwrap_or("");
            if is_evidence_row(r) || src_repo.is_empty() {
                continue;
            }
            let Some(pins) = r.get("pins").and_then(Value::as_object) else {
                continue;
            };
            for (prov_key, sha_val) in pins {
                let raw = sha_val.as_str().unwrap_or("");
                let parsed_spec = crate::model::parse_pin_spec(prov_key, raw);
                let eff_prov = match &parsed_spec {
                    Ok(crate::model::PinSpec::ExactCommit { repo, .. }) => repo.as_str(),
                    _ => prov_key.as_str(),
                };
                if !reached_repos.contains(eff_prov) && !reached_repos.contains(src_repo) {
                    continue;
                }
                if !self.checked_pins.insert((
                    src_repo.to_string(),
                    prov_key.clone(),
                    raw.to_string(),
                )) {
                    continue;
                }
                to_check.push((src_repo.to_string(), prov_key.clone(), raw.to_string()));
            }
        }
        for (src_repo, prov_key, raw) in to_check {
            let _ = self.check_pin_binding(&src_repo, &prov_key, Some(&raw))?;
        }
        Ok(())
    }

    fn valid(&mut self, bid: &str, e: &Edge) -> Result<bool> {
        if e.kind == "defined_in" {
            return Ok(self.definitions.get(&e.src).is_some_and(Option::is_some));
        }
        if e.kind == "runs" {
            if !self.deployment_versions.contains_key(&e.src) {
                let runtime: Vec<String> = self
                    .rows
                    .iter()
                    .filter(|(_, t)| t.get("repo").and_then(Value::as_str) == Some("@runtime"))
                    .map(|(k, _)| k.clone())
                    .collect();
                let incoming = self.take(
                    std::slice::from_ref(&e.src),
                    true,
                    Some(&["implemented_by", "observed_rpc", "observed_event"]),
                    Some(&runtime),
                    None,
                )?;
                let outgoing = self.take(
                    std::slice::from_ref(&e.src),
                    false,
                    Some(&["observed_rpc", "observed_event"]),
                    Some(&runtime),
                    None,
                )?;
                let mut versions = BTreeSet::new();
                for (_, x) in incoming {
                    if edge_allowed(&x, &self.scope, &self.denied_nodes) {
                        if let Some(v) = x.proof.get("provider_version").and_then(Value::as_str) {
                            versions.insert(v.to_string());
                        }
                    }
                }
                for (_, x) in outgoing {
                    if edge_allowed(&x, &self.scope, &self.denied_nodes) {
                        if let Some(v) = x.proof.get("consumer_version").and_then(Value::as_str) {
                            versions.insert(v.to_string());
                        }
                    }
                }
                self.deployment_versions.insert(e.src.clone(), versions);
            }
            let cur_ver = e.proof.get("version").and_then(Value::as_str).unwrap_or("");
            if self.deployment_versions[&e.src]
                .iter()
                .any(|v| v != cur_ver)
            {
                self.gaps.insert(Gap::new(
                    "DEPLOYMENT_MISMATCH",
                    e.src.clone(),
                    "separate observed versions before joining build evidence",
                ));
                return Ok(false);
            }
        }
        if e.kind == "implements" {
            if let Some((owner_bid, _)) = self.lookup_def_owner(&e.dst)? {
                let (src_repo, prov_repo, prov_commit, pin_entry) = {
                    let source = &self.rows[bid];
                    let provider = &self.rows[&owner_bid];
                    let sr = source
                        .get("repo")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let pr = provider
                        .get("repo")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let pc = provider
                        .get("commit")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let pe = Self::pin_between(source, provider);
                    (sr, pr, pc, pe)
                };
                if src_repo != prov_repo || pin_entry.is_some() {
                    let (pk, pv) = match pin_entry.as_ref() {
                        Some((k, v)) => (k.as_str(), Some(v.as_str())),
                        None => (prov_repo.as_str(), None),
                    };
                    match self.check_pin_binding(&src_repo, pk, pv)? {
                        PinBindingStatus::Immediate => {}
                        PinBindingStatus::VerifiedAtPinnedCommit {
                            eff_prov,
                            pinned_sha,
                            historical_batches,
                        } => {
                            if self.symbol_defined_in_batches(&historical_batches, &e.dst)? {
                                self.upgrade_consumers
                                    .insert((src_repo, eff_prov), pinned_sha);
                            } else {
                                self.gaps.insert(Gap::new(
                                    "UNVERIFIED_BINDING",
                                    src_repo,
                                    format!(
                                        "symbol absent at pinned commit {eff_prov}@{pinned_sha}"
                                    ),
                                ));
                                return Ok(false);
                            }
                        }
                        PinBindingStatus::Unverified { unauthorized } => {
                            if !unauthorized {
                                self.gaps.insert(Gap::new(
                                    "UNVERIFIED_BINDING",
                                    src_repo,
                                    format!("no matching build pin for {prov_repo}@{prov_commit}"),
                                ));
                            }
                            return Ok(false);
                        }
                    }
                }
            }
            return Ok(true);
        }
        if e.kind != "references" {
            return Ok(true);
        }
        let Some(Some((owner_bid, def_edge))) = self.definitions.get(&e.dst).cloned() else {
            return Ok(false);
        };
        let (src_repo, prov_repo, prov_commit, pin_entry) = {
            let source = &self.rows[bid];
            let provider = &self.rows[&owner_bid];
            let sr = source
                .get("repo")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let pr = provider
                .get("repo")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let pc = provider
                .get("commit")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let pe = Self::pin_between(source, provider);
            (sr, pr, pc, pe)
        };
        if let (Some(ref_parsed), Some(def_parsed), Some(pkg_key)) = (
            parse_scip_symbol(&e.dst),
            parse_scip_symbol(&def_edge.src),
            symbol_package_key(&e.dst),
        ) {
            if symbol_package_key(&def_edge.src).as_ref() == Some(&pkg_key) {
                if !self.batch_pkg_versions.contains_key(bid) {
                    let vers = self.store.batch_package_versions(bid)?;
                    self.batch_pkg_versions.insert(bid.to_string(), vers);
                }
                if let Some(versions) = self
                    .batch_pkg_versions
                    .get(bid)
                    .and_then(|m| m.get(&pkg_key))
                {
                    if versions.len() > 1 {
                        if versions.contains(def_parsed.version) {
                            if ref_parsed.version != def_parsed.version {
                                return Ok(false);
                            }
                        } else {
                            self.gaps.insert(Gap::new(
                                "AMBIGUOUS_VERSION",
                                src_repo,
                                "multiple versions of referenced package in consumer; version string does not disambiguate",
                            ));
                            return Ok(false);
                        }
                    }
                }
            }
        }
        if src_repo != prov_repo || pin_entry.is_some() {
            let (pk, pv) = match pin_entry.as_ref() {
                Some((k, v)) => (k.as_str(), Some(v.as_str())),
                None => (prov_repo.as_str(), None),
            };
            match self.check_pin_binding(&src_repo, pk, pv)? {
                PinBindingStatus::Immediate => {}
                PinBindingStatus::VerifiedAtPinnedCommit {
                    eff_prov,
                    pinned_sha,
                    historical_batches,
                } => {
                    if self.symbol_defined_in_batches(&historical_batches, &def_edge.src)? {
                        self.upgrade_consumers
                            .insert((src_repo, eff_prov), pinned_sha);
                    } else {
                        self.gaps.insert(Gap::new(
                            "UNVERIFIED_BINDING",
                            src_repo,
                            format!("symbol absent at pinned commit {eff_prov}@{pinned_sha}"),
                        ));
                        return Ok(false);
                    }
                }
                PinBindingStatus::Unverified { unauthorized } => {
                    if !unauthorized {
                        self.gaps.insert(Gap::new(
                            "UNVERIFIED_BINDING",
                            src_repo,
                            format!("no matching build pin for {prov_repo}@{prov_commit}"),
                        ));
                    }
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Resolve a single symbol's defining `(batch_id, Edge)` silently (without emitting
    /// `UNINDEXED_SYMBOL` for unindexed external stdlib/third-party interfaces).
    pub fn lookup_def_owner(&mut self, sym: &str) -> Result<Option<(String, Edge)>> {
        if let Some(cached) = self.definitions.get(sym) {
            return Ok(cached.clone());
        }
        let found = self.store.lookup(
            &self.scip_batches,
            &[sym.to_string()],
            false,
            Some(&["defined_in"]),
            8,
        )?;
        let allowed: Vec<(String, Edge)> = found
            .into_iter()
            .filter(|(_, e)| edge_allowed(e, &self.scope, &self.denied_nodes))
            .collect();
        if allowed.len() == 1 {
            return Ok(allowed.into_iter().next());
        }
        let exact: Vec<(String, Edge)> =
            allowed.into_iter().filter(|(_, e)| e.src == sym).collect();
        if exact.len() == 1 {
            return Ok(exact.into_iter().next());
        }
        if is_ts_same_file_overload(sym, &exact) {
            return Ok(Some(exact[0].clone()));
        }
        Ok(None)
    }

    /// Return `(implementers, implemented_interfaces)` reachable transitively from `sym`
    /// via validated, scope-filtered `implements` edges (matched by versionless join key).
    /// For non-type symbols, sibling implementations are included ONLY across `is_reference: true`
    /// edges (`scip-typescript` convention), preserving `scip-go`'s `is_reference: false` isolation.
    pub fn related_implements(&mut self, sym: &str) -> Result<(Vec<String>, Vec<String>)> {
        let root_key = symbol_join_key(sym);
        let bfs = |work: &mut Self,
                   seeds: Vec<String>,
                   reverse: bool,
                   require_is_ref: bool,
                   skip_keys: &BTreeSet<String>|
         -> Result<Vec<String>> {
            let mut visited_keys = skip_keys.clone();
            for s in &seeds {
                visited_keys.insert(symbol_join_key(s));
            }
            let mut frontier = seeds;
            let mut out = BTreeMap::new();
            const MAX_HOPS: usize = 8;
            for _ in 0..MAX_HOPS {
                if frontier.is_empty() {
                    break;
                }
                let raw = work.take(&frontier, reverse, Some(&["implements"]), None, None)?;
                let valid = work.checked(raw)?;
                let mut next = Vec::new();
                for (_, e) in valid {
                    if require_is_ref
                        && e.proof.get("is_reference").and_then(Value::as_bool) != Some(true)
                    {
                        continue;
                    }
                    let cand = if reverse { e.src } else { e.dst };
                    let key = symbol_join_key(&cand);
                    if visited_keys.insert(key.clone()) {
                        out.insert(key, cand.clone());
                        next.push(cand);
                    }
                }
                frontier = next;
            }
            Ok(out.into_values().collect())
        };
        let empty_skip = BTreeSet::new();
        let root_skip = BTreeSet::from([root_key.clone()]);
        let mut impl_map: BTreeMap<String, String> =
            bfs(self, vec![sym.to_string()], true, false, &empty_skip)?
                .into_iter()
                .map(|s| (symbol_join_key(&s), s))
                .collect();
        let mut iface_map: BTreeMap<String, String> =
            bfs(self, vec![sym.to_string()], false, false, &empty_skip)?
                .into_iter()
                .map(|s| (symbol_join_key(&s), s))
                .collect();

        let parsed = parse_scip_symbol(sym);
        let is_type =
            parsed.as_ref().is_some_and(|p| p.descriptor.ends_with('#')) || sym.ends_with('#');
        if !is_type {
            let is_ref_roots = bfs(self, vec![sym.to_string()], false, true, &empty_skip)?;
            if !is_ref_roots.is_empty() {
                for sib in bfs(self, is_ref_roots, true, true, &root_skip)? {
                    let sk = symbol_join_key(&sib);
                    if sk != root_key && !iface_map.contains_key(&sk) {
                        impl_map.entry(sk).or_insert(sib);
                    }
                }
            }
            if parsed
                .as_ref()
                .is_some_and(|p| p.scheme == "scip-typescript")
            {
                if let Some((enc_type_sym, member_tail)) = split_type_and_member_tail(sym) {
                    if member_tail.ends_with('.')
                        && !member_tail.ends_with(')')
                        && !member_tail.contains(':')
                    {
                        let enc_jk = symbol_join_key(&enc_type_sym);
                        let enc_skip = BTreeSet::from([enc_jk.clone()]);
                        let super_types =
                            bfs(self, vec![enc_type_sym.clone()], false, true, &empty_skip)?;
                        let mut sub_map: BTreeMap<String, String> =
                            bfs(self, vec![enc_type_sym], true, true, &enc_skip)?
                                .into_iter()
                                .map(|s| (symbol_join_key(&s), s))
                                .collect();
                        if !super_types.is_empty() {
                            for st in bfs(self, super_types.clone(), true, true, &enc_skip)? {
                                let k = symbol_join_key(&st);
                                if k != enc_jk {
                                    sub_map.entry(k).or_insert(st);
                                }
                            }
                        }
                        let mut role_by_cand: BTreeMap<String, bool> = BTreeMap::new();
                        for rt in super_types {
                            let rk = symbol_join_key(&rt);
                            if rk != enc_jk {
                                role_by_cand.insert(format!("{rt}{member_tail}"), true);
                            }
                        }
                        for rt in sub_map.into_values() {
                            let rk = symbol_join_key(&rt);
                            if rk != enc_jk {
                                role_by_cand
                                    .entry(format!("{rt}{member_tail}"))
                                    .or_insert(false);
                            }
                        }
                        if !role_by_cand.is_empty() {
                            let cand_syms: Vec<String> = role_by_cand.keys().cloned().collect();
                            let cap = cand_syms.len().saturating_mul(4).max(64);
                            let found = self.store.lookup(
                                &self.scip_batches,
                                &cand_syms,
                                false,
                                Some(&["defined_in"]),
                                cap,
                            )?;
                            for (_, e) in found {
                                if !edge_allowed(&e, &self.scope, &self.denied_nodes) {
                                    continue;
                                }
                                let mk = symbol_join_key(&e.src);
                                if mk == root_key {
                                    continue;
                                }
                                let is_super = role_by_cand
                                    .get(&e.src)
                                    .copied()
                                    .or_else(|| {
                                        role_by_cand.iter().find_map(|(c, v)| {
                                            (symbol_join_key(c) == mk).then_some(*v)
                                        })
                                    })
                                    .unwrap_or(false);
                                if is_super {
                                    iface_map.entry(mk).or_insert(e.src);
                                } else if !iface_map.contains_key(&mk) {
                                    impl_map.entry(mk).or_insert(e.src);
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok((
            impl_map.into_values().collect(),
            iface_map.into_values().collect(),
        ))
    }

    fn ensure_embed_caches(&mut self) -> Result<()> {
        if self.embed_cache.is_some() {
            return Ok(());
        }
        let rows = self.store.symbol_meta_with_embeds(&self.scip_batches)?;
        let mut fwd: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut rev: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut syms: BTreeMap<String, String> = BTreeMap::new();
        for (_, m) in rows {
            syms.entry(m.join_key.clone()).or_insert(m.symbol);
            let e = fwd.entry(m.join_key.clone()).or_default();
            for target in m.embedded_types {
                if !e.contains(&target) {
                    e.push(target.clone());
                }
                let r = rev.entry(target).or_default();
                if !r.contains(&m.join_key) {
                    r.push(m.join_key.clone());
                }
            }
        }
        self.embed_cache = Some(fwd);
        self.embed_rev_cache = Some(rev);
        self.embed_sym_cache = Some(syms);
        Ok(())
    }

    fn transitive_embed_closure(&mut self, root_key: &str) -> Result<Vec<String>> {
        self.ensure_embed_caches()?;
        let fwd = self.embed_cache.as_ref();
        let mut visited = BTreeSet::from([root_key.to_string()]);
        let mut frontier = vec![root_key.to_string()];
        for _ in 0..8 {
            if frontier.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for k in frontier {
                if let Some(children) = fwd.and_then(|m| m.get(&k)) {
                    for c in children {
                        if visited.insert(c.clone()) {
                            next.push(c.clone());
                        }
                    }
                }
            }
            frontier = next;
        }
        Ok(visited.into_iter().collect())
    }

    fn reverse_embed_closure(&mut self, roots: &[String]) -> Result<BTreeSet<String>> {
        self.ensure_embed_caches()?;
        let rev = self.embed_rev_cache.as_ref();
        let mut visited: BTreeSet<String> = roots.iter().cloned().collect();
        let mut frontier: Vec<String> = roots.to_vec();
        for _ in 0..8 {
            if frontier.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for k in frontier {
                if let Some(parents) = rev.and_then(|m| m.get(&k)) {
                    for p in parents {
                        if visited.insert(p.clone()) {
                            next.push(p.clone());
                        }
                    }
                }
            }
            frontier = next;
        }
        Ok(visited)
    }

    /// Detect Go interface/type method-set matches missing an explicit SCIP `implements` link
    /// (PR 4 `MISSING_IMPLEMENTATION_LINK`). Evaluates only within `self.scip_batches` (B5-safe),
    /// resolves Go embeds transitively, and enforces Go package visibility for unexported methods.
    pub fn missing_impl_gaps(&mut self, sym: &str, linked_keys: &BTreeSet<String>) -> Result<()> {
        if !sym.starts_with("scip:") || self.scip_batches.is_empty() {
            return Ok(());
        }
        let sym_key = symbol_join_key(sym);
        let meta_rows = self
            .store
            .symbol_meta_by_join_keys(&self.scip_batches, std::slice::from_ref(&sym_key))?;
        let Some((_, meta)) = meta_rows.into_iter().next() else {
            return Ok(());
        };
        let (is_iface_side, type_key, queried_method) = match meta.kind {
            21 => (true, meta.join_key.clone(), None),
            67 if !meta.enclosing_type.is_empty() && !meta.method_name.is_empty() => (
                true,
                meta.enclosing_type.clone(),
                Some(meta.method_name.clone()),
            ),
            49 | 7 => (false, meta.join_key.clone(), None),
            26 if !meta.enclosing_type.is_empty() && !meta.method_name.is_empty() => (
                false,
                meta.enclosing_type.clone(),
                Some(meta.method_name.clone()),
            ),
            _ => return Ok(()),
        };

        let type_closure = self.transitive_embed_closure(&type_key)?;
        let own_method_rows = self
            .store
            .symbol_meta_by_enclosing(&self.scip_batches, &type_closure)?;
        // Also collect linked symbol keys at the type level if querying a method.
        let mut all_linked = linked_keys.clone();
        if queried_method.is_some() {
            let t_rows = self
                .store
                .symbol_meta_by_join_keys(&self.scip_batches, std::slice::from_ref(&type_key))?;
            if let Some((_, t_meta)) = t_rows.into_iter().next() {
                let (t_impls, t_ifaces) = self.related_implements(&t_meta.symbol)?;
                for x in t_impls.into_iter().chain(t_ifaces) {
                    all_linked.insert(symbol_join_key(&x));
                }
            }
        }

        if is_iface_side {
            // Required method name -> (defining interface join_key, signature), shortest embed depth wins.
            let mut direct_req: BTreeMap<String, BTreeMap<String, (String, String)>> =
                BTreeMap::new();
            for (_, m) in &own_method_rows {
                if (m.kind == 67 || m.kind == 66) && !m.method_name.is_empty() {
                    direct_req
                        .entry(m.enclosing_type.clone())
                        .or_default()
                        .entry(m.method_name.clone())
                        .or_insert_with(|| (m.enclosing_type.clone(), m.signature.clone()));
                }
            }
            let req_methods =
                collect_promoted_methods(&type_key, &direct_req, self.embed_cache.as_ref());
            if req_methods.is_empty() {
                return Ok(());
            }
            let req_names: Vec<String> = req_methods.keys().cloned().collect();
            let matching_rows = self
                .store
                .symbol_meta_by_method_names(&self.scip_batches, &req_names)?;
            let seed_types: Vec<String> = matching_rows
                .into_iter()
                .filter(|(_, m)| {
                    (m.kind == 26 || m.kind == 67 || m.kind == 66)
                        && !m.enclosing_type.is_empty()
                        && m.enclosing_type != type_key
                })
                .map(|(_, m)| m.enclosing_type)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            if seed_types.is_empty() {
                return Ok(());
            }
            let cand_types = self.reverse_embed_closure(&seed_types)?;
            // Expand all embedded types of candidates in one batched closure walk.
            let mut all_needed_enc: BTreeSet<String> = cand_types.clone();
            self.ensure_embed_caches()?;
            let mut frontier: Vec<String> = cand_types.iter().cloned().collect();
            for _ in 0..8 {
                if frontier.is_empty() {
                    break;
                }
                let mut next = Vec::new();
                for k in frontier {
                    if let Some(children) = self.embed_cache.as_ref().and_then(|m| m.get(&k)) {
                        for c in children {
                            if all_needed_enc.insert(c.clone()) {
                                next.push(c.clone());
                            }
                        }
                    }
                }
                frontier = next;
            }
            let enc_vec: Vec<String> = all_needed_enc.into_iter().collect();
            let all_m_rows = self
                .store
                .symbol_meta_by_enclosing(&self.scip_batches, &enc_vec)?;
            let mut direct_methods: BTreeMap<String, BTreeMap<String, (String, String)>> =
                BTreeMap::new();
            for (_, m) in all_m_rows {
                if (m.kind == 26 || m.kind == 67 || m.kind == 66) && !m.method_name.is_empty() {
                    let owner = m.enclosing_type.clone();
                    direct_methods
                        .entry(m.enclosing_type)
                        .or_default()
                        .entry(m.method_name)
                        .or_insert((owner, m.signature));
                }
            }
            let cand_vec: Vec<String> = cand_types.into_iter().collect();
            let cand_meta_rows = self
                .store
                .symbol_meta_by_join_keys(&self.scip_batches, &cand_vec)?;
            let cand_meta: BTreeMap<String, (String, i32)> = cand_meta_rows
                .into_iter()
                .map(|(_, m)| (m.join_key, (m.symbol, m.kind)))
                .collect();

            // Batch-preload nominal Go return type metadata for all referenced methods in one query.
            let mut preload_items: Vec<(&str, &str)> = Vec::new();
            for (iowner, isig) in req_methods.values() {
                preload_items.push((iowner.as_str(), isig.as_str()));
            }
            for methods in direct_methods.values() {
                for (cowner, csig) in methods.values() {
                    preload_items.push((cowner.as_str(), csig.as_str()));
                }
            }
            self.preload_go_return_types(preload_items)?;

            let mut missing_names = BTreeSet::new();
            for ckey in cand_vec {
                if ckey == type_key || all_linked.contains(&ckey) {
                    continue;
                }
                if let Some(ref mname) = queried_method {
                    if all_linked.contains(&method_join_key_for_type(&ckey, mname))
                        || all_linked.contains(&format!("{ckey}{mname}()."))
                    {
                        continue;
                    }
                }
                let Some((csym, ckind)) = cand_meta.get(&ckey) else {
                    continue;
                };
                if !matches!(*ckind, 49 | 7 | 21 | 50 | 0) {
                    continue;
                }
                // Check Go visibility for unexported interface methods.
                let cpkg = go_pkg_of(&ckey);
                let visible = req_methods
                    .iter()
                    .all(|(mn, (iowner, _))| go_is_exported(mn) || cpkg == go_pkg_of(iowner));
                if !visible {
                    continue;
                }
                if !node_allowed(csym, &self.scope, &self.denied_nodes) {
                    continue;
                }
                let promoted =
                    collect_promoted_methods(&ckey, &direct_methods, self.embed_cache.as_ref());
                if req_methods.iter().all(|(mn, (iowner, isig))| {
                    promoted.get(mn).is_some_and(|(cowner, csig)| {
                        go_sigs_compatible(
                            isig,
                            &go_pkg_prefix(iowner),
                            csig,
                            &go_pkg_prefix(cowner),
                            &self.non_alias_type_cache,
                        )
                    })
                }) {
                    missing_names.insert(short_type_name(csym));
                }
            }
            self.insert_missing_impl_gaps(sym, "implementer", missing_names);
        } else {
            // Concrete type or method -> find unlinked interfaces whose method set is satisfied.
            // Use BFS shortest-depth promotion so outer struct methods shadow embedded ones.
            let mut direct_own: BTreeMap<String, BTreeMap<String, (String, String)>> =
                BTreeMap::new();
            for (_, m) in &own_method_rows {
                if (m.kind == 26 || m.kind == 67 || m.kind == 66) && !m.method_name.is_empty() {
                    direct_own
                        .entry(m.enclosing_type.clone())
                        .or_default()
                        .entry(m.method_name.clone())
                        .or_insert_with(|| (m.enclosing_type.clone(), m.signature.clone()));
                }
            }
            let promoted_t =
                collect_promoted_methods(&type_key, &direct_own, self.embed_cache.as_ref());
            if promoted_t.is_empty() {
                return Ok(());
            }
            let search_names: Vec<String> = match &queried_method {
                Some(mn) => vec![mn.clone()],
                None => promoted_t.keys().cloned().collect(),
            };
            let matching_rows = self
                .store
                .symbol_meta_by_method_names(&self.scip_batches, &search_names)?;
            let seed_ifaces: Vec<String> = matching_rows
                .into_iter()
                .filter(|(_, m)| {
                    (m.kind == 67 || m.kind == 66)
                        && !m.enclosing_type.is_empty()
                        && m.enclosing_type != type_key
                })
                .map(|(_, m)| m.enclosing_type)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            if seed_ifaces.is_empty() {
                return Ok(());
            }
            let cand_ifaces = self.reverse_embed_closure(&seed_ifaces)?;
            let mut all_needed_enc: BTreeSet<String> = cand_ifaces.clone();
            self.ensure_embed_caches()?;
            let mut frontier: Vec<String> = cand_ifaces.iter().cloned().collect();
            for _ in 0..8 {
                if frontier.is_empty() {
                    break;
                }
                let mut next = Vec::new();
                for k in frontier {
                    if let Some(children) = self.embed_cache.as_ref().and_then(|m| m.get(&k)) {
                        for c in children {
                            if all_needed_enc.insert(c.clone()) {
                                next.push(c.clone());
                            }
                        }
                    }
                }
                frontier = next;
            }
            let enc_vec: Vec<String> = all_needed_enc.into_iter().collect();
            let all_m_rows = self
                .store
                .symbol_meta_by_enclosing(&self.scip_batches, &enc_vec)?;
            let mut direct_iface_methods: BTreeMap<String, BTreeMap<String, (String, String)>> =
                BTreeMap::new();
            for (_, m) in all_m_rows {
                if (m.kind == 67 || m.kind == 66) && !m.method_name.is_empty() {
                    let owner = m.enclosing_type.clone();
                    direct_iface_methods
                        .entry(m.enclosing_type)
                        .or_default()
                        .entry(m.method_name)
                        .or_insert((owner, m.signature));
                }
            }
            let iface_vec: Vec<String> = cand_ifaces.into_iter().collect();
            let iface_meta_rows = self
                .store
                .symbol_meta_by_join_keys(&self.scip_batches, &iface_vec)?;
            let iface_meta: BTreeMap<String, (String, i32)> = iface_meta_rows
                .into_iter()
                .map(|(_, m)| (m.join_key, (m.symbol, m.kind)))
                .collect();

            let mut preload_items: Vec<(&str, &str)> = Vec::new();
            for (cowner, csig) in promoted_t.values() {
                preload_items.push((cowner.as_str(), csig.as_str()));
            }
            for methods in direct_iface_methods.values() {
                for (iowner, isig) in methods.values() {
                    preload_items.push((iowner.as_str(), isig.as_str()));
                }
            }
            self.preload_go_return_types(preload_items)?;

            let tpkg = go_pkg_of(&type_key);
            let mut missing_names = BTreeSet::new();
            for ikey in iface_vec {
                if ikey == type_key || all_linked.contains(&ikey) {
                    continue;
                }
                if let Some(ref mname) = queried_method {
                    let iface_m_key = method_join_key_for_type(&ikey, mname);
                    if all_linked.contains(&iface_m_key) {
                        continue;
                    }
                }
                let Some((isym, ikind)) = iface_meta.get(&ikey) else {
                    continue;
                };
                if *ikind != 21 {
                    continue;
                }
                if !node_allowed(isym, &self.scope, &self.denied_nodes) {
                    continue;
                }
                let req = collect_promoted_methods(
                    &ikey,
                    &direct_iface_methods,
                    self.embed_cache.as_ref(),
                );
                if req.is_empty() {
                    continue;
                }
                if let Some(ref qm) = queried_method {
                    if !req.contains_key(qm) {
                        continue;
                    }
                }
                let visible = req
                    .iter()
                    .all(|(mn, (iowner, _))| go_is_exported(mn) || tpkg == go_pkg_of(iowner));
                if !visible {
                    continue;
                }
                if req.iter().all(|(mn, (iowner, isig))| {
                    promoted_t.get(mn).is_some_and(|(cowner, csig)| {
                        go_sigs_compatible(
                            isig,
                            &go_pkg_prefix(iowner),
                            csig,
                            &go_pkg_prefix(cowner),
                            &self.non_alias_type_cache,
                        )
                    })
                }) {
                    missing_names.insert(short_type_name(isym));
                }
            }
            // Note: Error() string matching builtin.error is only added on compiler-proven miss (C-6).
            self.insert_missing_impl_gaps(sym, "interface", missing_names);
        }
        Ok(())
    }

    fn preload_go_return_types<'b>(
        &mut self,
        items: impl IntoIterator<Item = (&'b str, &'b str)>,
    ) -> Result<()> {
        let mut needed: BTreeMap<String, String> = BTreeMap::new();
        for (owner_key, sig) in items {
            let prefix = go_pkg_prefix(owner_key);
            if prefix.is_empty() {
                continue;
            }
            let Some(info) = go_method_sig_info(sig) else {
                continue;
            };
            for slot in info.result_types.into_iter().flatten() {
                let ident = slot.1;
                let jk = format!("{prefix}{ident}#");
                if !self.non_alias_type_cache.contains_key(&jk) {
                    needed.entry(jk).or_insert(ident);
                }
            }
        }
        if needed.is_empty() {
            return Ok(());
        }
        let keys: Vec<String> = needed.keys().cloned().collect();
        let rows = self
            .store
            .symbol_meta_by_join_keys(&self.scip_batches, &keys)?;
        let mut resolved: BTreeMap<String, Option<bool>> =
            keys.iter().map(|k| (k.clone(), None)).collect();
        for (_, m) in rows {
            if let Some(ident) = needed.get(&m.join_key) {
                let nominal = is_defined_nominal_go_type(&m.signature, ident);
                let entry = resolved.entry(m.join_key).or_insert(None);
                *entry = match *entry {
                    Some(false) => Some(false),
                    _ => Some(nominal),
                };
            }
        }
        self.non_alias_type_cache.extend(resolved);
        Ok(())
    }

    fn insert_missing_impl_gaps(&mut self, sym: &str, role: &str, names: BTreeSet<String>) {
        if names.is_empty() {
            return;
        }
        let all: Vec<String> = names.into_iter().collect();
        let shown = all.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
        let extra = if all.len() > 5 {
            format!(" (+{} more)", all.len() - 5)
        } else {
            String::new()
        };
        let gap = Gap::new(
            "MISSING_IMPLEMENTATION_LINK",
            sym,
            format!("possible unlinked {role}: {shown}{extra}"),
        );
        self.gaps.insert(gap);
    }

    /// Check skipped unindexed source files for possible references to `sym` (PR 5
    /// `SKIPPED_FILE_MATCH`) using language-specific Go/TS clearance rules and B5 filtering.
    pub fn skipped_file_gaps(&mut self, sym: &str) -> Result<()> {
        if !sym.starts_with("scip:") || self.scip_batches.is_empty() {
            return Ok(());
        }
        // Without Go code, a repository can't use a name from Go. It may use any other.
        if parse_scip_symbol(sym).is_some_and(|name| name.manager != "gomod") {
            for row in self.kept_rows.iter().filter(|row| is_text_row(row)) {
                let repo = row["repo"].as_str().unwrap_or_default();
                let detail = "it has code without a map, so only a text search covers that";
                self.gaps.insert(Gap::new("UNINDEXED", repo, detail));
            }
        }
        if self.skipped_files_cache.is_none() {
            let batches: BTreeSet<&String> = self.scip_batches.iter().collect();
            let lists = batches
                .into_iter()
                .map(|bid| Ok((bid.clone(), self.store.skipped_files(bid)?)))
                .filter(|list| !matches!(list, Ok((_, files)) if files.is_empty()));
            self.skipped_files_cache = Some(lists.collect::<Result<_>>()?);
        }
        let Some(skipped) = self.skipped_files_cache.as_ref() else {
            return Ok(());
        };
        if skipped.is_empty() {
            return Ok(());
        }
        let Some(parsed) = parse_scip_symbol(sym) else {
            return Ok(());
        };
        let (sym_name, is_member, is_pkg) = scip_symbol_ident_and_role(sym);
        let def_loc = self
            .definitions
            .get(sym)
            .and_then(|o| o.as_ref())
            .map(|(bid, e)| {
                let repo = self
                    .rows
                    .get(bid)
                    .and_then(|r| r.get("repo"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let rel = e
                    .proof
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                (repo, rel)
            });

        let sym_pkg = go_pkg_of(sym);
        let mut to_insert = Vec::new();
        for (bid, sf) in skipped
            .iter()
            .flat_map(|(bid, files)| files.iter().map(move |f| (bid, f)))
        {
            let Some(row) = self.rows.get(bid) else {
                continue;
            };
            let Some(sf_repo) = row.get("repo").and_then(Value::as_str) else {
                continue;
            };
            let Ok(fnode) = file_id(sf_repo, &sf.path) else {
                continue;
            };
            if !node_allowed(&fnode, &self.scope, &self.denied_nodes) {
                continue;
            }
            let same_language = matches!(
                (sf.language.as_str(), parsed.manager),
                ("go", "gomod") | ("typescript", "npm")
            );
            let has_flag = |f: &str| sf.flags.binary_search_by(|x| x.as_str().cmp(f)).is_ok();
            let has_ident = |id: &str| {
                !id.is_empty()
                    && sf
                        .identifiers
                        .binary_search_by(|x| x.as_str().cmp(id))
                        .is_ok()
            };
            let reason_detail = if sf.language == "go" && parsed.manager == "gomod" {
                let root = row.get("root").and_then(Value::as_str).unwrap_or("");
                let in_module = sf.path.strip_prefix(root).unwrap_or(&sf.path);
                let sf_dir = match in_module.trim_start_matches('/').rsplit_once('/') {
                    Some((d, _)) => d,
                    None => "",
                };
                let go_mod = row
                    .get("go_module")
                    .and_then(Value::as_str)
                    .unwrap_or(parsed.package_name);
                let sf_pkg_path = if sf_dir.is_empty() {
                    go_mod.to_string()
                } else {
                    format!("{go_mod}/{sf_dir}")
                };
                let same_pkg = sf_pkg_path == sym_pkg && !sf.package_name.ends_with("_test");
                let imports_sym_pkg = sf.imports.iter().any(|i| i == &sym_pkg);
                let may_name = is_pkg || same_pkg || go_is_exported(&sym_name);
                if has_flag("oversized_or_binary") && may_name {
                    Some("unread Go file")
                } else if is_pkg {
                    if same_pkg || imports_sym_pkg {
                        Some("skipped Go file in or importing package")
                    } else {
                        None
                    }
                } else if !same_pkg && !go_is_exported(&sym_name) {
                    None
                } else if has_flag("parse_error") {
                    if same_pkg || imports_sym_pkg || is_member || has_ident(&sym_name) {
                        Some("unparseable skipped Go file")
                    } else {
                        None
                    }
                } else if same_pkg || imports_sym_pkg {
                    if has_flag("reflect") || has_flag("cgo") || has_flag("go_generate") {
                        Some("skipped Go file uses reflect/cgo/go:generate in reachable package")
                    } else if has_ident(&sym_name) {
                        Some("skipped Go file references symbol name in reachable package")
                    } else {
                        None
                    }
                } else if is_member && has_ident(&sym_name) {
                    Some("skipped Go file mentions member name")
                } else {
                    None
                }
            } else if sf.language == "typescript" && parsed.manager == "npm" {
                let same_repo = def_loc
                    .as_ref()
                    .is_some_and(|(r, _)| !r.is_empty() && r == sf_repo);
                let pkg_match = !parsed.package_name.is_empty()
                    && parsed.package_name != "."
                    && sf.imports.iter().any(|imp| {
                        imp == parsed.package_name
                            || imp.starts_with(&format!("{}/", parsed.package_name))
                    });
                let rel_match = same_repo
                    && def_loc.as_ref().is_some_and(|(_, rel)| {
                        !rel.is_empty()
                            && sf
                                .imports
                                .iter()
                                .any(|imp| ts_import_matches_file(&sf.path, imp, rel))
                    });
                let whole = !has_flag("oversized_or_binary") && !has_flag("parse_error");
                if whole && sf.reason == "partial_map" {
                    // The map has what the file imports. What it lacks are uses of values whose
                    // type isn't known, and those still spell the name.
                    ((same_repo || pkg_match) && has_ident(&sym_name))
                        .then_some("partly mapped TS file mentions symbol name")
                } else if !whole || has_flag("dynamic_import") {
                    Some("unparseable, oversized, or dynamic-import skipped TS file")
                } else if pkg_match || rel_match {
                    Some("skipped TS file imports symbol module")
                } else if same_repo && has_ident(&sym_name) {
                    Some("skipped TS file mentions symbol name")
                } else {
                    None
                }
            } else if has_flag("oversized_or_binary")
                && indexed_language(parsed.scheme) == Some(sf.language.as_str())
            {
                Some("unread source file")
            } else if has_ident(&sym_name) && def_loc.as_ref().is_some_and(|(r, _)| r == sf_repo) {
                Some("skipped source file mentions symbol name")
            } else {
                None
            };
            if same_language || reason_detail.is_some() {
                *self.outside.entry(fnode.clone()).or_default() |= reason_detail.is_some();
            }
            if let Some(why) = reason_detail {
                to_insert.push(Gap::new(
                    "SKIPPED_FILE_MATCH",
                    fnode,
                    format!("{why}: {}", sf.path),
                ));
            }
        }
        for gap in to_insert {
            self.gaps.insert(gap);
        }
        Ok(())
    }

    fn ref_files_for_symbol(
        &self,
        sym: &str,
        max_refs: usize,
        max_files: usize,
    ) -> Result<Vec<String>> {
        let raw = self.store.lookup(
            &self.scip_batches,
            &[sym.to_string()],
            true,
            Some(&["references"]),
            max_refs,
        )?;
        let mut files = BTreeSet::new();
        for (_, e) in raw {
            if !edge_allowed(&e, &self.scope, &self.denied_nodes) {
                continue;
            }
            files.insert(e.src);
            if files.len() >= max_files {
                break;
            }
        }
        Ok(files.into_iter().collect())
    }

    /// Detect TypeScript anonymous structural symbols (Rule 4A) and 1-hop/2-hop unlinked
    /// object-literal property definitions (Rule 4B) that `scip-typescript` does not link
    /// to class/interface properties. Strictly B5-scoped to `self.scip_batches` and allowed nodes.
    pub fn ts_structural_gaps(&mut self, sym: &str) -> Result<()> {
        let Some(parsed) = parse_scip_symbol(sym) else {
            return Ok(());
        };
        if parsed.scheme != "scip-typescript" || self.scip_batches.is_empty() {
            return Ok(());
        }
        // Rule 4A: direct query on an anonymous object-literal key or typeLiteral member.
        if parsed.descriptor.ends_with(':') || parsed.descriptor.contains("typeLiteral") {
            let gap = Gap::new(
                "ANONYMOUS_STRUCTURAL_SYMBOL",
                sym,
                "anonymous TypeScript object/type literal symbol cannot be proven structurally complete",
            );
            self.gaps.insert(gap);
            return Ok(());
        }
        // Rule 4B: TS property (ends with `.` and not `().`).
        if !parsed.descriptor.ends_with('.') || parsed.descriptor.ends_with("().") {
            return Ok(());
        }
        let Some((enc_type_sym, member_tail)) = split_type_and_member_tail(sym) else {
            return Ok(());
        };
        let prop_name = member_tail.trim_end_matches('.').trim_matches('`');
        if prop_name.is_empty() || prop_name == "<constructor>" || member_tail.contains(':') {
            return Ok(());
        }
        let enc_jk = symbol_join_key(&enc_type_sym);
        let mut hop1_files: BTreeSet<String> = BTreeSet::new();
        if let Some((_, def_edge)) = self.lookup_def_owner(&enc_type_sym)? {
            if edge_allowed(&def_edge, &self.scope, &self.denied_nodes) {
                hop1_files.insert(def_edge.dst);
            }
        }
        let enc_refs = self.ref_files_for_symbol(&enc_type_sym, 50_000, 256)?;
        for fnode in enc_refs {
            if hop1_files.len() >= 256 {
                break;
            }
            hop1_files.insert(fnode);
        }
        if hop1_files.is_empty() {
            return Ok(());
        }
        let hop1_vec: Vec<String> = hop1_files.iter().take(256).cloned().collect();
        let hop1_meta = self
            .store
            .symbol_meta_by_files(&self.scip_batches, &hop1_vec)?;
        let mut hop2_types: BTreeSet<String> = BTreeSet::new();
        for (_, m) in &hop1_meta {
            let hidden = |node| !node_allowed(node, &self.scope, &self.denied_nodes);
            if [&m.symbol, &m.def_file].into_iter().any(|n| hidden(n)) {
                continue;
            }
            if matches_ts_obj_lit_key(&m.symbol, prop_name) {
                let gap = Gap::new(
                    "UNLINKED_OBJECT_LITERAL",
                    sym,
                    format!(
                        "possible unlinked object-literal property `{prop_name}` in referencing file"
                    ),
                );
                self.gaps.insert(gap);
                return Ok(());
            }
            if m.symbol.ends_with('#') && m.join_key != enc_jk && hop2_types.len() < 32 {
                hop2_types.insert(m.symbol.clone());
            }
        }
        if hop2_types.is_empty() {
            return Ok(());
        }
        let mut hop2_files: BTreeSet<String> = BTreeSet::new();
        for ht in hop2_types {
            if hop2_files.len() >= 64 {
                break;
            }
            for fnode in self.ref_files_for_symbol(&ht, 2_000, 64)? {
                if hop2_files.len() >= 64 {
                    break;
                }
                if !hop1_files.contains(&fnode) {
                    hop2_files.insert(fnode);
                }
            }
        }
        if hop2_files.is_empty() {
            return Ok(());
        }
        let hop2_vec: Vec<String> = hop2_files.into_iter().collect();
        let hop2_meta = self
            .store
            .symbol_meta_by_files(&self.scip_batches, &hop2_vec)?;
        for (_, m) in hop2_meta {
            let hidden = |node| !node_allowed(node, &self.scope, &self.denied_nodes);
            if [&m.symbol, &m.def_file].into_iter().any(|n| hidden(n)) {
                continue;
            }
            if matches_ts_obj_lit_key(&m.symbol, prop_name) {
                let gap = Gap::new(
                    "UNLINKED_OBJECT_LITERAL",
                    sym,
                    format!(
                        "possible unlinked object-literal property `{prop_name}` in 2-hop referencing file"
                    ),
                );
                self.gaps.insert(gap);
                return Ok(());
            }
        }
        Ok(())
    }

    pub fn checked(&mut self, facts: Vec<(String, Edge)>) -> Result<Vec<(String, Edge)>> {
        let filtered: Vec<(String, Edge)> = facts
            .into_iter()
            .filter(|(_, e)| edge_allowed(e, &self.scope, &self.denied_nodes))
            .collect();
        let mut symbols = BTreeSet::new();
        for (_, e) in &filtered {
            if e.kind == "references" {
                symbols.insert(e.dst.clone());
            } else if e.kind == "defined_in" {
                symbols.insert(e.src.clone());
            }
        }
        self.resolve(&symbols)?;
        let mut out = Vec::new();
        for (bid, e) in filtered {
            if self.valid(&bid, &e)? {
                out.push((bid, e));
            }
        }
        Ok(out)
    }

    /// References to `package` from anywhere in the view whose symbol no loaded target defines.
    /// `wanted` picks the symbols worth looking up.
    fn undefined_package_refs(
        &mut self,
        package: &(String, String, String),
        wanted: impl Fn(&str) -> bool,
    ) -> Result<Vec<(String, Edge)>> {
        let field = |s: &str| s.replace(' ', "  ");
        let (scheme, manager, name) = package;
        let prefix = format!("scip:{} {} {} ", field(scheme), field(manager), field(name));
        // The store finds targets by package, so any symbol of the package will do.
        let any = format!("{prefix}. x.");
        let users = self.store.candidates(&self.scip_batches, &[any], true)?;
        let mut symbols = BTreeSet::new();
        for bid in &users {
            let facts = self.store.facts(bid)?;
            let used = facts.symbols().filter(|s| s.starts_with(&prefix));
            symbols.extend(used.filter(|s| wanted(s)).map(String::from));
        }
        if symbols.is_empty() {
            return Ok(Vec::new());
        }
        let names: Vec<String> = symbols.into_iter().collect();
        let defined = Some(&["defined_in"][..]);
        let defined = self
            .store
            .lookup(&self.scip_batches, &names, false, defined, usize::MAX)?;
        let defined: BTreeSet<String> = defined
            .iter()
            .map(|(_, e)| symbol_join_key(&e.src))
            .collect();
        let missing: Vec<String> = names
            .into_iter()
            .filter(|s| !defined.contains(&symbol_join_key(s)))
            .collect();
        self.take(&missing, true, Some(&["references"]), Some(&users), None)
    }

    /// A TypeScript library usually ships compiled files, so its users' indexes name
    /// `dist/index.d.ts` where its own index names `src/index.ts`. Nothing in an index proves that
    /// two such names are the same function, so report each use whose name matches one in `symbols`.
    fn compiled_package_gaps(&mut self, symbols: &BTreeSet<String>) -> Result<()> {
        // The names of each package by their last part, with the file of each.
        type Names<'s> = BTreeMap<String, Vec<(&'s str, Vec<String>)>>;
        let mut by_package: BTreeMap<_, Names<'_>> = BTreeMap::new();
        for sym in symbols {
            if let Some(package) = symbol_package_key(sym).filter(|p| p.1 == "npm") {
                let (file, path) = ts_name_path(sym);
                let last = path.last().cloned().unwrap_or_default();
                let names = by_package.entry(package).or_default();
                names.entry(last).or_default().push((file, path));
            }
        }
        for (package, names) in by_package {
            let found = self.undefined_package_refs(&package, |sym| {
                let (used_file, used) = ts_name_path(sym);
                if !is_ts_code(used_file) {
                    return false;
                }
                let last = used.last().map_or("", String::as_str);
                let same_last = [names.get(last), names.get(without_count(last))];
                same_last
                    .into_iter()
                    .flatten()
                    .flatten()
                    .any(|(file, source)| *file != used_file && may_be_compiled_from(&used, source))
            })?;
            let mut uses: BTreeMap<(String, String), usize> = BTreeMap::new();
            for (_, e) in found {
                *uses.entry((e.src, e.dst)).or_default() += 1;
            }
            for ((file, sym), count) in uses {
                let times = if count == 1 { "once" } else { "more than once" };
                let used = parse_scip_symbol(&sym)
                    .map_or("", |p| p.descriptor)
                    .replace('`', "");
                self.gaps.insert(Gap::new(
                    "UNMATCHED_PACKAGE_REFERENCE",
                    file,
                    format!(
                        "uses {used} from {} {times}, and no loaded file of that package defines it. \
                         It may be the compiled form of a name in this answer",
                        package.2
                    ),
                ));
            }
        }
        Ok(())
    }

    fn project(&mut self, nodes: &BTreeSet<String>, reverse: bool) -> Result<Vec<(String, Edge)>> {
        let mut files = BTreeSet::new();
        let mut selected = Vec::new();
        for n in nodes {
            if let Some(ts) = self.repos.get(n) {
                for t in ts {
                    if t.get("status").and_then(Value::as_str) == Some("indexed") {
                        if let Some(b) = t.get("batch").and_then(Value::as_str) {
                            selected.push(b.to_string());
                        }
                        for f in t
                            .get("files")
                            .and_then(Value::as_object)
                            .into_iter()
                            .flatten()
                            .map(|(k, _)| k)
                        {
                            files.insert(f.clone());
                        }
                    }
                }
            }
        }
        let fvec: Vec<String> = files.into_iter().collect();
        let mut packages = BTreeSet::new();
        let refs = if reverse {
            let defs = self.take(&fvec, true, Some(&["defined_in"]), Some(&selected), None)?;
            let symbols: BTreeSet<String> = defs.into_iter().map(|(_, e)| e.src).collect();
            packages.extend(symbols.iter().filter_map(|s| symbol_package_key(s)));
            let mut gathered = Vec::new();
            for sym in symbols {
                gathered.extend(self.linked_symbol_refs(&sym, None)?);
            }
            gathered
        } else {
            self.take(&fvec, false, Some(&["references"]), Some(&selected), None)?
        };
        let mut pairs: BTreeMap<(String, String), (String, Edge)> = BTreeMap::new();
        for (bid, e) in self.checked(refs)? {
            let Some(Some((def_bid, def_edge))) = self.definitions.get(&e.dst) else {
                continue;
            };
            let dep_repo = repo_id(self.rows[&bid]["repo"].as_str().unwrap_or(""))?;
            let prov_repo = repo_id(self.rows[def_bid]["repo"].as_str().unwrap_or(""))?;
            let anchor = if reverse { &prov_repo } else { &dep_repo };
            if prov_repo == dep_repo || !nodes.contains(anchor) {
                continue;
            }
            let proof = json!({
                "symbol": e.dst,
                "reference": e.proof,
                "definition": def_edge.proof,
                "provider_commit": self.rows[def_bid]["commit"],
                "provider_batch": def_bid,
            });
            pairs
                .entry((dep_repo.clone(), prov_repo.clone()))
                .or_insert_with(|| {
                    (
                        bid,
                        Edge::new(dep_repo, "repo_depends_on", prov_repo, proof),
                    )
                });
        }
        // A name that the provider no longer has, or has only in its compiled form, still shows
        // which package its user depends on. The user's pin shows which repo that package is.
        for package in packages {
            for (bid, e) in self.undefined_package_refs(&package, |_| true)? {
                let user = self.rows[&bid].clone();
                let user_repo = user["repo"].as_str().unwrap_or("").to_string();
                let dep_repo = repo_id(&user_repo)?;
                for prov_repo in nodes {
                    let provider = prov_repo.strip_prefix("repo:").unwrap_or(prov_repo);
                    let pair = (dep_repo.clone(), prov_repo.clone());
                    if &dep_repo == prov_repo || pairs.contains_key(&pair) {
                        continue;
                    }
                    let pin = Self::find_pin_key_for_provider(&user, provider);
                    let (key, value) = match &pin {
                        Some((k, v)) => (k.as_str(), Some(v.as_str())),
                        None => (provider, None),
                    };
                    let bound = self.check_pin_binding(&user_repo, key, value)?;
                    if matches!(bound, PinBindingStatus::Unverified { .. }) {
                        continue;
                    }
                    let proof = json!({
                        "symbol": e.dst,
                        "reference": e.proof,
                        "definition": null,
                        "provider_commit": self.owners.get(provider),
                    });
                    let edge = Edge::new(&dep_repo, "repo_depends_on", prov_repo, proof);
                    pairs.insert(pair, (bid.clone(), edge));
                }
            }
        }
        Ok(pairs.into_values().collect())
    }

    fn has_allowed_edge(&mut self, node: &str, reverse: bool) -> Result<bool> {
        const MAX_FETCH: usize = 1_000_000;
        let target = vec![node.to_string()];
        let mut fetch = 64usize;
        loop {
            let raw = self
                .store
                .lookup(&self.batches, &target, reverse, None, fetch)?;
            let exhausted = raw.len() < fetch;
            if raw
                .into_iter()
                .any(|(_, e)| edge_allowed(&e, &self.scope, &self.denied_nodes))
            {
                return Ok(true);
            }
            if exhausted || fetch >= MAX_FETCH {
                if !exhausted {
                    self.truncated = true;
                }
                return Ok(false);
            }
            fetch = fetch.saturating_mul(4).min(MAX_FETCH);
        }
    }

    pub fn exists(&mut self, n: &str) -> Result<bool> {
        if !node_allowed(n, &self.scope, &self.denied_nodes) {
            self.gaps
                .insert(Gap::new("UNKNOWN_NODE", n, "absent from the selected view"));
            return Ok(false);
        }
        if n.starts_with("scip:") {
            let mut set = BTreeSet::new();
            set.insert(n.to_string());
            self.resolve(&set)?;
            return Ok(self.definitions.get(n).is_some_and(Option::is_some));
        }
        if let Some(rows) = self.repos.get(n) {
            return Ok(rows
                .iter()
                .any(|r| r.get("status").and_then(Value::as_str) == Some("indexed")));
        }
        if self.has_allowed_edge(n, false)? || self.has_allowed_edge(n, true)? {
            return Ok(true);
        }
        self.gaps
            .insert(Gap::new("UNKNOWN_NODE", n, "absent from the selected view"));
        Ok(false)
    }

    pub fn coverage(&mut self) -> EpistemicCoverage {
        for g in self.store.extra_gaps() {
            if gap_allowed(&g, &self.scope, &self.denied_nodes, &self.denied_repos) {
                self.gaps.insert(g);
            }
        }
        EpistemicCoverage::from_state(self.gaps.is_empty(), self.truncated)
    }

    /// What an answer about one name rests on, in words. Without it, a reader who hears of files
    /// outside the maps can't tell that they were searched too.
    pub(crate) fn what_was_checked(&self) -> Value {
        let mapped = |row: &&Value| row["status"] == "indexed";
        let rows = self.kept_rows.iter().filter(mapped);
        let maps = rows.clone().count();
        let repos: BTreeSet<_> = rows.filter_map(|row| row["repo"].as_str()).collect();
        let may_use = self.outside.values().filter(|may| **may).count();
        let text_only = self.kept_rows.iter().filter(|row| is_text_row(row)).count();
        let not_searched = match text_only {
            0 => String::new(),
            _ => format!(
                " Repositories with code that has no map: {text_only}. That code was not \
                 searched, but a text search covers it."
            ),
        };
        json!({
            "maps": maps,
            "repositories": repos.len(),
            "text_only": text_only,
            "files_outside_maps": self.outside.len(),
            "may_use_it": may_use,
            "note": format!(
                "Repositories whose compiler maps were searched: {}.{}{not_searched}",
                repos.len(),
                outside_note(self.outside.len(), may_use, "this name"),
            ),
        })
    }

    pub fn summary(&mut self) -> Value {
        let cov = self.coverage();
        let gaps: Vec<&Gap> = self.gaps.iter().collect();
        let mut obj = json!({
            "view": self.name,
            "truncated": self.truncated,
            "coverage": cov.as_str(),
            "scope_restricted": !self.scope.is_unrestricted(),
            "gaps": gaps,
        });
        if let Some(mut exec) = self.store.execution_stats() {
            exec.decoded_targets
                .retain(|[repo, _]| self.scope.allows_repo(repo));
            obj["execution"] = json!(exec);
        }
        obj
    }

    pub fn walk(&mut self, roots: &[String], opts: &WalkOptions<'_>) -> Result<Value> {
        let mut found: BTreeMap<String, Option<String>> =
            roots.iter().map(|r| (r.clone(), None)).collect();
        let mut join_to_found: BTreeMap<String, String> = roots
            .iter()
            .filter(|r| r.starts_with("scip:"))
            .map(|r| (symbol_join_key(r), r.clone()))
            .collect();
        let mut frontier: BTreeSet<String> = roots.iter().cloned().collect();
        let mut edges: Vec<Value> = Vec::new();
        let mut edge_pairs: Vec<(String, String)> = Vec::new();
        let mut reached_repos: BTreeSet<String> = BTreeSet::new();
        for r in roots {
            if let Some(name) = r.strip_prefix("repo:") {
                if self.repos.contains_key(r) {
                    reached_repos.insert(name.to_string());
                }
            } else if r.starts_with("scip:") {
                if let Some(Some((def_bid, _))) = self.definitions.get(r) {
                    if let Some(rname) = self
                        .rows
                        .get(def_bid)
                        .and_then(|row| row.get("repo"))
                        .and_then(Value::as_str)
                    {
                        if !rname.starts_with('@') {
                            reached_repos.insert(rname.to_string());
                        }
                    }
                }
            }
        }
        let mut bounded = false;
        let to_hit = |f: &BTreeMap<String, Option<String>>, jf: &BTreeMap<String, String>| {
            opts.to.is_some_and(|t| {
                f.contains_key(t)
                    || (t.starts_with("scip:") && jf.contains_key(&symbol_join_key(t)))
            })
        };

        for hop in 0..opts.depth {
            if frontier.is_empty() || to_hit(&found, &join_to_found) {
                break;
            }
            let facts = if opts.projection {
                self.project(&frontier, opts.reverse)?
            } else {
                let fvec: Vec<String> = frontier.iter().cloned().collect();
                let remaining = self.limit.saturating_sub(edges.len());
                let raw = self.take(&fvec, opts.reverse, opts.kinds, None, Some(remaining))?;
                self.checked(raw)?
            };
            let mut next_nodes = BTreeSet::new();
            for (bid, e) in facts {
                if edges.len() >= self.limit {
                    self.truncated = true;
                    break;
                }
                let row = &self.rows[&bid];
                if let Some(rname) = row.get("repo").and_then(Value::as_str) {
                    if !rname.starts_with('@') && !rname.is_empty() {
                        reached_repos.insert(rname.to_string());
                    }
                }
                edges.push(edge_to_json(&bid, &e, row));
                edge_pairs.push((e.src.clone(), e.dst.clone()));
                for node in [&e.src, &e.dst] {
                    if let Some(rname) = node.strip_prefix("repo:") {
                        if self.repos.contains_key(node) {
                            reached_repos.insert(rname.to_string());
                        }
                    }
                }
                let (raw_origin, next) = if opts.reverse {
                    (e.dst, e.src)
                } else {
                    (e.src, e.dst)
                };
                let origin = if raw_origin.starts_with("scip:") {
                    join_to_found
                        .get(&symbol_join_key(&raw_origin))
                        .cloned()
                        .unwrap_or(raw_origin)
                } else {
                    raw_origin
                };
                let next_already = found.contains_key(&next)
                    || (next.starts_with("scip:")
                        && join_to_found.contains_key(&symbol_join_key(&next)));
                if !next_already {
                    if next.starts_with("scip:") {
                        join_to_found.insert(symbol_join_key(&next), next.clone());
                    }
                    found.insert(next.clone(), Some(origin));
                    next_nodes.insert(next);
                }
            }
            frontier = next_nodes;
            if edges.len() >= self.limit
                && !frontier.is_empty()
                && hop + 1 < opts.depth
                && !to_hit(&found, &join_to_found)
            {
                self.truncated = true;
                break;
            }
        }
        if !frontier.is_empty() && !to_hit(&found, &join_to_found) && !opts.one_hop {
            bounded = true;
            self.truncated = true;
        }
        if !roots.is_empty() && !reached_repos.is_empty() {
            self.check_pins_reaching(&reached_repos)?;
        }
        if opts.reverse && opts.kinds.is_none_or(|ks| ks.contains(&"references")) {
            let symbols = found.keys().filter(|n| n.starts_with("scip:"));
            let symbols: BTreeSet<String> = symbols.cloned().collect();
            self.compiled_package_gaps(&symbols)?;
            for sym in &symbols {
                self.skipped_file_gaps(sym)?;
            }
            for sym in symbols.iter().filter(|s| roots.contains(s)) {
                self.asked_symbol_gaps(sym)?;
            }
        }
        let mut path: Option<Vec<String>> = None;
        if let Some(dest) = opts.to {
            let resolved_dest = if found.contains_key(dest) {
                Some(dest.to_string())
            } else if dest.starts_with("scip:") {
                join_to_found.get(&symbol_join_key(dest)).cloned()
            } else {
                None
            };
            if let Some(resolved_dest) = resolved_dest {
                let mut rev = vec![resolved_dest];
                while let Some(Some(parent)) = rev.last().and_then(|n| found.get(n)) {
                    rev.push(parent.clone());
                }
                rev.reverse();
                let pairs: BTreeSet<(String, String)> = rev
                    .windows(2)
                    .map(|w| (w[0].clone(), w[1].clone()))
                    .collect();
                let pair_keys: BTreeSet<(String, String)> = pairs
                    .iter()
                    .map(|(a, b)| (symbol_join_key(a), symbol_join_key(b)))
                    .collect();
                let mut kept = Vec::new();
                for (val, pair) in edges.into_iter().zip(edge_pairs) {
                    let pk = (symbol_join_key(&pair.0), symbol_join_key(&pair.1));
                    let rev_pk = (pk.1.clone(), pk.0.clone());
                    if pairs.contains(&pair)
                        || pair_keys.contains(&pk)
                        || pair_keys.contains(&rev_pk)
                    {
                        kept.push(val);
                    }
                }
                edges = kept;
                path = Some(rev);
            }
        }
        let mut out = self.summary();
        let nodes: Vec<String> = found.into_keys().collect();
        out["nodes"] = json!(nodes);
        out["edges"] = json!(edges);
        out["path"] = json!(path);
        out["frontier_remaining"] = json!(bounded);
        out["depth"] = json!(opts.depth);
        Ok(out)
    }
}

pub struct WalkOptions<'a> {
    pub reverse: bool,
    pub depth: usize,
    pub kinds: Option<&'a [&'a str]>,
    pub to: Option<&'a str>,
    pub projection: bool,
    pub one_hop: bool,
}

pub struct QueryRequest<'a> {
    pub view: &'a str,
    pub op: Operation,
    pub node: &'a str,
    pub to: Option<&'a str>,
    pub depth: usize,
    pub limit: usize,
    pub kinds: Option<&'a [&'a str]>,
}

pub fn query(store: &dyn Store, req: &QueryRequest<'_>, scope: &AuthorizedScope) -> Result<Value> {
    check_bounds(req.depth, req.limit)?;
    if (req.op == Operation::Path) != req.to.is_some() {
        return Err(LinchpinError::Usage(
            "invalid operation or destination: supply --to exactly for a path query".to_string(),
        ));
    }
    if let Some(ks) = req.kinds {
        if ks.is_empty() || ks.iter().any(|k| !is_valid_edge_kind(k)) {
            return Err(LinchpinError::Usage("invalid edge filter".to_string()));
        }
    }
    let mut work = Investigation::open(store, req.view, req.limit, scope)?;
    let node = work.names.node(req.node);
    let to = req.to.map(|t| work.names.node(t));
    let one = req.op.is_one_hop();
    let projection = node.starts_with("repo:")
        && to.as_deref().is_none_or(|t| t.starts_with("repo:"))
        && req.kinds.is_none_or(|ks| ks == ["repo_depends_on"]);
    if req.kinds.is_some_and(|ks| ks.contains(&"repo_depends_on")) && !projection {
        return Err(LinchpinError::Usage(
            "use repo_depends_on alone between repository nodes".to_string(),
        ));
    }
    let mut roots = if work.exists(&node)? {
        vec![node.clone()]
    } else {
        Vec::new()
    };
    if let Some(dest) = &to {
        if !work.exists(dest)? {
            roots.clear();
        }
    }
    let opts = WalkOptions {
        reverse: req.op.is_reverse(),
        depth: if one { 1 } else { req.depth },
        kinds: req.kinds,
        to: to.as_deref(),
        projection,
        one_hop: one,
    };
    let mut result = work.walk(&roots, &opts)?;
    result["op"] = json!(req.op.as_str());
    result["node"] = json!(node);
    result["projection"] = json!(if projection { "repository" } else { "evidence" });
    if req.op == Operation::Blast {
        let impacted: BTreeSet<String> = result["edges"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| e.get("repo").and_then(Value::as_str))
            .filter(|r| !r.is_empty() && !r.starts_with('@'))
            .map(String::from)
            .collect();
        result["impacted_repos"] = json!(impacted.into_iter().collect::<Vec<_>>());
    }
    Ok(work.names.render(result))
}

fn is_skipped_diff_symbol(m: &crate::model::SymbolMeta) -> bool {
    m.kind == 16 || m.kind == 37 || m.symbol.ends_with('/') || m.join_key.ends_with('/')
}

/// `doc_sig` is not used here: scip-go puts the comment above a name in it. `signature` already
/// falls back to it for indexers that have nothing better.
fn normalized_sig(m: &crate::model::SymbolMeta) -> String {
    let words: Vec<&str> = m.signature.split_whitespace().collect();
    words.join(" ")
}

fn ast_hash_for_file<'a>(w: &'a Investigation<'_>, rid: &str, fnode: &str) -> Option<&'a str> {
    w.repos.get(rid)?.iter().find_map(|row| {
        row.get("file_ast_hashes")
            .and_then(|m| m.get(fnode))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    })
}

fn merge_walk_results(mut a: Value, b: Value) -> Value {
    let mut nodes: BTreeSet<String> = a["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect();
    for n in b["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        nodes.insert(n.to_string());
    }
    let mut edges: Vec<Value> = a["edges"].as_array().cloned().unwrap_or_default();
    let mut seen_edges: BTreeSet<String> = edges.iter().map(crate::model::canonical).collect();
    for e in b["edges"].as_array().cloned().unwrap_or_default() {
        if seen_edges.insert(crate::model::canonical(&e)) {
            edges.push(e);
        }
    }
    let mut gaps: Vec<Value> = a["gaps"].as_array().cloned().unwrap_or_default();
    let mut seen_gaps: BTreeSet<String> = gaps.iter().map(crate::model::canonical).collect();
    for g in b["gaps"].as_array().cloned().unwrap_or_default() {
        if seen_gaps.insert(crate::model::canonical(&g)) {
            gaps.push(g);
        }
    }
    let trunc =
        a["truncated"].as_bool().unwrap_or(false) || b["truncated"].as_bool().unwrap_or(false);
    let partial =
        a["coverage"].as_str() == Some("partial") || b["coverage"].as_str() == Some("partial");
    a["nodes"] = json!(nodes.into_iter().collect::<Vec<_>>());
    a["edges"] = json!(edges);
    a["gaps"] = json!(gaps);
    a["truncated"] = json!(trunc);
    a["coverage"] = json!(if partial { "partial" } else { "indexed_scope" });
    a
}

fn consumers_from_walk(res: &Value, repo: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for e in res["edges"].as_array().into_iter().flatten() {
        if matches!(
            e.get("kind").and_then(Value::as_str),
            Some("references" | "implements")
        ) {
            if let Some(r) = e.get("repo").and_then(Value::as_str) {
                if r != repo {
                    out.insert(r.to_string());
                }
            }
        }
    }
    out
}

pub fn diff(
    store: &dyn Store,
    base_view: &str,
    head_view: &str,
    repo: &str,
    depth: usize,
    limit: usize,
    scope: &AuthorizedScope,
) -> Result<Value> {
    check_bounds(depth, limit)?;
    let mut before = Investigation::open(store, base_view, limit, scope)?;
    let mut after = Investigation::open(store, head_view, limit, scope)?;
    let repo = &after.names.key(repo);
    let rid = repo_id(repo)?;

    let collect_files = |w: &mut Investigation<'_>| -> BTreeMap<String, String> {
        let Some(rows) = w.repos.get(&rid) else {
            w.gaps
                .insert(Gap::new("UNINDEXED", repo, "repository missing from view"));
            return BTreeMap::new();
        };
        let mut files = BTreeMap::new();
        for t in rows {
            for (f, sha) in t
                .get("files")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                files.insert(f.clone(), sha.as_str().unwrap_or("").to_string());
            }
        }
        files
    };

    let a = collect_files(&mut before);
    let b = collect_files(&mut after);
    let all_files: BTreeSet<String> = a.keys().chain(b.keys()).cloned().collect();
    let mut changed: Vec<String> = all_files
        .iter()
        .filter(|f| a.get(*f) != b.get(*f))
        .cloned()
        .collect();

    let semantic_inputs = |w: &Investigation<'_>| -> BTreeMap<String, (Value, Value, Value)> {
        w.repos
            .get(&rid)
            .into_iter()
            .flatten()
            .map(|r| {
                (
                    r["target"].as_str().unwrap_or("").to_string(),
                    (
                        r["batch"].clone(),
                        r.get("pins").cloned().unwrap_or_else(|| json!({})),
                        r.get("inputs").cloned().unwrap_or(Value::Null),
                    ),
                )
            })
            .collect()
    };
    let mut inputs_changed = false;
    if changed.is_empty() && semantic_inputs(&before) != semantic_inputs(&after) {
        after.gaps.insert(Gap::new(
            "INPUTS_CHANGED",
            repo,
            "build inputs changed without a source edit, recheck all indexed files",
        ));
        changed = all_files.into_iter().collect();
        inputs_changed = true;
    }

    let mut base_build_roots = BTreeSet::new();
    let mut head_build_roots = BTreeSet::new();
    let mut base_behav_roots = BTreeSet::new();
    let mut head_behav_roots = BTreeSet::new();
    let mut changed_symbols: Vec<Value> = Vec::new();

    if inputs_changed {
        for f in &changed {
            if a.contains_key(f) {
                base_build_roots.insert(f.clone());
            }
            if b.contains_key(f) {
                head_build_roots.insert(f.clone());
            }
        }
    } else if !changed.is_empty() {
        let mut need_sym_diff = Vec::new();
        for f in &changed {
            if let (Some(ha), Some(hb)) = (
                ast_hash_for_file(&before, &rid, f),
                ast_hash_for_file(&after, &rid, f),
            ) {
                if ha == hb {
                    // Comment/whitespace-only change with identical directives: 0 impact.
                    continue;
                }
            }
            need_sym_diff.push(f.clone());
        }
        if !need_sym_diff.is_empty() {
            let base_meta_rows = before
                .store
                .symbol_meta_by_files(&before.scip_batches, &need_sym_diff)?;
            let head_meta_rows = after
                .store
                .symbol_meta_by_files(&after.scip_batches, &need_sym_diff)?;
            let mut base_by_file: BTreeMap<String, BTreeMap<String, crate::model::SymbolMeta>> =
                BTreeMap::new();
            let mut head_by_file: BTreeMap<String, BTreeMap<String, crate::model::SymbolMeta>> =
                BTreeMap::new();
            for (_, m) in base_meta_rows {
                if !is_skipped_diff_symbol(&m) {
                    base_by_file
                        .entry(m.def_file.clone())
                        .or_default()
                        .insert(m.join_key.clone(), m);
                }
            }
            for (_, m) in head_meta_rows {
                if !is_skipped_diff_symbol(&m) {
                    head_by_file
                        .entry(m.def_file.clone())
                        .or_default()
                        .insert(m.join_key.clone(), m);
                }
            }

            for f in &need_sym_diff {
                let bm_map = base_by_file.get(f);
                let hm_map = head_by_file.get(f);
                let bm_empty = bm_map.is_none_or(BTreeMap::is_empty);
                let hm_empty = hm_map.is_none_or(BTreeMap::is_empty);
                if bm_empty && hm_empty {
                    // Conservative fallback when no SymbolMeta exists for this file.
                    if a.contains_key(f) {
                        base_build_roots.insert(f.clone());
                    }
                    if b.contains_key(f) {
                        head_build_roots.insert(f.clone());
                    }
                    changed_symbols.push(json!({
                        "symbol": f,
                        "classification": "file_fallback",
                    }));
                    continue;
                }
                let empty = BTreeMap::new();
                let bmap = bm_map.unwrap_or(&empty);
                let hmap = hm_map.unwrap_or(&empty);
                let all_jks: BTreeSet<&String> = bmap.keys().chain(hmap.keys()).collect();
                let add_enclosing_and_siblings =
                    |enc: &str,
                     src_map: &BTreeMap<String, crate::model::SymbolMeta>,
                     roots: &mut BTreeSet<String>| {
                        if enc.is_empty() {
                            return;
                        }
                        if let Some(em) = src_map.get(enc) {
                            roots.insert(em.symbol.clone());
                        }
                        for sib in src_map.values() {
                            if sib.enclosing_type == enc {
                                roots.insert(sib.symbol.clone());
                            }
                        }
                    };
                for jk in all_jks {
                    match (bmap.get(jk), hmap.get(jk)) {
                        (Some(bm), None) => {
                            base_build_roots.insert(bm.symbol.clone());
                            add_enclosing_and_siblings(
                                &bm.enclosing_type,
                                bmap,
                                &mut base_build_roots,
                            );
                            changed_symbols.push(json!({
                                "join_key": jk,
                                "symbol": bm.symbol,
                                "classification": "removed",
                            }));
                        }
                        (None, Some(hm)) => {
                            if !hm.enclosing_type.is_empty() {
                                // C-6: added member impacts enclosing type + base sibling members.
                                add_enclosing_and_siblings(
                                    &hm.enclosing_type,
                                    bmap,
                                    &mut base_build_roots,
                                );
                                if let Some(em) = hmap.get(&hm.enclosing_type) {
                                    head_build_roots.insert(em.symbol.clone());
                                }
                            }
                            changed_symbols.push(json!({
                                "join_key": jk,
                                "symbol": hm.symbol,
                                "classification": "added",
                            }));
                        }
                        (Some(bm), Some(hm)) => {
                            let sig_b = normalized_sig(bm);
                            let sig_h = normalized_sig(hm);
                            let access_changed = !bm.access_modifier.is_empty()
                                && !hm.access_modifier.is_empty()
                                && bm.access_modifier != hm.access_modifier;
                            if sig_b != sig_h || bm.kind != hm.kind || access_changed {
                                base_build_roots.insert(bm.symbol.clone());
                                head_build_roots.insert(hm.symbol.clone());
                                add_enclosing_and_siblings(
                                    &bm.enclosing_type,
                                    bmap,
                                    &mut base_build_roots,
                                );
                                add_enclosing_and_siblings(
                                    &hm.enclosing_type,
                                    hmap,
                                    &mut head_build_roots,
                                );
                                let cls = if access_changed && sig_b == sig_h {
                                    "access_changed"
                                } else {
                                    "signature_changed"
                                };
                                changed_symbols.push(json!({
                                    "join_key": jk,
                                    "symbol": hm.symbol,
                                    "classification": cls,
                                }));
                            } else if !bm.ast_hash.is_empty() && !hm.ast_hash.is_empty() {
                                if bm.ast_hash != hm.ast_hash {
                                    if bm.sig_truncated || hm.sig_truncated {
                                        base_build_roots.insert(bm.symbol.clone());
                                        head_build_roots.insert(hm.symbol.clone());
                                        changed_symbols.push(json!({
                                            "join_key": jk,
                                            "symbol": hm.symbol,
                                            "classification": "truncated_body_changed",
                                        }));
                                    } else {
                                        base_behav_roots.insert(bm.symbol.clone());
                                        head_behav_roots.insert(hm.symbol.clone());
                                        changed_symbols.push(json!({
                                            "join_key": jk,
                                            "symbol": hm.symbol,
                                            "classification": "behavioral_changed",
                                        }));
                                    }
                                }
                            } else if !sig_b.is_empty() {
                                base_behav_roots.insert(bm.symbol.clone());
                                head_behav_roots.insert(hm.symbol.clone());
                                changed_symbols.push(json!({
                                    "join_key": jk,
                                    "symbol": hm.symbol,
                                    "classification": "behavioral_changed",
                                }));
                            } else {
                                base_build_roots.insert(bm.symbol.clone());
                                head_build_roots.insert(hm.symbol.clone());
                                changed_symbols.push(json!({
                                    "join_key": jk,
                                    "symbol": hm.symbol,
                                    "classification": "file_fallback",
                                }));
                            }
                        }
                        (None, None) => {}
                    }
                }
            }
        }
    }

    let walk_roots = |w: &mut Investigation<'_>, roots: &BTreeSet<String>| -> Result<Value> {
        if roots.len() > limit {
            w.truncated = true;
        }
        let bounded: Vec<String> = roots.iter().take(limit).cloned().collect();
        let opts = WalkOptions {
            reverse: true,
            depth,
            kinds: None,
            to: None,
            projection: false,
            one_hop: false,
        };
        w.walk(&bounded, &opts)
    };

    let has_build = !base_build_roots.is_empty() || !head_build_roots.is_empty();
    let has_behav = !base_behav_roots.is_empty() || !head_behav_roots.is_empty();
    let mut build_impact = BTreeSet::new();
    let mut behavioral_impact = BTreeSet::new();

    let (pre, post) = match (has_build, has_behav) {
        (true, false) => {
            let p1 = walk_roots(&mut before, &base_build_roots)?;
            let p2 = walk_roots(&mut after, &head_build_roots)?;
            build_impact.extend(consumers_from_walk(&p1, repo));
            build_impact.extend(consumers_from_walk(&p2, repo));
            (p1, p2)
        }
        (false, true) => {
            let p1 = walk_roots(&mut before, &base_behav_roots)?;
            let p2 = walk_roots(&mut after, &head_behav_roots)?;
            behavioral_impact.extend(consumers_from_walk(&p1, repo));
            behavioral_impact.extend(consumers_from_walk(&p2, repo));
            (p1, p2)
        }
        (true, true) => {
            let p1_build = walk_roots(&mut before, &base_build_roots)?;
            let p2_build = walk_roots(&mut after, &head_build_roots)?;
            build_impact.extend(consumers_from_walk(&p1_build, repo));
            build_impact.extend(consumers_from_walk(&p2_build, repo));
            let p1_behav = walk_roots(&mut before, &base_behav_roots)?;
            let p2_behav = walk_roots(&mut after, &head_behav_roots)?;
            behavioral_impact.extend(consumers_from_walk(&p1_behav, repo));
            behavioral_impact.extend(consumers_from_walk(&p2_behav, repo));
            (
                merge_walk_results(p1_build, p1_behav),
                merge_walk_results(p2_build, p2_behav),
            )
        }
        (false, false) => {
            let empty = BTreeSet::new();
            (
                walk_roots(&mut before, &empty)?,
                walk_roots(&mut after, &empty)?,
            )
        }
    };

    let target_repo_set = BTreeSet::from([repo.to_string()]);
    if before.repos.contains_key(&rid) {
        before.check_pins_reaching(&target_repo_set)?;
    }
    if after.repos.contains_key(&rid) {
        after.check_pins_reaching(&target_repo_set)?;
    }
    // File walks cannot see a package removed before base. Compare each target to
    // its own pin, even when the two requested provider snapshots are identical.
    let compatibility = crate::breaks::assess(&mut after, repo)?;
    // Preserve every reached caller, including compatible and uncertain ones,
    // for the broad impact and upgrade lists.
    let mut consumers = build_impact.clone();
    let moved = before.owners.get(repo) != after.owners.get(repo);
    compatibility.refine(&mut build_impact, |consumer| {
        moved
            && repo_id(consumer).is_ok_and(|id| {
                before
                    .repos
                    .get(&id)
                    .is_some_and(|rows| Some(rows) == after.repos.get(&id))
            })
    });
    consumers.extend(build_impact.iter().chain(&behavioral_impact).cloned());
    // Re-sync summaries in case check_pins_reaching added gaps when walk roots were empty.
    let pre = merge_walk_results(pre, before.summary());
    let post = merge_walk_results(post, after.summary());

    let head_commit = after
        .owners
        .get(repo)
        .and_then(Option::as_deref)
        .map(String::from);
    let mut immediate_impact = Vec::new();
    let mut upgrade_impact = Vec::new();
    let mut upgrade_pins = Vec::new();
    for c in &consumers {
        let mut pinned_older: Option<String> = after
            .upgrade_consumers
            .get(&(c.clone(), repo.to_string()))
            .cloned();
        if pinned_older.is_none() {
            let rows_for_c: Vec<Value> = after
                .kept_rows
                .iter()
                .filter(|r| r.get("repo").and_then(Value::as_str) == Some(c.as_str()))
                .cloned()
                .collect();
            for r in rows_for_c {
                if let Some((pk, raw)) = Investigation::find_pin_key_for_provider(&r, repo) {
                    if let Ok(crate::model::PinSpec::ExactCommit { sha, .. }) =
                        crate::model::parse_pin_spec(&pk, &raw)
                    {
                        if head_commit.as_deref() != Some(sha.as_str())
                            && !after.resolve_historical_targets(repo, &sha)?.is_empty()
                        {
                            pinned_older = Some(sha);
                            break;
                        }
                    }
                }
            }
        }
        if let Some(pinned_sha) = pinned_older {
            upgrade_impact.push(c.clone());
            upgrade_pins.push(json!({
                "repo": c,
                "provider": repo,
                "pinned_commit": pinned_sha,
                "head_commit": head_commit,
            }));
        } else {
            immediate_impact.push(c.clone());
        }
    }
    let truncated =
        pre["truncated"].as_bool().unwrap_or(false) || post["truncated"].as_bool().unwrap_or(false);
    let partial =
        pre["coverage"].as_str() == Some("partial") || post["coverage"].as_str() == Some("partial");
    let answer = json!({
        "repo": repo,
        "changed": changed,
        "changed_symbols": changed_symbols,
        "compatibility": compatibility.append_to(json!({})),
        "base": pre,
        "head": post,
        "build_impact": build_impact.into_iter().collect::<Vec<_>>(),
        "behavioral_impact": behavioral_impact.into_iter().collect::<Vec<_>>(),
        "immediate_impact": immediate_impact,
        "upgrade_impact": upgrade_impact,
        "upgrade_pins": upgrade_pins,
        "impacted_repos": consumers.into_iter().collect::<Vec<_>>(),
        "scope_restricted": !scope.is_unrestricted(),
        "truncated": truncated,
        "coverage": if partial { "partial" } else { "indexed_scope" },
    });
    Ok(after.names.render(answer))
}

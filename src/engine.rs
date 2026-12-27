//! Query-time scoped graph investigation engine (Invariants B1, B2, B5, B7).
//! All intermediate maps, including repository dependency projections, die with each query.

use crate::auth::AuthorizedScope;
use crate::model::{
    env_get, is_valid_edge_kind, parse_scip_symbol, repo_id, service_id, symbol_join_key,
    symbol_package_key, Edge, EpistemicCoverage, Gap, LinchpinError, Operation, Result,
};
use crate::store::{ArtifactStore, PackageVersionsMap, SQLiteStore, Store};
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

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

fn decode_fixed(s: &str) -> String {
    let mut cur = s.to_string();
    for _ in 0..4 {
        let next = percent_decode_str(&cur).decode_utf8_lossy().into_owned();
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

fn is_evidence_row(r: &Value) -> bool {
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

/// Removes unauthorized targets, unauthorized provider entries in `pins`, denied `files`,
/// and denied-referencing or malformed gaps (Invariant B5).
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
                pins.retain(|provider, _| scope.allows_repo(provider));
            }
            if let Some(files) = t.get_mut("files").and_then(Value::as_object_mut) {
                files.retain(|k, _| node_allowed(k, scope, &denied_nodes));
            }
            if let Some(gaps) = t.get_mut("gaps").and_then(Value::as_array_mut) {
                gaps.retain(|g| {
                    serde_json::from_value::<Gap>(g.clone())
                        .is_ok_and(|gap| gap_allowed(&gap, scope, &denied_nodes, &denied_repos))
                });
            }
        }
    }
    data
}

fn check_bounds(depth: usize, limit: usize) -> Result<()> {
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
    use crate::model::NodeId;
    if scope.is_unrestricted() {
        return true;
    }
    if is_denied_node(node, denied_nodes) {
        return false;
    }
    match NodeId::parse(node) {
        NodeId::Repo(r) => scope.allowed_repos().is_some_and(|allowed| {
            allowed
                .iter()
                .any(|a| repo_id(a).ok().as_deref() == Some(r.as_str()))
        }),
        NodeId::File(f) => scope.allowed_repos().is_some_and(|allowed| {
            allowed.iter().any(|r| {
                repo_id(r).ok().is_some_and(|rid| {
                    f.starts_with(&format!("{}/", rid.replacen("repo:", "file:", 1)))
                })
            })
        }),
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
    if denied_repos
        .iter()
        .any(|r| r == &gap.target || decode_fixed(r) == target_dec)
        || !node_allowed(&gap.target, scope, denied_nodes)
        || !node_allowed(&target_dec, scope, denied_nodes)
    {
        return false;
    }
    let detail_dec = decode_fixed(&gap.detail);
    if denied_nodes.iter().chain(denied_repos.iter()).any(|d| {
        !d.is_empty() && (gap.detail.contains(d.as_str()) || detail_dec.contains(&decode_fixed(d)))
    }) {
        return false;
    }
    detail_tokens_allowed(&gap.detail, scope, denied_nodes)
        && detail_tokens_allowed(&detail_dec, scope, denied_nodes)
}

fn edge_allowed(edge: &Edge, scope: &AuthorizedScope, denied_nodes: &BTreeSet<String>) -> bool {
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

pub struct Investigation<'a> {
    pub store: &'a dyn Store,
    pub name: String,
    pub limit: usize,
    pub scope: &'a AuthorizedScope,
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
}

impl<'a> Investigation<'a> {
    /// Requires a verified `AuthorizedScope` (compile-time Invariant B5).
    pub fn open(
        store: &'a dyn Store,
        name: &str,
        limit: usize,
        scope: &'a AuthorizedScope,
    ) -> Result<Self> {
        let view = store.view(name)?;
        let raw_targets = view
            .get("targets")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let (denied_nodes, denied_repos) = denied_from_targets(&raw_targets, scope);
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
            for g in r
                .get("gaps")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Ok(gap) = serde_json::from_value::<Gap>(g.clone()) {
                    if gap_allowed(&gap, scope, &denied_nodes, &denied_repos) {
                        row_had_gap = true;
                        gaps.insert(gap);
                    }
                }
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
            } else if !row_had_gap {
                let target_name = r.get("target").and_then(Value::as_str).unwrap_or("unknown");
                let status_str = status.unwrap_or("missing");
                gaps.insert(Gap::new(
                    "UNINDEXED",
                    format!("{rname}:{target_name}"),
                    format!("target status is {status_str}"),
                ));
            }
        }
        for r in &kept {
            let src_repo = r.get("repo").and_then(Value::as_str).unwrap_or("");
            if let Some(pins) = r.get("pins").and_then(Value::as_object) {
                for (provider, sha_val) in pins {
                    let sha = sha_val.as_str().unwrap_or("");
                    if !scope.allows_repo(provider) {
                        gaps.insert(Gap::new(
                            "UNVERIFIED_BINDING",
                            src_repo,
                            "external dependency outside caller grant scope",
                        ));
                    } else if owners.get(provider).and_then(|o| o.as_deref()) != Some(sha) {
                        gaps.insert(Gap::new(
                            "PIN_MISMATCH",
                            src_repo,
                            format!("requires {provider}@{sha}"),
                        ));
                    }
                }
            }
        }
        Ok(Self {
            store,
            name: name.to_string(),
            limit,
            scope,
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
                .filter(|(_, e)| edge_allowed(e, self.scope, &self.denied_nodes))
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

    /// Roaring-bitmap-accelerated lookup for inbound `references` edges matching `symbol`'s
    /// versionless join key, always followed by full join-key byte post-check and `checked`.
    pub fn take_symbol_refs(
        &mut self,
        symbol: &str,
        count: Option<usize>,
    ) -> Result<Vec<(String, Edge)>> {
        let cand = self
            .store
            .candidate_ref_batches(&self.scip_batches, symbol)?;
        if cand.is_empty() {
            return Ok(Vec::new());
        }
        let want_key = symbol_join_key(symbol);
        let nodes = vec![symbol.to_string()];
        let rows = self.take(&nodes, true, Some(&["references"]), Some(&cand), count)?;
        // Explicit full-join-key post-check against hash collisions.
        let exact = rows
            .into_iter()
            .filter(|(_, e)| symbol_join_key(&e.dst) == want_key)
            .collect();
        Ok(exact)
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
                let is_namespace =
                    parse_scip_symbol(&sym).is_some_and(|p| p.descriptor.ends_with('/'));
                if is_namespace {
                    let pool: Vec<(String, Edge)> = if !exact.is_empty() {
                        exact
                    } else {
                        candidates
                            .into_iter()
                            .flat_map(BTreeMap::values)
                            .cloned()
                            .collect()
                    };
                    if let Some((first_bid, first_edge)) = pool.first() {
                        if pool.iter().all(|(b, _)| b == first_bid) {
                            self.definitions
                                .insert(sym, Some((first_bid.clone(), first_edge.clone())));
                            continue;
                        }
                    }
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
                    if edge_allowed(&x, self.scope, &self.denied_nodes) {
                        if let Some(v) = x.proof.get("provider_version").and_then(Value::as_str) {
                            versions.insert(v.to_string());
                        }
                    }
                }
                for (_, x) in outgoing {
                    if edge_allowed(&x, self.scope, &self.denied_nodes) {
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
                let source = &self.rows[bid];
                let provider = &self.rows[&owner_bid];
                let src_repo = source.get("repo").and_then(Value::as_str).unwrap_or("");
                let prov_repo = provider.get("repo").and_then(Value::as_str).unwrap_or("");
                let prov_commit = provider.get("commit").and_then(Value::as_str).unwrap_or("");
                let pinned_opt = source
                    .get("pins")
                    .and_then(Value::as_object)
                    .and_then(|p| p.get(prov_repo))
                    .and_then(Value::as_str);
                if src_repo != prov_repo && pinned_opt != Some(prov_commit) {
                    self.gaps.insert(Gap::new(
                        "UNVERIFIED_BINDING",
                        src_repo,
                        format!("no matching build pin for {prov_repo}@{prov_commit}"),
                    ));
                    return Ok(false);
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
        let source = &self.rows[bid];
        let provider = &self.rows[&owner_bid];
        let src_repo = source.get("repo").and_then(Value::as_str).unwrap_or("");
        let prov_repo = provider.get("repo").and_then(Value::as_str).unwrap_or("");
        let prov_commit = provider.get("commit").and_then(Value::as_str).unwrap_or("");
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
        let source = &self.rows[bid];
        let pinned_opt = source
            .get("pins")
            .and_then(Value::as_object)
            .and_then(|p| p.get(prov_repo))
            .and_then(Value::as_str);
        if src_repo != prov_repo && pinned_opt != Some(prov_commit) {
            self.gaps.insert(Gap::new(
                "UNVERIFIED_BINDING",
                src_repo,
                format!("no matching build pin for {prov_repo}@{prov_commit}"),
            ));
            return Ok(false);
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
            .filter(|(_, e)| edge_allowed(e, self.scope, &self.denied_nodes))
            .collect();
        if allowed.len() == 1 {
            return Ok(allowed.into_iter().next());
        }
        let exact: Vec<(String, Edge)> =
            allowed.into_iter().filter(|(_, e)| e.src == sym).collect();
        if exact.len() == 1 {
            return Ok(exact.into_iter().next());
        }
        Ok(None)
    }

    /// Return `(implementers, implemented_interfaces)` reachable transitively from `sym`
    /// via validated, scope-filtered `implements` edges (matched by versionless join key).
    pub fn related_implements(&mut self, sym: &str) -> Result<(Vec<String>, Vec<String>)> {
        let root_key = symbol_join_key(sym);
        let bfs = |work: &mut Self, reverse: bool| -> Result<Vec<String>> {
            let mut visited_keys = BTreeSet::from([root_key.clone()]);
            let mut frontier = vec![sym.to_string()];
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
        let implementers = bfs(self, true)?;
        let interfaces = bfs(self, false)?;
        Ok((implementers, interfaces))
    }

    pub fn checked(&mut self, facts: Vec<(String, Edge)>) -> Result<Vec<(String, Edge)>> {
        let filtered: Vec<(String, Edge)> = facts
            .into_iter()
            .filter(|(_, e)| edge_allowed(e, self.scope, &self.denied_nodes))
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
        let refs = if reverse {
            let defs = self.take(&fvec, true, Some(&["defined_in"]), Some(&selected), None)?;
            let symbols: BTreeSet<String> = defs.into_iter().map(|(_, e)| e.src).collect();
            let mut gathered = Vec::new();
            for sym in symbols {
                gathered.extend(self.take_symbol_refs(&sym, None)?);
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
                .any(|(_, e)| edge_allowed(&e, self.scope, &self.denied_nodes))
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
        if !node_allowed(n, self.scope, &self.denied_nodes) {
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
            if gap_allowed(&g, self.scope, &self.denied_nodes, &self.denied_repos) {
                self.gaps.insert(g);
            }
        }
        EpistemicCoverage::from_state(self.gaps.is_empty(), self.truncated)
    }

    pub fn summary(&mut self) -> Value {
        let cov = self.coverage();
        let gaps: Vec<&Gap> = self.gaps.iter().collect();
        let mut obj = json!({
            "view": self.name,
            "truncated": self.truncated,
            "coverage": cov.as_str(),
            "gaps": gaps,
        });
        if let Some(exec) = self.store.execution_stats() {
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
                edges.push(edge_to_json(&bid, &e, row));
                edge_pairs.push((e.src.clone(), e.dst.clone()));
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
    let one = req.op.is_one_hop();
    let projection = req.node.starts_with("repo:")
        && req.to.is_none_or(|t| t.starts_with("repo:"))
        && req.kinds.is_none_or(|ks| ks == ["repo_depends_on"]);
    if req.kinds.is_some_and(|ks| ks.contains(&"repo_depends_on")) && !projection {
        return Err(LinchpinError::Usage(
            "use repo_depends_on alone between repository nodes".to_string(),
        ));
    }
    let mut roots = if work.exists(req.node)? {
        vec![req.node.to_string()]
    } else {
        Vec::new()
    };
    if let Some(dest) = req.to {
        if !work.exists(dest)? {
            roots.clear();
        }
    }
    let opts = WalkOptions {
        reverse: req.op.is_reverse(),
        depth: if one { 1 } else { req.depth },
        kinds: req.kinds,
        to: req.to,
        projection,
        one_hop: one,
    };
    let mut result = work.walk(&roots, &opts)?;
    result["op"] = json!(req.op.as_str());
    result["node"] = json!(req.node);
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
    Ok(result)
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
    let rid = repo_id(repo)?;
    let mut before = Investigation::open(store, base_view, limit, scope)?;
    let mut after = Investigation::open(store, head_view, limit, scope)?;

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
    if changed.is_empty() && semantic_inputs(&before) != semantic_inputs(&after) {
        after.gaps.insert(Gap::new(
            "INPUTS_CHANGED",
            repo,
            "build inputs changed without a source edit, recheck all indexed files",
        ));
        changed = all_files.into_iter().collect();
    }

    let impact = |w: &mut Investigation<'_>, files: &BTreeMap<String, String>| -> Result<Value> {
        let roots: Vec<String> = changed
            .iter()
            .filter(|f| files.contains_key(*f))
            .cloned()
            .collect();
        if roots.len() > limit {
            w.truncated = true;
        }
        let bounded: Vec<String> = roots.into_iter().take(limit).collect();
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
    let pre = impact(&mut before, &a)?;
    let post = impact(&mut after, &b)?;

    let mut consumers = BTreeSet::new();
    for res in [&pre, &post] {
        for e in res["edges"].as_array().into_iter().flatten() {
            if matches!(
                e.get("kind").and_then(Value::as_str),
                Some("references" | "implements")
            ) {
                if let Some(r) = e.get("repo").and_then(Value::as_str) {
                    if r != repo {
                        consumers.insert(r.to_string());
                    }
                }
            }
        }
    }
    let truncated =
        pre["truncated"].as_bool().unwrap_or(false) || post["truncated"].as_bool().unwrap_or(false);
    let partial =
        pre["coverage"].as_str() == Some("partial") || post["coverage"].as_str() == Some("partial");
    Ok(json!({
        "repo": repo,
        "changed": changed,
        "base": pre,
        "head": post,
        "impacted_repos": consumers.into_iter().collect::<Vec<_>>(),
        "truncated": truncated,
        "coverage": if partial { "partial" } else { "indexed_scope" },
    }))
}

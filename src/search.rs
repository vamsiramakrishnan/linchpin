//! Search discovery (SCIP definitions or optional Zoekt) and exact cursor reference resolution.

use crate::auth::AuthorizedScope;
use crate::engine::Investigation;
use crate::model::{canonical, env_get, file_id, repo_id, Edge, Gap, LinchpinError, Result};
use crate::store::Store;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::time::Duration;

const SCAN_BUDGET: usize = 10_000;
const REFS_SCAN_BUDGET: usize = 500_000;
const MAX_ZOEKT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RefsCursorKey {
    pub file: String,
    pub line: i64,
    pub column: i64,
    pub end_line: i64,
    pub end_column: i64,
    pub symbol: String,
    pub repo: String,
    pub target: String,
    pub commit: String,
}

impl RefsCursorKey {
    fn from_loc(loc: &Value) -> Self {
        Self {
            file: loc["file"].as_str().unwrap_or("").to_string(),
            line: loc["line"].as_i64().unwrap_or(0),
            column: loc["column"].as_i64().unwrap_or(0),
            end_line: loc["end_line"].as_i64().unwrap_or(0),
            end_column: loc["end_column"].as_i64().unwrap_or(0),
            symbol: loc["symbol"].as_str().unwrap_or("").to_string(),
            repo: loc["repo"].as_str().unwrap_or("").to_string(),
            target: loc["target"].as_str().unwrap_or("").to_string(),
            commit: loc["commit"].as_str().unwrap_or("").to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalRefsCursorPayload {
    view: String,
    query_key: String,
    last: RefsCursorKey,
}

fn encode_local_refs_cursor(resolved_view: &str, query_key: &str, last: &RefsCursorKey) -> String {
    let payload = LocalRefsCursorPayload {
        view: resolved_view.to_string(),
        query_key: query_key.to_string(),
        last: last.clone(),
    };
    format!(
        "v1.{}",
        URL_SAFE_NO_PAD.encode(canonical(&payload).as_bytes())
    )
}

fn decode_local_refs_cursor(
    cursor: &str,
    resolved_view: &str,
    expected_query_key: &str,
) -> Result<RefsCursorKey> {
    let bad = || LinchpinError::Usage("invalid or mismatched refs cursor".to_string());
    let encoded = cursor.strip_prefix("v1.").ok_or_else(bad)?;
    if encoded.is_empty() {
        return Err(bad());
    }
    let decoded = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| bad())?;
    let payload: LocalRefsCursorPayload = serde_json::from_slice(&decoded).map_err(|_| bad())?;
    if payload.view != resolved_view || payload.query_key != expected_query_key {
        return Err(bad());
    }
    Ok(payload.last)
}

pub fn encoding_name(code: i64) -> &'static str {
    match code {
        1 => "utf-8",
        2 => "utf-16",
        3 => "utf-32",
        _ => "unknown",
    }
}

fn location(work: &Investigation<'_>, bid: &str, edge: &Edge) -> Value {
    let row = &work.rows[bid];
    let p = &edge.proof;
    let range = p["range"].as_array();
    let r = |i: usize| {
        range
            .and_then(|a| a.get(i))
            .and_then(Value::as_i64)
            .unwrap_or(0)
    };
    let enc = p
        .get("position_encoding")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    json!({
        "repo": row["repo"],
        "target": row["target"],
        "commit": row["commit"],
        "file": p["path"],
        "line": r(0) + 1,
        "column": r(1) + 1,
        "end_line": r(2) + 1,
        "end_column": r(3) + 1,
        "encoding": encoding_name(enc),
    })
}

fn search_definitions(
    work: &mut Investigation<'_>,
    bids: &[String],
    text: &str,
) -> Result<Vec<Value>> {
    let mut files: BTreeSet<String> = BTreeSet::new();
    for bid in bids {
        if let Some(fmap) = work.rows[bid].get("files").and_then(Value::as_object) {
            files.extend(fmap.keys().cloned());
        }
    }
    let mut file_vec: Vec<String> = files.into_iter().collect();
    if file_vec.len() > SCAN_BUDGET {
        work.truncated = true;
        file_vec.truncate(SCAN_BUDGET);
    }
    let defs = work.take(
        &file_vec,
        true,
        Some(&["defined_in"]),
        Some(bids),
        Some(SCAN_BUDGET),
    )?;
    let needle = text.to_ascii_lowercase();
    let mut candidates: Vec<(usize, String, Edge)> = Vec::new();
    for (bid, edge) in defs {
        let value = edge.src.to_ascii_lowercase();
        let range = edge.proof.get("range").and_then(Value::as_array);
        let non_empty = range.is_some_and(|r| r.len() == 4 && (&r[0], &r[1]) != (&r[2], &r[3]));
        if non_empty {
            if let Some(pos) = value.rfind(&needle) {
                let rank = value.len() - pos;
                candidates.push((rank, bid, edge));
            }
        }
    }
    candidates.sort_by(|a, b| {
        let ra =
            a.2.proof
                .get("range")
                .map(|v| v.to_string())
                .unwrap_or_default();
        let rb =
            b.2.proof
                .get("range")
                .map(|v| v.to_string())
                .unwrap_or_default();
        (a.0, &a.2.src, &a.2.dst, ra, &a.1).cmp(&(b.0, &b.2.src, &b.2.dst, rb, &b.1))
    });
    if candidates.len() > work.limit {
        work.truncated = true;
        candidates.truncate(work.limit);
    }
    Ok(candidates
        .into_iter()
        .map(|(_, b, e)| {
            let mut loc = location(work, &b, &e);
            loc["symbol"] = json!(e.src);
            loc
        })
        .collect())
}

pub(crate) fn ts_constructor_symbol(sym: &str) -> Option<String> {
    let parsed = crate::model::parse_scip_symbol(sym)?;
    if parsed.scheme == "scip-typescript"
        && parsed.descriptor.ends_with('#')
        && !parsed.descriptor.contains("typeLiteral")
    {
        Some(format!("{sym}`<constructor>`()."))
    } else {
        None
    }
}

pub fn resolve_refs(
    work: &mut Investigation<'_>,
    bids: &[String],
    repo: &str,
    file: &str,
    line: usize,
    column: usize,
    encoding: Option<&str>,
) -> Result<Option<Value>> {
    resolve_refs_paged(work, bids, repo, file, line, column, encoding, None, "", "")
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_refs_paged(
    work: &mut Investigation<'_>,
    bids: &[String],
    repo: &str,
    file: &str,
    line: usize,
    column: usize,
    encoding: Option<&str>,
    after: Option<&RefsCursorKey>,
    resolved_view: &str,
    query_key: &str,
) -> Result<Option<Value>> {
    if line < 1 || column < 1 {
        return Err(LinchpinError::Usage(
            "line and column must be positive".to_string(),
        ));
    }
    let node = file_id(repo, file)?;
    let present = bids.iter().any(|b| {
        work.rows[b]
            .get("files")
            .and_then(Value::as_object)
            .is_some_and(|m| m.contains_key(&node))
    });
    if !present {
        work.gaps.insert(Gap::new(
            "UNINDEXED",
            node,
            "file absent from indexed targets",
        ));
        return Ok(None);
    }
    let mut facts = work.take(
        std::slice::from_ref(&node),
        true,
        Some(&["defined_in"]),
        Some(bids),
        Some(REFS_SCAN_BUDGET),
    )?;
    facts.extend(work.take(
        std::slice::from_ref(&node),
        false,
        Some(&["references"]),
        Some(bids),
        Some(REFS_SCAN_BUDGET),
    )?);
    if work.truncated {
        work.gaps.insert(Gap::new(
            "POSITION_BUDGET",
            node,
            "cannot prove an unambiguous position",
        ));
        return Ok(None);
    }
    let encodings: BTreeSet<&'static str> = facts
        .iter()
        .map(|(_, e)| {
            encoding_name(
                e.proof
                    .get("position_encoding")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
            )
        })
        .collect();
    if !facts.is_empty()
        && (encodings.contains("unknown")
            || encodings.len() != 1
            || encoding.is_some_and(|req| !encodings.contains(req)))
    {
        work.gaps.insert(Gap::new(
            "POSITION_ENCODING",
            node,
            "unknown, conflicting or mismatched code units",
        ));
        return Ok(None);
    }
    let cursor = (line as i64 - 1, column as i64 - 1);
    let mut anchors = Vec::new();
    let mut symbols = BTreeSet::new();
    for (bid, edge) in facts {
        let Some(r) = edge.proof.get("range").and_then(Value::as_array) else {
            continue;
        };
        if r.len() != 4 {
            continue;
        }
        let start = (r[0].as_i64().unwrap_or(-1), r[1].as_i64().unwrap_or(-1));
        let end = (r[2].as_i64().unwrap_or(-1), r[3].as_i64().unwrap_or(-1));
        if start <= cursor && cursor < end {
            let sym = if edge.kind == "defined_in" {
                edge.src.clone()
            } else {
                edge.dst.clone()
            };
            symbols.insert(sym);
            anchors.push((bid, edge));
        }
    }
    let sym_len = symbols.len();
    if sym_len == 0 {
        work.gaps.insert(Gap::new(
            "NO_INDEXED_OCCURRENCE",
            node,
            format!("0 global symbols at {line},{column}"),
        ));
        return Ok(None);
    }
    let anchor_count = anchors.len();
    if work.checked(anchors)?.len() != anchor_count {
        return Ok(None);
    }
    let allowed_symbols: Vec<String> = symbols
        .into_iter()
        .filter(|sym| crate::engine::node_allowed(sym, &work.scope, &work.denied_nodes))
        .collect();
    if allowed_symbols.is_empty() {
        work.gaps.insert(Gap::new(
            "NO_INDEXED_OCCURRENCE",
            node,
            format!("0 global symbols at {line},{column}"),
        ));
        return Ok(None);
    }
    let sym_set: BTreeSet<String> = allowed_symbols.iter().cloned().collect();
    work.resolve(&sym_set)?;

    let mut symbols_out = Vec::with_capacity(allowed_symbols.len());
    let mut rows_out: Vec<(RefsCursorKey, Value)> = Vec::new();
    let mut seen_refs: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    for symbol in &allowed_symbols {
        let def_loc = work
            .definitions
            .get(symbol)
            .and_then(|opt| opt.as_ref())
            .map(|(b, e)| location(work, b, e))
            .unwrap_or(Value::Null);
        symbols_out.push(json!({
            "symbol": symbol,
            "definition": def_loc,
        }));
        if crate::model::parse_scip_symbol(symbol).is_some_and(|p| p.scheme == "scip-typescript") {
            if let Some(Some((def_bid, def_edge))) = work.definitions.get(symbol).cloned() {
                let defs_raw = work.store.lookup(
                    &work.scip_batches,
                    std::slice::from_ref(symbol),
                    false,
                    Some(&["defined_in"]),
                    64,
                )?;
                let same_file_defs: Vec<(String, Edge)> = defs_raw
                    .into_iter()
                    .filter(|(b, e)| {
                        *b == def_bid
                            && e.src == *symbol
                            && e.dst == def_edge.dst
                            && crate::engine::edge_allowed(e, &work.scope, &work.denied_nodes)
                    })
                    .collect();
                if same_file_defs.len() > 1 {
                    for (b, e) in same_file_defs {
                        if let Some(arr) = e.proof.get("range").and_then(Value::as_array) {
                            if arr.len() == 4 {
                                let start =
                                    (arr[0].as_i64().unwrap_or(-1), arr[1].as_i64().unwrap_or(-1));
                                let end =
                                    (arr[2].as_i64().unwrap_or(-1), arr[3].as_i64().unwrap_or(-1));
                                if start <= cursor && cursor < end {
                                    continue;
                                }
                            }
                        }
                        let rkey = e
                            .proof
                            .get("range")
                            .map(|v| v.to_string())
                            .unwrap_or_default();
                        if !seen_refs.insert((b.clone(), e.dst.clone(), symbol.clone(), rkey)) {
                            continue;
                        }
                        let mut loc = location(work, &b, &e);
                        loc["symbol"] = json!(symbol);
                        loc["relation"] = json!("overload");
                        rows_out.push((RefsCursorKey::from_loc(&loc), loc));
                    }
                }
            }
        }
        let raw_refs = work.take_symbol_refs(symbol, Some(REFS_SCAN_BUDGET))?;
        let refs = work.checked(raw_refs)?;
        for (b, e) in refs {
            let rkey = e
                .proof
                .get("range")
                .map(|v| v.to_string())
                .unwrap_or_default();
            if !seen_refs.insert((b.clone(), e.src.clone(), symbol.clone(), rkey)) {
                continue;
            }
            let mut loc = location(work, &b, &e);
            loc["symbol"] = json!(symbol);
            rows_out.push((RefsCursorKey::from_loc(&loc), loc));
        }

        let is_type = crate::model::parse_scip_symbol(symbol)
            .is_some_and(|p| p.descriptor.ends_with('#'))
            || symbol.ends_with('#');
        if let Some(ctor_sym) = ts_constructor_symbol(symbol) {
            let ctor_raw = work.take_symbol_refs(&ctor_sym, Some(REFS_SCAN_BUDGET))?;
            if !ctor_raw.is_empty() {
                let eff_owner = work.lookup_def_owner(&ctor_sym)?.or_else(|| {
                    work.definitions
                        .get(symbol)
                        .and_then(|o| o.as_ref())
                        .cloned()
                });
                if let Some(owner) = eff_owner {
                    for (_, e) in &ctor_raw {
                        if crate::engine::edge_allowed(e, &work.scope, &work.denied_nodes) {
                            work.definitions
                                .entry(e.dst.clone())
                                .or_insert_with(|| Some(owner.clone()));
                        }
                    }
                }
                for (b, e) in work.checked(ctor_raw)? {
                    let rkey = e
                        .proof
                        .get("range")
                        .map(|v| v.to_string())
                        .unwrap_or_default();
                    if !seen_refs.insert((b.clone(), e.src.clone(), e.dst.clone(), rkey)) {
                        continue;
                    }
                    let mut loc = location(work, &b, &e);
                    loc["symbol"] = json!(e.dst);
                    loc["relation"] = json!("constructor");
                    rows_out.push((RefsCursorKey::from_loc(&loc), loc));
                }
            }
        }
        let (implementers, implemented_ifaces) = work.related_implements(symbol)?;
        let mut related_seen = BTreeSet::new();
        for rel_sym in implementers.into_iter().chain(implemented_ifaces) {
            let rjk = crate::model::symbol_join_key(&rel_sym);
            if !related_seen.insert(rjk) {
                continue;
            }
            if let Some((def_bid, def_edge)) = work.lookup_def_owner(&rel_sym)? {
                let dkey = def_edge
                    .proof
                    .get("range")
                    .map(|v| v.to_string())
                    .unwrap_or_default();
                if seen_refs.insert((def_bid.clone(), def_edge.dst.clone(), rel_sym.clone(), dkey))
                {
                    let mut loc = location(work, &def_bid, &def_edge);
                    loc["symbol"] = json!(rel_sym);
                    loc["relation"] = json!("implements");
                    rows_out.push((RefsCursorKey::from_loc(&loc), loc));
                }
            }
            if !is_type {
                let rel_raw = work.take_symbol_refs(&rel_sym, Some(REFS_SCAN_BUDGET))?;
                let rel_checked = work.checked(rel_raw)?;
                for (b, e) in rel_checked {
                    let rkey = e
                        .proof
                        .get("range")
                        .map(|v| v.to_string())
                        .unwrap_or_default();
                    if !seen_refs.insert((b.clone(), e.src.clone(), rel_sym.clone(), rkey)) {
                        continue;
                    }
                    let mut loc = location(work, &b, &e);
                    loc["symbol"] = json!(rel_sym);
                    loc["relation"] = json!("implements");
                    rows_out.push((RefsCursorKey::from_loc(&loc), loc));
                }
            }
        }
        work.missing_impl_gaps(symbol, &related_seen)?;
        work.skipped_file_gaps(symbol)?;
        work.ts_structural_gaps(symbol)?;
    }
    let mut reached_repos: BTreeSet<String> = BTreeSet::new();
    if work.repos.contains_key(&repo_id(repo)?) {
        reached_repos.insert(repo.to_string());
    }
    for sym in &allowed_symbols {
        if let Some(Some((def_bid, _))) = work.definitions.get(sym) {
            if let Some(rname) = work
                .rows
                .get(def_bid)
                .and_then(|r| r.get("repo"))
                .and_then(Value::as_str)
            {
                if !rname.starts_with('@') {
                    reached_repos.insert(rname.to_string());
                }
            }
        }
    }
    work.check_pins_reaching(&reached_repos)?;
    rows_out.sort_by(|a, b| a.0.cmp(&b.0));
    rows_out.dedup_by(|a, b| a.0 == b.0);
    if let Some(k) = after {
        rows_out.retain(|(rk, _)| rk > k);
    }
    let has_more = rows_out.len() > work.limit;
    let next_cursor = if has_more {
        rows_out.truncate(work.limit);
        rows_out
            .last()
            .map(|(last_key, _)| encode_local_refs_cursor(resolved_view, query_key, last_key))
    } else {
        None
    };
    let results: Vec<Value> = rows_out.into_iter().map(|(_, loc)| loc).collect();
    Ok(Some(json!({
        "symbols": symbols_out,
        "results": results,
        "next_cursor": next_cursor,
    })))
}

async fn query_zoekt(
    work: &mut Investigation<'_>,
    targets: &[Value],
    text: &str,
) -> Result<Vec<Value>> {
    let zerr = || LinchpinError::Io("Zoekt search failed, check the service and query".to_string());
    let bad = || LinchpinError::Usage("unexpected Zoekt response".to_string());
    let base = env_get("ZOEKT").unwrap_or_else(|| "http://127.0.0.1:6070".to_string());
    let url = format!("{}/api/search", base.trim_end_matches('/'));
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| LinchpinError::Io(format!("Zoekt client error: {e}")))?;
    let resp = client
        .post(&url)
        .json(&json!({"Q": text, "Opts": {"MaxDocDisplayCount": work.limit + 1}}))
        .send()
        .await
        .map_err(|_| zerr())?;
    if !resp.status().is_success() {
        return Err(zerr());
    }
    let bytes = resp.bytes().await.map_err(|_| zerr())?;
    if bytes.len() > MAX_ZOEKT_BYTES {
        return Err(LinchpinError::Usage(
            "Zoekt reply exceeds 2 MiB, narrow the query".to_string(),
        ));
    }
    let body: Value = serde_json::from_slice(&bytes).map_err(|_| bad())?;
    let result = body.get("Result").ok_or_else(bad)?;
    let files = result
        .get("Files")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if result.get("FileCount").and_then(Value::as_u64).unwrap_or(0) as usize > work.limit
        || files.len() > work.limit
    {
        work.truncated = true;
    }
    if result.get("Crashes").and_then(Value::as_i64).unwrap_or(0) > 0
        || result
            .get("FilesSkippedDueToCancellation")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            > 0
    {
        work.gaps.insert(Gap::new(
            "INCOMPLETE_TEXT",
            work.name.clone(),
            "Zoekt reported a crash or cancellation",
        ));
    }
    let wanted: std::collections::BTreeMap<String, String> = targets
        .iter()
        .filter_map(|r| {
            Some((
                work.names.name(r.get("repo")?.as_str()?),
                r.get("commit")?.as_str()?.to_string(),
            ))
        })
        .collect();
    let mut hits = Vec::new();
    for f in files {
        let (Some(repo), Some(want_sha)) = (
            f.get("Repository").and_then(Value::as_str),
            f.get("Repository")
                .and_then(Value::as_str)
                .and_then(|r| wanted.get(r)),
        ) else {
            continue;
        };
        if f.get("Version").and_then(Value::as_str) != Some(want_sha.as_str()) {
            work.gaps.insert(Gap::new(
                "STALE_TEXT",
                repo,
                "Zoekt revision differs from selected commit",
            ));
            continue;
        }
        let line = f
            .get("LineMatches")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|m| m.get("FileName").and_then(Value::as_bool) != Some(true))
            .filter_map(|m| m.get("LineNumber").and_then(Value::as_i64))
            .min();
        hits.push(json!({"repo": work.names.key(repo), "commit": want_sha, "file": f.get("FileName").and_then(Value::as_str).unwrap_or(""), "line": line}));
    }
    hits.truncate(work.limit);
    Ok(hits)
}

fn finalize_summary(work: &mut Investigation<'_>, zoekt: bool, mode: &str, data: Value) -> Value {
    let mut out = work.summary();
    if let Some(obj) = out.as_object_mut() {
        obj.remove("execution");
        if zoekt && obj.get("coverage").and_then(Value::as_str) == Some("indexed_scope") {
            obj.insert("coverage".to_string(), json!("discovery_only"));
        }
        if let Some(gaps) = obj.get_mut("gaps").and_then(Value::as_array_mut) {
            if gaps.len() > 10 {
                let omitted = gaps.len() - 10;
                gaps.truncate(10);
                obj.insert("omitted_gaps".to_string(), json!(omitted));
            }
        }
        obj.insert("mode".to_string(), json!(mode));
        if let Some(dmap) = data.as_object() {
            for (k, v) in dmap {
                obj.insert(k.clone(), v.clone());
            }
        }
    }
    work.names.render(out)
}

fn indexed_bids(targets: &[Value]) -> Vec<String> {
    targets
        .iter()
        .filter(|r| r.get("status").and_then(Value::as_str) == Some("indexed"))
        .filter_map(|r| r.get("batch").and_then(Value::as_str).map(String::from))
        .collect()
}

/// Open the view and select targets. A named repo comes back as its key.
fn prepare_search<'a>(
    store: &'a dyn Store,
    view: &str,
    text: &str,
    repo: Option<&str>,
    limit: usize,
    scope: &AuthorizedScope,
) -> Result<(Investigation<'a>, Option<String>, Vec<Value>)> {
    if !(1..=200).contains(&limit) {
        return Err(LinchpinError::Usage("limit must be 1..200".to_string()));
    }
    if text.trim().is_empty() || text.len() > 1024 {
        return Err(LinchpinError::Usage(
            "search needs 1..1024 nonblank characters".to_string(),
        ));
    }
    let mut work = Investigation::open(store, view, limit, scope)?;
    let repo = repo.map(|r| work.names.key(r));
    let targets: Vec<Value> = match repo.as_deref() {
        Some(r) => work.repos.get(&repo_id(r)?).cloned().unwrap_or_default(),
        None => work.repos.values().flatten().cloned().collect(),
    };
    if targets.is_empty() {
        work.gaps.insert(Gap::new(
            "UNINDEXED",
            repo.as_deref().unwrap_or(view),
            "no selected repositories",
        ));
    }
    Ok((work, repo, targets))
}

pub fn run_search(
    store: &dyn Store,
    view: &str,
    text: &str,
    repo: Option<&str>,
    limit: usize,
    scope: &AuthorizedScope,
) -> Result<Value> {
    let (mut work, repo, targets) = prepare_search(store, view, text, repo, limit, scope)?;
    let results = if targets.is_empty() {
        Vec::new()
    } else {
        search_definitions(&mut work, &indexed_bids(&targets), text)?
    };
    let mut reached_repos: BTreeSet<String> = BTreeSet::new();
    if let Some(r) = repo {
        if work.repos.contains_key(&repo_id(&r)?) {
            reached_repos.insert(r);
        }
    }
    for hit in &results {
        if let Some(rname) = hit.get("repo").and_then(Value::as_str) {
            if !rname.starts_with('@') {
                reached_repos.insert(rname.to_string());
            }
        }
    }
    work.check_pins_reaching(&reached_repos)?;
    Ok(finalize_summary(
        &mut work,
        false,
        "definitions",
        json!({"results": results}),
    ))
}

pub async fn run_zoekt_search(
    store: &dyn Store,
    view: &str,
    text: &str,
    repo: Option<&str>,
    limit: usize,
    scope: &AuthorizedScope,
) -> Result<Value> {
    let (mut work, repo, targets) = prepare_search(store, view, text, repo, limit, scope)?;
    let results = if targets.is_empty() {
        Vec::new()
    } else {
        query_zoekt(&mut work, &targets, text).await?
    };
    let mut reached_repos: BTreeSet<String> = BTreeSet::new();
    if let Some(r) = repo {
        if work.repos.contains_key(&repo_id(&r)?) {
            reached_repos.insert(r);
        }
    }
    for hit in &results {
        if let Some(rname) = hit.get("repo").and_then(Value::as_str) {
            if !rname.starts_with('@') {
                reached_repos.insert(rname.to_string());
            }
        }
    }
    work.check_pins_reaching(&reached_repos)?;
    Ok(finalize_summary(
        &mut work,
        true,
        "zoekt",
        json!({"results": results}),
    ))
}

pub struct RefsRequest<'a> {
    pub view: &'a str,
    pub repo: &'a str,
    pub file: &'a str,
    pub line: usize,
    pub column: usize,
    pub encoding: Option<&'a str>,
    pub limit: usize,
    pub cursor: Option<&'a str>,
}

pub fn run_refs(
    store: &dyn Store,
    req: &RefsRequest<'_>,
    scope: &AuthorizedScope,
) -> Result<Value> {
    if req.line == 0 || req.column == 0 {
        return Err(LinchpinError::Usage(
            "line and column must be >= 1".to_string(),
        ));
    }
    if !(1..=200).contains(&req.limit) {
        return Err(LinchpinError::Usage("limit must be 1..200".to_string()));
    }
    if req
        .encoding
        .is_some_and(|e| !matches!(e, "utf-8" | "utf-16" | "utf-32"))
    {
        return Err(LinchpinError::Usage(
            "encoding must be utf-8, utf-16, or utf-32".to_string(),
        ));
    }
    let resolved_view = store.resolve_view_name(req.view)?;
    let query_key = crate::model::digest(&json!([
        req.repo,
        req.file,
        req.line,
        req.column,
        req.encoding
    ]));
    let after = req
        .cursor
        .map(|c| decode_local_refs_cursor(c, &resolved_view, &query_key))
        .transpose()?;
    let mut work = Investigation::open(store, req.view, req.limit, scope)?;
    let repo = work.names.key(req.repo);
    let targets = work
        .repos
        .get(&repo_id(&repo)?)
        .cloned()
        .unwrap_or_default();
    let data = if targets.is_empty() {
        work.gaps
            .insert(Gap::new("UNINDEXED", &repo, "no selected repositories"));
        json!({"symbols": [], "results": [], "next_cursor": Value::Null})
    } else {
        resolve_refs_paged(
            &mut work,
            &indexed_bids(&targets),
            &repo,
            req.file,
            req.line,
            req.column,
            req.encoding,
            after.as_ref(),
            &resolved_view,
            &query_key,
        )?
        .unwrap_or_else(|| json!({"symbols": [], "results": [], "next_cursor": Value::Null}))
    };
    Ok(finalize_summary(&mut work, false, "references", data))
}

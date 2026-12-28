//! Two-axis presubmit selection separating check execution health from epistemic coverage.

use crate::auth::AuthorizedScope;
use crate::checks::{load_plan_bytes, run_selected_in, runs_dir, CheckSpec};
use crate::engine::diff;
use crate::model::{sha256_hex, LinchpinError, Result};
use crate::repos::canonical_name;
use crate::store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PresubmitPolicy {
    pub mandatory: Vec<String>,
    pub fallback: Vec<String>,
    pub repos: BTreeMap<String, Vec<String>>,
}

fn validate_entry(names: &[String]) -> Result<()> {
    if names.is_empty() || names.iter().any(|n| n.trim().is_empty()) {
        return Err(LinchpinError::Usage(
            "each policy entry needs a nonempty list of check names".to_string(),
        ));
    }
    let uniq: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    if uniq.len() != names.len() {
        return Err(LinchpinError::Usage(
            "duplicate check in policy entry".to_string(),
        ));
    }
    Ok(())
}

type LoadedPolicy = (PresubmitPolicy, String, String, BTreeMap<String, CheckSpec>);

pub fn policy_from_bytes(policy_raw: &[u8], plan_raw: &[u8]) -> Result<LoadedPolicy> {
    let text = std::str::from_utf8(policy_raw)
        .map_err(|e| LinchpinError::Usage(format!("policy is not valid UTF-8: {e}")))?;
    let val: toml::Value = toml::from_str(text)
        .map_err(|e| LinchpinError::Usage(format!("invalid policy TOML: {e}")))?;
    let tbl = val.as_table().ok_or_else(|| {
        LinchpinError::Usage("expected mandatory, fallback and [repos]".to_string())
    })?;
    let keys: BTreeSet<&str> = tbl.keys().map(String::as_str).collect();
    if keys != BTreeSet::from(["mandatory", "fallback", "repos"]) {
        return Err(LinchpinError::Usage(
            "expected mandatory, fallback and [repos]".to_string(),
        ));
    }
    let policy: PresubmitPolicy = toml::from_str(text)
        .map_err(|e| LinchpinError::Usage(format!("invalid policy schema: {e}")))?;
    if policy.repos.is_empty() || policy.repos.keys().any(|k| k.trim().is_empty()) {
        return Err(LinchpinError::Usage(
            "expected explicit repository mappings".to_string(),
        ));
    }
    validate_entry(&policy.mandatory)?;
    validate_entry(&policy.fallback)?;
    let mut all_names: Vec<String> = Vec::new();
    let mut push_unique = |n: &str| {
        if !all_names.iter().any(|x| x == n) {
            all_names.push(n.to_string());
        }
    };
    for n in policy.mandatory.iter().chain(&policy.fallback) {
        push_unique(n);
    }
    for names in policy.repos.values() {
        validate_entry(names)?;
        for n in names {
            push_unique(n);
        }
    }
    let (plan_sha, specs) = load_plan_bytes(plan_raw, &all_names)?;
    Ok((policy, sha256_hex(policy_raw), plan_sha, specs))
}

pub fn policy_for(policy_path: &Path, plan_path: &Path) -> Result<LoadedPolicy> {
    policy_from_bytes(&fs::read(policy_path)?, &fs::read(plan_path)?)
}

pub fn select(
    diff_result: &Value,
    policy: &PresubmitPolicy,
) -> (Vec<String>, BTreeMap<String, Vec<String>>, Vec<String>) {
    let mut order: Vec<String> = Vec::new();
    let mut reasons: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut fallback_reasons = Vec::new();
    let mut include = |names: &[String], why: &str| {
        for n in names {
            if !reasons.contains_key(n) {
                order.push(n.clone());
            }
            reasons.entry(n.clone()).or_default().push(why.to_string());
        }
    };
    include(&policy.mandatory, "mandatory");
    let mut repos_seen: Vec<String> = Vec::new();
    if let Some(r) = diff_result.get("repo").and_then(Value::as_str) {
        repos_seen.push(r.to_string());
    }
    let impacted_key = if diff_result.get("immediate_impact").is_some() {
        "immediate_impact"
    } else {
        "impacted_repos"
    };
    for r in diff_result
        .get(impacted_key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        if !repos_seen.iter().any(|x| x == r) {
            repos_seen.push(r.to_string());
        }
    }
    for repo in repos_seen {
        let mut mapped = policy
            .repos
            .iter()
            .filter(|(name, _)| canonical_name(name) == canonical_name(&repo))
            .peekable();
        if mapped.peek().is_none() {
            fallback_reasons.push(format!("unmapped:{repo}"));
        }
        for (_, checks) in mapped {
            include(checks, &repo);
        }
    }
    if diff_result.get("coverage").and_then(Value::as_str) != Some("indexed_scope") {
        fallback_reasons.push("incomplete".to_string());
    }
    let truncated = diff_result
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let bounded = ["base", "head"].iter().any(|side| {
        diff_result
            .pointer(&format!("/{side}/frontier_remaining"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    });
    if truncated || bounded {
        fallback_reasons.push("bounded".to_string());
    }
    if diff_result
        .get("changed")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty)
    {
        fallback_reasons.push("no_indexed_change".to_string());
    }
    if !fallback_reasons.is_empty() {
        include(&policy.fallback, "fallback");
    }
    (order, reasons, fallback_reasons)
}

pub struct PresubmitRequest<'a> {
    pub base: &'a str,
    pub head: &'a str,
    pub repo: &'a str,
    pub policy_path: &'a Path,
    pub plan_path: &'a Path,
    pub execute: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn run_presubmit_from_bytes_in(
    store: &dyn Store,
    base: &str,
    head: &str,
    repo: &str,
    policy_raw: &[u8],
    plan_raw: &[u8],
    execute: bool,
    scope: &AuthorizedScope,
    runs_root: &Path,
) -> Result<Value> {
    let (policy, policy_sha, plan_sha, specs) = policy_from_bytes(policy_raw, plan_raw)?;
    let diff_res = diff(store, base, head, repo, 6, 500, scope)?;
    let (selected, reasons, fallback_reasons) = select(&diff_res, &policy);
    let run_res = run_selected_in(&selected, &plan_sha, &specs, !execute, runs_root)?;
    let gap_slice = |side: &str| -> (usize, Vec<Value>) {
        let gaps = diff_res
            .pointer(&format!("/{side}/gaps"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        (gaps.len(), gaps)
    };
    let (base_cnt, base_gaps) = gap_slice("base");
    let (head_cnt, head_gaps) = gap_slice("head");
    Ok(json!({
        "base": base,
        "head": head,
        "repo": repo,
        "policy_sha256": policy_sha,
        "plan_sha256": plan_sha,
        "coverage": diff_res["coverage"],
        "scope_restricted": !scope.is_unrestricted(),
        "immediate_impact": diff_res.get("immediate_impact").cloned().unwrap_or_else(|| json!([])),
        "upgrade_impact": diff_res.get("upgrade_impact").cloned().unwrap_or_else(|| json!([])),
        "upgrade_pins": diff_res.get("upgrade_pins").cloned().unwrap_or_else(|| json!([])),
        "impacted_repos": diff_res["impacted_repos"],
        "gap_counts": {"base": base_cnt, "head": head_cnt},
        "gaps": {"base": base_gaps, "head": head_gaps},
        "reasons": reasons,
        "fallback_reasons": fallback_reasons,
        "advisory": true,
        "run": run_res,
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn run_presubmit_from_bytes(
    store: &dyn Store,
    base: &str,
    head: &str,
    repo: &str,
    policy_raw: &[u8],
    plan_raw: &[u8],
    execute: bool,
    scope: &AuthorizedScope,
) -> Result<Value> {
    run_presubmit_from_bytes_in(
        store,
        base,
        head,
        repo,
        policy_raw,
        plan_raw,
        execute,
        scope,
        &runs_dir(),
    )
}

pub fn run_presubmit_in(
    store: &dyn Store,
    req: &PresubmitRequest<'_>,
    scope: &AuthorizedScope,
    runs_root: &Path,
) -> Result<Value> {
    run_presubmit_from_bytes_in(
        store,
        req.base,
        req.head,
        req.repo,
        &fs::read(req.policy_path)?,
        &fs::read(req.plan_path)?,
        req.execute,
        scope,
        runs_root,
    )
}

pub fn run_presubmit(
    store: &dyn Store,
    req: &PresubmitRequest<'_>,
    scope: &AuthorizedScope,
) -> Result<Value> {
    run_presubmit_in(store, req, scope, &runs_dir())
}

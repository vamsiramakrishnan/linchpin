//! Signed 3-axis VerdictEnvelope (B3), local deterministic replay, and
//! cryptographic rollout digest continuity gate (B8).

use crate::auth::AuthorizedScope;
use crate::model::{canonical, digest, env_get, repo_id, sha256_hex, LinchpinError, Result};
use crate::presubmit::{run_presubmit, PresubmitRequest};
use crate::store::Store;
use chrono::Utc;
use hmac::{Hmac, Mac};
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::Sha256;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

type HmacSha256 = Hmac<Sha256>;

static RECEIPT_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^rcpt_[a-zA-Z0-9_-]+$").unwrap());
static DIGEST_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^sha256:[0-9a-f]{64}$").unwrap());
static REV_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-f]{40}([0-9a-f]{24})?$").unwrap());
static IMAGE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[^@\s]+@sha256:[0-9a-f]{64}$").unwrap());

pub fn receipts_dir(override_dir: Option<&Path>) -> PathBuf {
    if let Some(d) = override_dir {
        return d.to_path_buf();
    }
    if let Some(d) = env_get("RECEIPTS_DIR") {
        return PathBuf::from(d);
    }
    PathBuf::from(".linchpin/receipts")
}

fn resolve_secret(explicit: Option<&[u8]>) -> Option<Vec<u8>> {
    explicit
        .map(|b| b.to_vec())
        .or_else(|| env_get("HMAC_KEY").map(String::into_bytes))
}

pub fn sign_envelope(envelope: &Value, secret: Option<&[u8]>) -> String {
    let mut map: Map<String, Value> = envelope.as_object().cloned().unwrap_or_default();
    map.remove("signature_sha256");
    let canon = canonical(&Value::Object(map));
    if let Some(key) = resolve_secret(secret) {
        let mut mac = HmacSha256::new_from_slice(&key).expect("HMAC accepts any key length");
        mac.update(canon.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    } else {
        sha256_hex(canon.as_bytes())
    }
}

pub fn verify_signature(envelope: &Value, secret: Option<&[u8]>) -> bool {
    let Some(sig_hex) = envelope.get("signature_sha256").and_then(Value::as_str) else {
        return false;
    };
    let Ok(provided) = hex::decode(sig_hex) else {
        return false;
    };
    let expected_hex = sign_envelope(envelope, secret);
    let Ok(expected) = hex::decode(expected_hex) else {
        return false;
    };
    if provided.len() != expected.len() {
        return false;
    }
    let mut diff_byte = 0u8;
    for (a, b) in provided.iter().zip(expected.iter()) {
        diff_byte |= a ^ b;
    }
    diff_byte == 0
}

pub fn compute_candidate_digest(
    store: &dyn Store,
    head_view: &str,
    repo: &str,
    policy_sha256: &str,
    plan_sha256: &str,
) -> Result<(String, Option<String>)> {
    let rid = repo_id(repo)?;
    let manifest = store.view(head_view)?;
    let mut targets = Vec::new();
    let mut head_commit = None;
    for t in manifest
        .get("targets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if t.get("repo").and_then(Value::as_str) == Some(repo)
            || repo_id(t.get("repo").and_then(Value::as_str).unwrap_or(""))
                .ok()
                .as_deref()
                == Some(rid.as_str())
        {
            if head_commit.is_none() {
                head_commit = t.get("commit").and_then(Value::as_str).map(String::from);
            }
            targets.push(json!({
                "target": t["target"],
                "batch": t["batch"],
                "files": t["files"],
                "status": t["status"],
            }));
        }
    }
    let d = format!(
        "sha256:{}",
        digest(&json!([
            head_view,
            repo,
            targets,
            policy_sha256,
            plan_sha256
        ]))
    );
    Ok((d, head_commit))
}

fn validate_receipt_id(receipt_id: &str) -> Result<()> {
    if !RECEIPT_ID_RE.is_match(receipt_id) {
        return Err(LinchpinError::Usage(format!(
            "invalid receipt_id: {receipt_id:?}"
        )));
    }
    Ok(())
}

pub struct VerifyPrOptions<'a> {
    pub base: &'a str,
    pub head: &'a str,
    pub repo: &'a str,
    pub policy_path: &'a Path,
    pub plan_path: &'a Path,
    pub execute: bool,
    pub oracle_result: Option<&'a Value>,
    pub fresh_reviewers: Option<&'a Value>,
    pub receipts_dir: Option<&'a Path>,
    pub secret: Option<&'a [u8]>,
}

pub fn verify_pr(
    store: &dyn Store,
    opts: &VerifyPrOptions<'_>,
    scope: &AuthorizedScope,
) -> Result<Value> {
    let pre = run_presubmit(
        store,
        &PresubmitRequest {
            base: opts.base,
            head: opts.head,
            repo: opts.repo,
            policy_path: opts.policy_path,
            plan_path: opts.plan_path,
            execute: opts.execute,
        },
        scope,
    )?;
    let policy_sha = pre["policy_sha256"].as_str().unwrap_or("");
    let plan_sha = pre["plan_sha256"].as_str().unwrap_or("");
    let (candidate_digest, head_commit) =
        compute_candidate_digest(store, opts.head, opts.repo, policy_sha, plan_sha)?;
    let exec_status = match pre.pointer("/run/status").and_then(Value::as_str) {
        Some("pass") => "PASS",
        Some("dry_run") => "DRY_RUN",
        _ => "FAIL",
    };
    let coverage = pre["coverage"].as_str().unwrap_or("partial");
    let mut gap_list = Vec::new();
    for side in ["base", "head"] {
        for g in pre["gaps"][side].as_array().into_iter().flatten() {
            gap_list.push(g.clone());
        }
    }
    let epi_status = if coverage == "indexed_scope"
        && pre["fallback_reasons"].as_array().is_none_or(Vec::is_empty)
    {
        "COMPLETE"
    } else {
        "PARTIAL_FALLBACK"
    };
    let strength_status = match opts
        .oracle_result
        .and_then(|o| o.get("status"))
        .and_then(Value::as_str)
    {
        Some("pass") => "MUTATION_VERIFIED",
        Some("fail") | Some("baseline_fail") => "MUTATION_FAILED",
        _ => "NOT_RUN",
    };
    let short_sha = head_commit
        .as_deref()
        .map(|s| &s[..s.len().min(7)])
        .unwrap_or("none");
    let date = Utc::now().format("%Y%m%d").to_string();
    let suffix = &digest(&json!([
        candidate_digest,
        policy_sha,
        plan_sha,
        exec_status,
        epi_status,
        strength_status
    ]))[..8];
    let receipt_id = format!("rcpt_{date}_{short_sha}_{suffix}");
    let reviewers = opts.fresh_reviewers.cloned().unwrap_or_else(|| {
        json!({
            "impact": if epi_status == "COMPLETE" { "PASS" } else { "PARTIAL" },
            "tests": exec_status,
            "security": "NOT_RUN",
            "rules": exec_status,
        })
    });
    let mut envelope = json!({
        "receipt_id": receipt_id,
        "candidate_digest": candidate_digest,
        "base": opts.base,
        "head": opts.head,
        "repo": opts.repo,
        "head_commit": head_commit,
        "policy_sha256": policy_sha,
        "plan_sha256": plan_sha,
        "policy_path": opts.policy_path.to_string_lossy(),
        "plan_path": opts.plan_path.to_string_lossy(),
        "axes": {
            "execution": {
                "status": exec_status,
                "run_status": pre["run"]["status"],
            },
            "epistemic_coverage": {
                "status": epi_status,
                "coverage": coverage,
                "fallback_reasons": pre["fallback_reasons"],
                "gaps": gap_list,
            },
            "behavioral_strength": {
                "status": strength_status,
                "score": opts.oracle_result.and_then(|o| o.get("discriminating_score")).cloned().unwrap_or(Value::Null),
            },
        },
        "fresh_reviewers": reviewers,
        "presubmit": pre,
        "reproduce_locally": format!("linchpin replay {receipt_id}"),
    });
    envelope["signature_sha256"] = json!(sign_envelope(&envelope, opts.secret));

    let dir = receipts_dir(opts.receipts_dir);
    fs::create_dir_all(&dir)?;
    let dest = dir.join(format!("{receipt_id}.json"));
    let tmp = dir.join(format!(".{receipt_id}.tmp"));
    fs::write(&tmp, serde_json::to_vec_pretty(&envelope)?)?;
    fs::rename(&tmp, &dest)?;
    Ok(envelope)
}

pub fn replay(
    store: &dyn Store,
    receipt_id: &str,
    receipts_override: Option<&Path>,
    execute: bool,
    secret: Option<&[u8]>,
    scope: &AuthorizedScope,
) -> Result<Value> {
    validate_receipt_id(receipt_id)?;
    let path = receipts_dir(receipts_override).join(format!("{receipt_id}.json"));
    let raw = fs::read_to_string(&path)
        .map_err(|_| LinchpinError::NotFound(format!("receipt {receipt_id}")))?;
    let recorded: Value = serde_json::from_str(&raw)?;
    if !verify_signature(&recorded, secret) {
        return Err(LinchpinError::Usage(
            "tampered or invalid receipt signature".to_string(),
        ));
    }
    let base = recorded["base"].as_str().unwrap_or("");
    let head = recorded["head"].as_str().unwrap_or("");
    let repo = recorded["repo"].as_str().unwrap_or("");
    let policy_path = PathBuf::from(recorded["policy_path"].as_str().unwrap_or("presubmit.toml"));
    let plan_path = PathBuf::from(recorded["plan_path"].as_str().unwrap_or("quality.toml"));
    let replayed_pre = run_presubmit(
        store,
        &PresubmitRequest {
            base,
            head,
            repo,
            policy_path: &policy_path,
            plan_path: &plan_path,
            execute,
        },
        scope,
    )?;
    let (replayed_digest, _) = compute_candidate_digest(
        store,
        head,
        repo,
        replayed_pre["policy_sha256"].as_str().unwrap_or(""),
        replayed_pre["plan_sha256"].as_str().unwrap_or(""),
    )?;
    let rec_cov = recorded.pointer("/presubmit/coverage");
    let rep_cov = replayed_pre.get("coverage");
    let rec_fb = recorded.pointer("/presubmit/fallback_reasons");
    let rep_fb = replayed_pre.get("fallback_reasons");
    let rec_run = recorded
        .pointer("/presubmit/run/status")
        .and_then(Value::as_str);
    let rep_run = replayed_pre.pointer("/run/status").and_then(Value::as_str);
    let run_ok = if execute && matches!(rec_run, Some("pass") | Some("fail")) {
        rep_run == rec_run
    } else {
        true
    };
    let isomorphic = recorded["candidate_digest"].as_str() == Some(replayed_digest.as_str())
        && rec_cov == rep_cov
        && rec_fb == rep_fb
        && run_ok;
    Ok(json!({
        "receipt_id": receipt_id,
        "signature_valid": true,
        "isomorphic": isomorphic,
        "recorded": {
            "candidate_digest": recorded["candidate_digest"],
            "coverage": rec_cov,
            "fallback_reasons": rec_fb,
            "run_status": recorded.pointer("/presubmit/run/status"),
        },
        "replayed": {
            "candidate_digest": replayed_digest,
            "coverage": rep_cov,
            "fallback_reasons": rep_fb,
            "run_status": replayed_pre.pointer("/run/status"),
        },
    }))
}

/// Invariant B8: release controller admits container bytes D only when a valid signed
/// VerdictEnvelope attests D at exact `pr_head` with green execution and zero unapproved gaps.
pub fn verify_promotion(
    envelope: &Value,
    rollout_digest: &str,
    pr_head: &str,
    allow_partial_with_approval: bool,
    approved_gaps: &[String],
    secret: Option<&[u8]>,
) -> Result<Value> {
    if !verify_signature(envelope, secret) {
        return Err(LinchpinError::Usage(
            "invalid VerdictEnvelope signature".to_string(),
        ));
    }
    if !DIGEST_RE.is_match(rollout_digest) {
        return Err(LinchpinError::Usage(format!(
            "rollout_digest must match sha256:<64hex>, got {rollout_digest:?}"
        )));
    }
    if envelope.get("candidate_digest").and_then(Value::as_str) != Some(rollout_digest) {
        return Err(LinchpinError::Usage(
            "candidate_digest mismatch against rollout_digest".to_string(),
        ));
    }
    if envelope.get("head_commit").and_then(Value::as_str) != Some(pr_head) {
        return Err(LinchpinError::Usage(
            "stale receipt: head_commit does not match pr_head".to_string(),
        ));
    }
    if envelope
        .pointer("/axes/execution/status")
        .and_then(Value::as_str)
        != Some("PASS")
    {
        return Err(LinchpinError::Usage(
            "execution axis is not PASS".to_string(),
        ));
    }
    if envelope
        .pointer("/axes/behavioral_strength/status")
        .and_then(Value::as_str)
        == Some("MUTATION_FAILED")
    {
        return Err(LinchpinError::Usage(
            "mutation oracle axis failed".to_string(),
        ));
    }
    let epi = envelope
        .pointer("/axes/epistemic_coverage/status")
        .and_then(Value::as_str)
        .unwrap_or("PARTIAL_FALLBACK");
    if epi != "COMPLETE" {
        if !allow_partial_with_approval {
            return Err(LinchpinError::Usage(
                "epistemic_coverage is not COMPLETE and partial approval not granted".to_string(),
            ));
        }
        let approved: BTreeSet<&str> = approved_gaps.iter().map(String::as_str).collect();
        let gaps = envelope
            .pointer("/axes/epistemic_coverage/gaps")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for g in gaps {
            let code = g.get("code").and_then(Value::as_str).unwrap_or("");
            let target = g.get("target").and_then(Value::as_str).unwrap_or("");
            let pair = format!("{code}:{target}");
            if !approved.contains(pair.as_str()) && !approved.contains(code) {
                return Err(LinchpinError::Usage(format!("unapproved gap: {pair}")));
            }
        }
    }
    Ok(json!({
        "admitted": true,
        "receipt_id": envelope["receipt_id"],
        "candidate_digest": rollout_digest,
        "head_commit": pr_head,
    }))
}

/// Validates a single-source Argo CD Application observation and optionally binds it to a B8 envelope.
pub fn verify_argo_rollout(
    app: &Value,
    project: &str,
    name: &str,
    revision: &str,
    image: &str,
    envelope: Option<&Value>,
    secret: Option<&[u8]>,
) -> Result<Value> {
    if !REV_RE.is_match(revision) {
        return Err(LinchpinError::Usage(
            "use the full GitOps commit".to_string(),
        ));
    }
    if !IMAGE_RE.is_match(image) {
        return Err(LinchpinError::Usage(
            "use a digest-pinned image".to_string(),
        ));
    }
    if app.get("kind").and_then(Value::as_str) != Some("Application")
        || app.pointer("/metadata/name").and_then(Value::as_str) != Some(name)
        || app.pointer("/spec/project").and_then(Value::as_str) != Some(project)
    {
        return Err(LinchpinError::Usage(
            "unexpected application or project".to_string(),
        ));
    }
    if app.pointer("/spec/source").is_none() || app.pointer("/spec/sources").is_some() {
        return Err(LinchpinError::Usage(
            "only single-source applications are supported".to_string(),
        ));
    }
    if app.pointer("/status/sync/revision").and_then(Value::as_str) != Some(revision)
        || app.pointer("/status/sync/status").and_then(Value::as_str) != Some("Synced")
    {
        return Err(LinchpinError::Usage(
            "sync status or GitOps revision mismatch".to_string(),
        ));
    }
    if app.pointer("/status/health/status").and_then(Value::as_str) != Some("Healthy") {
        return Err(LinchpinError::Usage(
            "application is not healthy".to_string(),
        ));
    }
    let images = app
        .pointer("/status/summary/images")
        .and_then(Value::as_array)
        .ok_or_else(|| LinchpinError::Usage("missing Argo summary images".to_string()))?;
    if !images.iter().any(|i| i.as_str() == Some(image)) {
        return Err(LinchpinError::Usage(
            "expected image absent from Argo summary".to_string(),
        ));
    }
    let mut out = json!({
        "app": name,
        "project": project,
        "revision": revision,
        "image": image,
        "evidence": "argo_summary",
    });
    if let Some(env) = envelope {
        let (_, img_digest) = image.split_once('@').unwrap_or(("", ""));
        let promo = verify_promotion(env, img_digest, revision, false, &[], secret)?;
        out["promotion"] = promo;
    }
    Ok(out)
}

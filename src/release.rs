//! Signed 3-axis VerdictEnvelope (B3), local deterministic replay, and
//! cryptographic rollout digest continuity gate (B8).

use crate::auth::AuthorizedScope;
use crate::model::{
    canonical, digest, env_get, repo_id, safe_join, sha256_hex, LinchpinError, Result,
};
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

fn sign_canonical(envelope: &Value, key: Option<&[u8]>) -> (&'static str, String) {
    let mut map: Map<String, Value> = envelope.as_object().cloned().unwrap_or_default();
    map.remove("signature_sha256");
    let canon = canonical(&Value::Object(map));
    if let Some(k) = key {
        let mut mac = HmacSha256::new_from_slice(k).expect("HMAC accepts any key length");
        mac.update(canon.as_bytes());
        ("hmac-sha256", hex::encode(mac.finalize().into_bytes()))
    } else {
        ("unsigned-sha256", sha256_hex(canon.as_bytes()))
    }
}

pub fn sign_envelope(envelope: &Value, secret: Option<&[u8]>) -> String {
    let key = resolve_secret(secret);
    sign_canonical(envelope, key.as_deref()).1
}

pub fn verify_signature_checked(
    envelope: &Value,
    secret: Option<&[u8]>,
    allow_unsigned: bool,
) -> Result<bool> {
    let key = resolve_secret(secret);
    let alg = envelope.get("signature_alg").and_then(Value::as_str);
    if key.is_none() && !allow_unsigned {
        return Err(LinchpinError::Usage(
            "HMAC key required (set LINCHPIN_HMAC_KEY or pass --allow-unsigned-local)".to_string(),
        ));
    }
    match alg {
        Some("hmac-sha256") if key.is_none() => return Ok(false),
        Some("unsigned-sha256") if key.is_some() || !allow_unsigned => return Ok(false),
        Some("hmac-sha256") | Some("unsigned-sha256") => {}
        None if key.is_some() => {} // Back-compat with signed envelopes omitting signature_alg
        None if allow_unsigned => {}
        _ => return Ok(false),
    }
    let Some(sig_hex) = envelope.get("signature_sha256").and_then(Value::as_str) else {
        return Ok(false);
    };
    let Ok(provided) = hex::decode(sig_hex) else {
        return Ok(false);
    };
    let (_, expected_hex) = sign_canonical(envelope, key.as_deref());
    let Ok(expected) = hex::decode(expected_hex) else {
        return Ok(false);
    };
    if provided.len() != expected.len() {
        return Ok(false);
    }
    let mut diff_byte = 0u8;
    for (a, b) in provided.iter().zip(expected.iter()) {
        diff_byte |= a ^ b;
    }
    Ok(diff_byte == 0)
}

pub fn verify_signature(envelope: &Value, secret: Option<&[u8]>) -> bool {
    verify_signature_checked(envelope, secret, false).unwrap_or(false)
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
    pub allow_unsigned: bool,
}

fn expected_exec_status(run_status: Option<&str>) -> &'static str {
    match run_status {
        Some("pass") => "PASS",
        Some("dry_run") => "DRY_RUN",
        _ => "FAIL",
    }
}

pub fn verify_pr(
    store: &dyn Store,
    opts: &VerifyPrOptions<'_>,
    scope: &AuthorizedScope,
) -> Result<Value> {
    let key = resolve_secret(opts.secret);
    if key.is_none() && !opts.allow_unsigned {
        return Err(LinchpinError::Usage(
            "HMAC key required (set LINCHPIN_HMAC_KEY or pass --allow-unsigned-local)".to_string(),
        ));
    }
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
    let exec_status = expected_exec_status(pre.pointer("/run/status").and_then(Value::as_str));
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
    let sig_alg = if key.is_some() {
        "hmac-sha256"
    } else {
        "unsigned-sha256"
    };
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
        "signature_alg": sig_alg,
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
    let (_, sig) = sign_canonical(&envelope, key.as_deref());
    envelope["signature_sha256"] = json!(sig);

    let dir = receipts_dir(opts.receipts_dir);
    fs::create_dir_all(&dir)?;
    let dest = dir.join(format!("{receipt_id}.json"));
    let tmp = dir.join(format!(".{receipt_id}.tmp"));
    fs::write(&tmp, serde_json::to_vec_pretty(&envelope)?)?;
    fs::rename(&tmp, &dest)?;
    Ok(envelope)
}

pub struct ReplayOptions<'a> {
    pub receipt_id: &'a str,
    pub receipts_dir: Option<&'a Path>,
    pub workspace_root: Option<&'a Path>,
    pub policy_override: Option<&'a Path>,
    pub plan_override: Option<&'a Path>,
    pub execute: bool,
    pub allow_unsigned: bool,
    pub secret: Option<&'a [u8]>,
}

pub fn replay(
    store: &dyn Store,
    opts: &ReplayOptions<'_>,
    scope: &AuthorizedScope,
) -> Result<Value> {
    validate_receipt_id(opts.receipt_id)?;
    let path = receipts_dir(opts.receipts_dir).join(format!("{}.json", opts.receipt_id));
    let raw = fs::read_to_string(&path)
        .map_err(|_| LinchpinError::NotFound(format!("receipt {}", opts.receipt_id)))?;
    let recorded: Value = serde_json::from_str(&raw)?;
    if !verify_signature_checked(&recorded, opts.secret, opts.allow_unsigned)? {
        return Err(LinchpinError::Usage(
            "tampered or invalid receipt signature".to_string(),
        ));
    }
    if recorded.get("receipt_id").and_then(Value::as_str) != Some(opts.receipt_id) {
        return Err(LinchpinError::Usage(
            "receipt_id inside envelope does not match requested receipt".to_string(),
        ));
    }
    let rec_run = recorded
        .pointer("/presubmit/run/status")
        .and_then(Value::as_str);
    let rec_exec_axis = recorded
        .pointer("/axes/execution/status")
        .and_then(Value::as_str);
    if rec_exec_axis != Some(expected_exec_status(rec_run)) {
        return Err(LinchpinError::Usage(
            "receipt execution axis disagrees with presubmit run status".to_string(),
        ));
    }
    let rec_cov = recorded.pointer("/presubmit/coverage");
    let rec_fb = recorded.pointer("/presubmit/fallback_reasons");
    let want_epi = if rec_cov.and_then(Value::as_str) == Some("indexed_scope")
        && rec_fb.and_then(Value::as_array).is_none_or(Vec::is_empty)
    {
        "COMPLETE"
    } else {
        "PARTIAL_FALLBACK"
    };
    if recorded
        .pointer("/axes/epistemic_coverage/status")
        .and_then(Value::as_str)
        != Some(want_epi)
    {
        return Err(LinchpinError::Usage(
            "receipt epistemic_coverage axis disagrees with presubmit coverage".to_string(),
        ));
    }

    let base = recorded["base"].as_str().unwrap_or("");
    let head = recorded["head"].as_str().unwrap_or("");
    let repo = recorded["repo"].as_str().unwrap_or("");
    let cwd = std::env::current_dir()?;
    let trusted_root = opts.workspace_root.unwrap_or(&cwd);
    let policy_path = match opts.policy_override {
        Some(p) => p.to_path_buf(),
        None => safe_join(
            trusted_root,
            recorded["policy_path"].as_str().unwrap_or("presubmit.toml"),
        )?,
    };
    let plan_path = match opts.plan_override {
        Some(p) => p.to_path_buf(),
        None => safe_join(
            trusted_root,
            recorded["plan_path"].as_str().unwrap_or("quality.toml"),
        )?,
    };

    // Never execute commands from a policy or plan whose bytes changed since signing.
    let policy_sha = sha256_hex(&fs::read(&policy_path)?);
    let plan_sha = sha256_hex(&fs::read(&plan_path)?);
    let rec_policy_sha = recorded["policy_sha256"].as_str().unwrap_or("");
    let rec_plan_sha = recorded["plan_sha256"].as_str().unwrap_or("");
    if opts.execute && (policy_sha != rec_policy_sha || plan_sha != rec_plan_sha) {
        let (replayed_digest, _) =
            compute_candidate_digest(store, head, repo, &policy_sha, &plan_sha)?;
        return Ok(json!({
            "receipt_id": opts.receipt_id,
            "signature_valid": true,
            "isomorphic": false,
            "drift_reason": "policy_or_plan_digest_changed",
            "recorded": {
                "candidate_digest": recorded["candidate_digest"],
                "coverage": rec_cov,
                "fallback_reasons": rec_fb,
                "run_status": rec_run,
            },
            "replayed": {
                "candidate_digest": replayed_digest,
                "coverage": Value::Null,
                "fallback_reasons": [],
                "run_status": "skipped_digest_mismatch",
            },
        }));
    }

    let replayed_pre = run_presubmit(
        store,
        &PresubmitRequest {
            base,
            head,
            repo,
            policy_path: &policy_path,
            plan_path: &plan_path,
            execute: opts.execute,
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
    let rep_cov = replayed_pre.get("coverage");
    let rep_fb = replayed_pre.get("fallback_reasons");
    let rep_run = replayed_pre.pointer("/run/status").and_then(Value::as_str);
    let run_ok = if opts.execute {
        if rec_run == Some("dry_run") {
            rep_run == Some("pass")
        } else {
            rep_run == rec_run
        }
    } else {
        true
    };
    let isomorphic = recorded["candidate_digest"].as_str() == Some(replayed_digest.as_str())
        && rec_cov == rep_cov
        && rec_fb == rep_fb
        && run_ok;
    Ok(json!({
        "receipt_id": opts.receipt_id,
        "signature_valid": true,
        "isomorphic": isomorphic,
        "recorded": {
            "candidate_digest": recorded["candidate_digest"],
            "coverage": rec_cov,
            "fallback_reasons": rec_fb,
            "run_status": rec_run,
        },
        "replayed": {
            "candidate_digest": replayed_digest,
            "coverage": rep_cov,
            "fallback_reasons": rep_fb,
            "run_status": rep_run,
        },
    }))
}

pub struct PromotionOptions<'a> {
    pub rollout_digest: &'a str,
    pub pr_head: &'a str,
    pub allow_partial_with_approval: bool,
    pub approved_gaps: &'a [String],
    pub allow_unverified_mutation: bool,
    pub allow_unsigned: bool,
    pub secret: Option<&'a [u8]>,
}

/// Invariant B8: release controller admits container bytes D only when a valid signed
/// VerdictEnvelope attests D at exact `pr_head` with green execution, verified mutation
/// strength (allowlist), and zero unapproved gaps or fallback reasons.
pub fn verify_promotion(envelope: &Value, opts: &PromotionOptions<'_>) -> Result<Value> {
    if !verify_signature_checked(envelope, opts.secret, opts.allow_unsigned)? {
        return Err(LinchpinError::Usage(
            "invalid VerdictEnvelope signature".to_string(),
        ));
    }
    if !DIGEST_RE.is_match(opts.rollout_digest) {
        return Err(LinchpinError::Usage(format!(
            "rollout_digest must match sha256:<64hex>, got {:?}",
            opts.rollout_digest
        )));
    }
    if !REV_RE.is_match(opts.pr_head) {
        return Err(LinchpinError::Usage(format!(
            "pr_head must be a full 40- or 64-hex commit SHA, got {:?}",
            opts.pr_head
        )));
    }
    if envelope.get("candidate_digest").and_then(Value::as_str) != Some(opts.rollout_digest) {
        return Err(LinchpinError::Usage(
            "candidate_digest mismatch against rollout_digest".to_string(),
        ));
    }
    if envelope.get("head_commit").and_then(Value::as_str) != Some(opts.pr_head) {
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
    let strength = envelope
        .pointer("/axes/behavioral_strength/status")
        .and_then(Value::as_str);
    let strength_ok = match strength {
        Some("MUTATION_VERIFIED") => true,
        Some("NOT_RUN") if opts.allow_unverified_mutation => true,
        _ => false,
    };
    if !strength_ok {
        return Err(LinchpinError::Usage(format!(
            "behavioral_strength axis not admitted: {strength:?}"
        )));
    }
    let epi = envelope
        .pointer("/axes/epistemic_coverage/status")
        .and_then(Value::as_str)
        .unwrap_or("PARTIAL_FALLBACK");
    if epi != "COMPLETE" {
        if !opts.allow_partial_with_approval {
            return Err(LinchpinError::Usage(
                "epistemic_coverage is not COMPLETE and partial approval not granted".to_string(),
            ));
        }
        let approved: BTreeSet<&str> = opts.approved_gaps.iter().map(String::as_str).collect();
        let gaps = envelope
            .pointer("/axes/epistemic_coverage/gaps")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if let Some(counts) = envelope
            .pointer("/presubmit/gap_counts")
            .and_then(Value::as_object)
        {
            let base_cnt = counts.get("base").and_then(Value::as_u64).unwrap_or(0) as usize;
            let head_cnt = counts.get("head").and_then(Value::as_u64).unwrap_or(0) as usize;
            if base_cnt + head_cnt != gaps.len() {
                return Err(LinchpinError::Usage(format!(
                    "truncated epistemic gaps in envelope: expected {}, found {}",
                    base_cnt + head_cnt,
                    gaps.len()
                )));
            }
        }
        let fallback_reasons: Vec<String> = envelope
            .pointer("/axes/epistemic_coverage/fallback_reasons")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect();
        if gaps.is_empty() && fallback_reasons.is_empty() {
            return Err(LinchpinError::Usage(
                "PARTIAL_FALLBACK without enumerable gaps or fallback reasons".to_string(),
            ));
        }
        for g in &gaps {
            let code = g.get("code").and_then(Value::as_str).unwrap_or("");
            let target = g.get("target").and_then(Value::as_str).unwrap_or("");
            if code.is_empty() || target.is_empty() {
                return Err(LinchpinError::Usage(
                    "malformed gap entry missing code or target".to_string(),
                ));
            }
            let pair = format!("{code}:{target}");
            if !approved.contains(pair.as_str()) {
                return Err(LinchpinError::Usage(format!("unapproved gap: {pair}")));
            }
        }
        for reason in &fallback_reasons {
            if reason != "incomplete" && !approved.contains(reason.as_str()) {
                return Err(LinchpinError::Usage(format!(
                    "unapproved fallback reason: {reason}"
                )));
            }
        }
    }
    Ok(json!({
        "admitted": true,
        "receipt_id": envelope["receipt_id"],
        "candidate_digest": opts.rollout_digest,
        "head_commit": opts.pr_head,
    }))
}

pub struct ArgoRolloutOptions<'a> {
    pub project: &'a str,
    pub name: &'a str,
    pub revision: &'a str,
    pub image: &'a str,
    pub envelope: Option<&'a Value>,
    pub allow_unverified_mutation: bool,
    pub allow_unsigned: bool,
    pub secret: Option<&'a [u8]>,
}

/// Validates a single-source Argo CD Application observation and optionally binds it to a B8 envelope.
pub fn verify_argo_rollout(app: &Value, opts: &ArgoRolloutOptions<'_>) -> Result<Value> {
    if !REV_RE.is_match(opts.revision) {
        return Err(LinchpinError::Usage(
            "use the full GitOps commit".to_string(),
        ));
    }
    if !IMAGE_RE.is_match(opts.image) {
        return Err(LinchpinError::Usage(
            "use a digest-pinned image".to_string(),
        ));
    }
    if app.get("kind").and_then(Value::as_str) != Some("Application")
        || app.pointer("/metadata/name").and_then(Value::as_str) != Some(opts.name)
        || app.pointer("/spec/project").and_then(Value::as_str) != Some(opts.project)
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
    if app.pointer("/status/sync/revision").and_then(Value::as_str) != Some(opts.revision)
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
    if !images.iter().any(|i| i.as_str() == Some(opts.image)) {
        return Err(LinchpinError::Usage(
            "expected image absent from Argo summary".to_string(),
        ));
    }
    let mut out = json!({
        "app": opts.name,
        "project": opts.project,
        "revision": opts.revision,
        "image": opts.image,
        "evidence": "argo_summary",
    });
    if let Some(env) = opts.envelope {
        let (_, img_digest) = opts.image.split_once('@').unwrap_or(("", ""));
        let promo = verify_promotion(
            env,
            &PromotionOptions {
                rollout_digest: img_digest,
                pr_head: opts.revision,
                allow_partial_with_approval: false,
                approved_gaps: &[],
                allow_unverified_mutation: opts.allow_unverified_mutation,
                allow_unsigned: opts.allow_unsigned,
                secret: opts.secret,
            },
        )?;
        out["promotion"] = promo;
    }
    Ok(out)
}

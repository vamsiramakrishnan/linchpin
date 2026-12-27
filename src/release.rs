//! Signed 3-axis VerdictEnvelope (B3), local deterministic replay, and
//! cryptographic rollout digest continuity gate (B8).

use crate::auth::AuthorizedScope;
use crate::engine::filter_view_for_scope;
use crate::model::{
    canonical, digest, env_get, repo_id, sha256_hex, ConfinedDir, LinchpinError, Result,
};
use crate::presubmit::{run_presubmit, run_presubmit_from_bytes, PresubmitRequest};
use crate::store::Store;
use hmac::{Hmac, Mac};
use jiff::Timestamp;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::Sha256;
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use subtle::ConstantTimeEq;
use tempfile::NamedTempFile;

type HmacSha256 = Hmac<Sha256>;

#[expect(
    clippy::expect_used,
    reason = "compile-time constant regex literal verified by tests"
)]
static RECEIPT_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^rcpt_[a-zA-Z0-9_-]+$").expect("valid static regex literal"));
#[expect(
    clippy::expect_used,
    reason = "compile-time constant regex literal verified by tests"
)]
static DIGEST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^sha256:[0-9a-f]{64}$").expect("valid static regex literal"));
#[expect(
    clippy::expect_used,
    reason = "compile-time constant regex literal verified by tests"
)]
static REV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9a-f]{40}([0-9a-f]{24})?$").expect("valid static regex literal")
});
#[expect(
    clippy::expect_used,
    reason = "compile-time constant regex literal verified by tests"
)]
static IMAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[^@\s]+@sha256:[0-9a-f]{64}$").expect("valid static regex literal")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExecutionAxisStatus {
    Pass,
    Fail,
    DryRun,
}

impl ExecutionAxisStatus {
    fn from_run_status(run_status: Option<&str>) -> Self {
        match run_status {
            Some("pass") => Self::Pass,
            Some("dry_run") => Self::DryRun,
            _ => Self::Fail,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::DryRun => "DRY_RUN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EpistemicAxisStatus {
    Complete,
    PartialFallback,
}

impl EpistemicAxisStatus {
    fn from_coverage(coverage: Option<&str>, fallback_reasons: &[String]) -> Self {
        if coverage == Some("indexed_scope") && fallback_reasons.is_empty() {
            Self::Complete
        } else {
            Self::PartialFallback
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MutationAxisStatus {
    MutationVerified,
    MutationFailed,
    NotRun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureAlg {
    #[serde(rename = "hmac-sha256")]
    HmacSha256,
    #[serde(rename = "unsigned-sha256")]
    UnsignedSha256,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionAxis {
    pub status: ExecutionAxisStatus,
    #[serde(default)]
    pub run_status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpistemicAxis {
    pub status: EpistemicAxisStatus,
    #[serde(default)]
    pub coverage: Option<String>,
    #[serde(default)]
    pub fallback_reasons: Vec<String>,
    #[serde(default)]
    pub gaps: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BehavioralAxis {
    pub status: MutationAxisStatus,
    #[serde(default)]
    pub score: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerdictAxes {
    pub execution: ExecutionAxis,
    pub epistemic_coverage: EpistemicAxis,
    pub behavioral_strength: BehavioralAxis,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerdictEnvelope {
    pub receipt_id: String,
    pub candidate_digest: String,
    #[serde(default)]
    pub base: String,
    #[serde(default)]
    pub head: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub head_commit: Option<String>,
    #[serde(default)]
    pub policy_sha256: String,
    #[serde(default)]
    pub plan_sha256: String,
    #[serde(default)]
    pub policy_path: Option<String>,
    #[serde(default)]
    pub plan_path: Option<String>,
    #[serde(default)]
    pub signature_alg: Option<SignatureAlg>,
    #[serde(default)]
    pub signature_sha256: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scope_restricted: bool,
    pub axes: VerdictAxes,
    #[serde(default)]
    pub fresh_reviewers: Value,
    #[serde(default)]
    pub presubmit: Value,
    #[serde(default)]
    pub reproduce_locally: String,
}

#[derive(Debug, Deserialize)]
struct ArgoApplication {
    kind: String,
    metadata: ArgoMetadata,
    spec: ArgoSpec,
    status: ArgoStatus,
}

#[derive(Debug, Deserialize)]
struct ArgoMetadata {
    name: String,
}

#[derive(Debug, Deserialize)]
struct ArgoSource {
    #[serde(rename = "repoURL")]
    repo_url: String,
}

#[derive(Debug, Deserialize)]
struct ArgoSpec {
    project: String,
    #[serde(default)]
    source: Option<ArgoSource>,
    #[serde(default)]
    sources: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct ArgoStatus {
    sync: ArgoSync,
    health: ArgoHealth,
    summary: ArgoSummary,
}

#[derive(Debug, Deserialize)]
struct ArgoSync {
    revision: String,
    status: String,
}

#[derive(Debug, Deserialize)]
struct ArgoHealth {
    status: String,
}

#[derive(Debug, Deserialize)]
struct ArgoSummary {
    images: Vec<String>,
}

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

fn sign_canonical(envelope: &Value, key: Option<&[u8]>) -> (SignatureAlg, String) {
    let mut map: Map<String, Value> = envelope.as_object().cloned().unwrap_or_default();
    map.remove("signature_sha256");
    let canon = canonical(&Value::Object(map));
    if let Some(k) = key {
        #[expect(
            clippy::expect_used,
            reason = "RFC 2104 HMAC-SHA256 accepts any key length; KeyInit::new_from_slice is infallible for Hmac<Sha256>"
        )]
        let mut mac = HmacSha256::new_from_slice(k).expect("HMAC accepts any key length");
        mac.update(canon.as_bytes());
        (
            SignatureAlg::HmacSha256,
            hex::encode(mac.finalize().into_bytes()),
        )
    } else {
        (SignatureAlg::UnsignedSha256, sha256_hex(canon.as_bytes()))
    }
}

fn usage(msg: impl Into<String>) -> LinchpinError {
    LinchpinError::Usage(msg.into())
}

fn str_vec(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect()
}

fn require_key(secret: Option<&[u8]>, allow_unsigned: bool) -> Result<Option<Vec<u8>>> {
    let key = resolve_secret(secret);
    if key.is_none() && !allow_unsigned {
        return Err(usage(
            "HMAC key required (set LINCHPIN_HMAC_KEY or pass --allow-unsigned-local)",
        ));
    }
    Ok(key)
}

pub fn sign_envelope(envelope: &Value, secret: Option<&[u8]>) -> String {
    sign_canonical(envelope, resolve_secret(secret).as_deref()).1
}

pub fn verify_signature_checked(
    envelope: &Value,
    secret: Option<&[u8]>,
    allow_unsigned: bool,
) -> Result<bool> {
    let key = require_key(secret, allow_unsigned)?;
    let alg = match envelope.get("signature_alg") {
        None | Some(Value::Null) => None,
        Some(v) => match serde_json::from_value::<SignatureAlg>(v.clone()) {
            Ok(a) => Some(a),
            Err(_) => return Ok(false),
        },
    };
    match alg {
        Some(SignatureAlg::HmacSha256) if key.is_none() => return Ok(false),
        Some(SignatureAlg::UnsignedSha256) if key.is_some() || !allow_unsigned => return Ok(false),
        None if key.is_none() && !allow_unsigned => return Ok(false),
        _ => {}
    }
    let Some(provided) = envelope
        .get("signature_sha256")
        .and_then(Value::as_str)
        .filter(|s| !s.bytes().any(|b| b.is_ascii_uppercase()))
        .and_then(|s| hex::decode(s).ok())
    else {
        return Ok(false);
    };
    let (_, expected_hex) = sign_canonical(envelope, key.as_deref());
    Ok(hex::decode(expected_hex).is_ok_and(|exp| bool::from(provided.ct_eq(&exp))))
}

pub fn verify_signature(envelope: &Value, secret: Option<&[u8]>) -> bool {
    verify_signature_checked(envelope, secret, false).unwrap_or(false)
}

fn compute_candidate_digest_scoped(
    store: &dyn Store,
    head_view: &str,
    repo: &str,
    policy_sha256: &str,
    plan_sha256: &str,
    scope: &AuthorizedScope,
) -> Result<(String, Option<String>)> {
    if !scope.allows_repo(repo) {
        return Err(LinchpinError::Forbidden(format!(
            "repository {repo:?} outside caller authorization scope"
        )));
    }
    let rid = repo_id(repo)?;
    let manifest = filter_view_for_scope(store.view(head_view)?, scope);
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

pub fn compute_candidate_digest(
    store: &dyn Store,
    head_view: &str,
    repo: &str,
    policy_sha256: &str,
    plan_sha256: &str,
) -> Result<(String, Option<String>)> {
    compute_candidate_digest_scoped(
        store,
        head_view,
        repo,
        policy_sha256,
        plan_sha256,
        &AuthorizedScope::unrestricted_local(),
    )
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

pub fn verify_pr(
    store: &dyn Store,
    opts: &VerifyPrOptions<'_>,
    scope: &AuthorizedScope,
) -> Result<Value> {
    let key = require_key(opts.secret, opts.allow_unsigned)?;
    if !scope.allows_repo(opts.repo) {
        return Err(LinchpinError::Forbidden(format!(
            "repository {:?} outside caller authorization scope",
            opts.repo
        )));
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
        compute_candidate_digest_scoped(store, opts.head, opts.repo, policy_sha, plan_sha, scope)?;
    let exec_status =
        ExecutionAxisStatus::from_run_status(pre.pointer("/run/status").and_then(Value::as_str));
    let coverage = pre["coverage"].as_str().unwrap_or("partial");
    let fallback_reasons = str_vec(pre.get("fallback_reasons"));
    let gap_list: Vec<Value> = ["base", "head"]
        .into_iter()
        .flat_map(|s| pre["gaps"][s].as_array().into_iter().flatten().cloned())
        .collect();
    let epi_status = EpistemicAxisStatus::from_coverage(Some(coverage), &fallback_reasons);
    let strength_status = match opts
        .oracle_result
        .and_then(|o| o.get("status"))
        .and_then(Value::as_str)
    {
        Some("pass") => MutationAxisStatus::MutationVerified,
        Some("fail" | "baseline_fail") => MutationAxisStatus::MutationFailed,
        _ => MutationAxisStatus::NotRun,
    };
    let short_sha = head_commit
        .as_deref()
        .map(|s| &s[..s.len().min(7)])
        .unwrap_or("none");
    let date = Timestamp::now().strftime("%Y%m%d").to_string();
    let suffix = &digest(&json!([
        candidate_digest,
        policy_sha,
        plan_sha,
        exec_status.as_str(),
        epi_status,
        strength_status
    ]))[..8];
    let receipt_id = format!("rcpt_{date}_{short_sha}_{suffix}");
    let reviewers = opts.fresh_reviewers.cloned().unwrap_or_else(|| {
        json!({
            "impact": if epi_status == EpistemicAxisStatus::Complete { "PASS" } else { "PARTIAL" },
            "tests": exec_status.as_str(),
            "security": "NOT_RUN",
            "rules": exec_status.as_str(),
        })
    });
    let sig_alg = if key.is_some() {
        SignatureAlg::HmacSha256
    } else {
        SignatureAlg::UnsignedSha256
    };
    let run_status = pre
        .pointer("/run/status")
        .and_then(Value::as_str)
        .map(String::from);
    let score = opts
        .oracle_result
        .and_then(|o| o.get("discriminating_score"))
        .cloned();
    let mut typed = VerdictEnvelope {
        receipt_id: receipt_id.clone(),
        candidate_digest,
        base: opts.base.to_string(),
        head: opts.head.to_string(),
        repo: opts.repo.to_string(),
        head_commit,
        policy_sha256: policy_sha.to_string(),
        plan_sha256: plan_sha.to_string(),
        policy_path: Some(opts.policy_path.to_string_lossy().into_owned()),
        plan_path: Some(opts.plan_path.to_string_lossy().into_owned()),
        signature_alg: Some(sig_alg),
        signature_sha256: String::new(),
        scope_restricted: !scope.is_unrestricted(),
        axes: VerdictAxes {
            execution: ExecutionAxis {
                status: exec_status,
                run_status,
            },
            epistemic_coverage: EpistemicAxis {
                status: epi_status,
                coverage: Some(coverage.to_string()),
                fallback_reasons,
                gaps: gap_list,
            },
            behavioral_strength: BehavioralAxis {
                status: strength_status,
                score,
            },
        },
        fresh_reviewers: reviewers,
        presubmit: pre,
        reproduce_locally: format!("linchpin replay {receipt_id}"),
    };
    let mut envelope = serde_json::to_value(&typed)?;
    let (_, sig) = sign_canonical(&envelope, key.as_deref());
    typed.signature_sha256 = sig.clone();
    envelope["signature_sha256"] = json!(sig);
    let dir = receipts_dir(opts.receipts_dir);
    fs::create_dir_all(&dir)?;
    let dest = dir.join(format!("{receipt_id}.json"));
    let mut tmp = NamedTempFile::new_in(&dir)?;
    tmp.write_all(&serde_json::to_vec_pretty(&typed)?)?;
    tmp.persist(&dest).map_err(|e| e.error)?;
    Ok(envelope)
}

fn validate_axes_consistency(
    env: &VerdictEnvelope,
) -> Result<(Option<&str>, Option<&Value>, Vec<String>)> {
    let run_status = env.presubmit.pointer("/run/status").and_then(Value::as_str);
    if env.axes.execution.status != ExecutionAxisStatus::from_run_status(run_status) {
        return Err(usage(
            "receipt execution axis disagrees with presubmit run status",
        ));
    }
    let cov_val = env.presubmit.get("coverage");
    let cov = cov_val.and_then(Value::as_str);
    let fb = str_vec(env.presubmit.get("fallback_reasons"));
    if env.axes.epistemic_coverage.status != EpistemicAxisStatus::from_coverage(cov, &fb) {
        return Err(usage(
            "receipt epistemic_coverage axis disagrees with presubmit coverage",
        ));
    }
    if env.axes.epistemic_coverage.status == EpistemicAxisStatus::Complete
        && (cov != Some("indexed_scope")
            || !env.axes.epistemic_coverage.gaps.is_empty()
            || !env.axes.epistemic_coverage.fallback_reasons.is_empty())
    {
        return Err(usage(
            "COMPLETE epistemic axis contradicts coverage, gaps, or fallback_reasons",
        ));
    }
    Ok((run_status, cov_val, fb))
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
    let recorded_val: Value = serde_json::from_str(&raw)?;
    if !verify_signature_checked(&recorded_val, opts.secret, opts.allow_unsigned)? {
        return Err(usage("tampered or invalid receipt signature"));
    }
    let recorded: VerdictEnvelope = serde_json::from_value(recorded_val)?;
    if recorded.receipt_id != opts.receipt_id {
        return Err(usage(
            "receipt_id inside envelope does not match requested receipt",
        ));
    }
    if !scope.allows_repo(&recorded.repo) {
        return Err(LinchpinError::Forbidden(format!(
            "repository {:?} outside caller authorization scope",
            recorded.repo
        )));
    }
    let (rec_run, rec_cov, rec_fb) = validate_axes_consistency(&recorded)?;
    let cwd = std::env::current_dir()?;
    let root_dir = ConfinedDir::open(opts.workspace_root.unwrap_or(&cwd))?;
    // Read policy and plan bytes ONCE so digest verification and execution observe identical bytes.
    let policy_raw = match opts.policy_override {
        Some(p) => fs::read(p)?,
        None => root_dir.read(recorded.policy_path.as_deref().unwrap_or("presubmit.toml"))?,
    };
    let plan_raw = match opts.plan_override {
        Some(p) => fs::read(p)?,
        None => root_dir.read(recorded.plan_path.as_deref().unwrap_or("quality.toml"))?,
    };
    let (policy_sha, plan_sha) = (sha256_hex(&policy_raw), sha256_hex(&plan_raw));
    if opts.execute && (policy_sha != recorded.policy_sha256 || plan_sha != recorded.plan_sha256) {
        let (replayed_digest, _) = compute_candidate_digest_scoped(
            store,
            &recorded.head,
            &recorded.repo,
            &policy_sha,
            &plan_sha,
            scope,
        )?;
        return Ok(json!({
            "receipt_id": opts.receipt_id,
            "signature_valid": true,
            "isomorphic": false,
            "drift_reason": "policy_or_plan_digest_changed",
            "recorded": {"candidate_digest": recorded.candidate_digest, "coverage": rec_cov, "fallback_reasons": rec_fb, "run_status": rec_run},
            "replayed": {"candidate_digest": replayed_digest, "coverage": Value::Null, "fallback_reasons": [], "run_status": "skipped_digest_mismatch"},
        }));
    }
    let replayed_pre = run_presubmit_from_bytes(
        store,
        &recorded.base,
        &recorded.head,
        &recorded.repo,
        &policy_raw,
        &plan_raw,
        opts.execute,
        scope,
    )?;
    let (replayed_digest, _) = compute_candidate_digest_scoped(
        store,
        &recorded.head,
        &recorded.repo,
        replayed_pre["policy_sha256"].as_str().unwrap_or(""),
        replayed_pre["plan_sha256"].as_str().unwrap_or(""),
        scope,
    )?;
    let (rep_cov, rep_fb) = (
        replayed_pre.get("coverage"),
        replayed_pre.get("fallback_reasons"),
    );
    let rec_fb_val = json!(rec_fb);
    let rep_run = replayed_pre.pointer("/run/status").and_then(Value::as_str);
    let run_ok = !opts.execute
        || if rec_run == Some("dry_run") {
            rep_run == Some("pass")
        } else {
            rep_run == rec_run
        };
    let isomorphic = recorded.candidate_digest == replayed_digest
        && rec_cov == rep_cov
        && Some(&rec_fb_val) == rep_fb
        && run_ok;
    Ok(json!({
        "receipt_id": opts.receipt_id,
        "signature_valid": true,
        "isomorphic": isomorphic,
        "recorded": {"candidate_digest": recorded.candidate_digest, "coverage": rec_cov, "fallback_reasons": rec_fb_val, "run_status": rec_run},
        "replayed": {"candidate_digest": replayed_digest, "coverage": rep_cov, "fallback_reasons": rep_fb, "run_status": rep_run},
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionVerdict {
    pub admitted: bool,
    pub receipt_id: String,
    pub candidate_digest: String,
    pub head_commit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutVerdict {
    pub app: String,
    pub project: String,
    pub revision: String,
    pub image: String,
    pub evidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub promotion: Option<PromotionVerdict>,
}

/// Invariant B8: release controller admits container bytes D only when a valid signed
/// VerdictEnvelope attests D at exact `pr_head` with green execution, verified mutation
/// strength (allowlist), and zero unapproved gaps or fallback reasons.
pub fn verify_promotion(envelope: &Value, opts: &PromotionOptions<'_>) -> Result<PromotionVerdict> {
    if !verify_signature_checked(envelope, opts.secret, opts.allow_unsigned)? {
        return Err(usage("invalid VerdictEnvelope signature"));
    }
    let env: VerdictEnvelope = serde_json::from_value(envelope.clone())?;
    validate_axes_consistency(&env)?;
    if env.scope_restricted {
        return Err(usage("scope_restricted receipt cannot approve a release"));
    }
    if !DIGEST_RE.is_match(opts.rollout_digest) {
        return Err(usage(format!(
            "rollout_digest must match sha256:<64hex>, got {:?}",
            opts.rollout_digest
        )));
    }
    if !REV_RE.is_match(opts.pr_head) {
        return Err(usage(format!(
            "pr_head must be a full 40- or 64-hex commit SHA, got {:?}",
            opts.pr_head
        )));
    }
    if env.candidate_digest != opts.rollout_digest {
        return Err(usage("candidate_digest mismatch against rollout_digest"));
    }
    if env.head_commit.as_deref() != Some(opts.pr_head) {
        return Err(usage("stale receipt: head_commit does not match pr_head"));
    }
    if env.axes.execution.status != ExecutionAxisStatus::Pass {
        return Err(usage("execution axis is not PASS"));
    }
    let strength_ok = matches!(
        env.axes.behavioral_strength.status,
        MutationAxisStatus::MutationVerified
    ) || (env.axes.behavioral_strength.status == MutationAxisStatus::NotRun
        && opts.allow_unverified_mutation);
    if !strength_ok {
        return Err(usage(format!(
            "behavioral_strength axis not admitted: {:?}",
            env.axes.behavioral_strength.status
        )));
    }
    if env.axes.epistemic_coverage.status != EpistemicAxisStatus::Complete {
        if !opts.allow_partial_with_approval {
            return Err(usage(
                "epistemic_coverage is not COMPLETE and partial approval not granted",
            ));
        }
        let approved: BTreeSet<&str> = opts.approved_gaps.iter().map(String::as_str).collect();
        let gaps = &env.axes.epistemic_coverage.gaps;
        let counts = env
            .presubmit
            .get("gap_counts")
            .and_then(Value::as_object)
            .ok_or_else(|| usage("PARTIAL_FALLBACK missing presubmit.gap_counts"))?;
        let base_cnt = counts
            .get("base")
            .and_then(Value::as_u64)
            .ok_or_else(|| usage("gap_counts.base must be a non-negative integer"))?;
        let head_cnt = counts
            .get("head")
            .and_then(Value::as_u64)
            .ok_or_else(|| usage("gap_counts.head must be a non-negative integer"))?;
        let expected_gaps = base_cnt
            .checked_add(head_cnt)
            .ok_or_else(|| usage("gap_counts sum overflowed"))?;
        if expected_gaps != gaps.len() as u64 {
            return Err(usage(format!(
                "truncated epistemic gaps in envelope: expected {expected_gaps}, found {}",
                gaps.len()
            )));
        }
        let fallback_reasons = &env.axes.epistemic_coverage.fallback_reasons;
        if gaps.is_empty() && fallback_reasons.is_empty() {
            return Err(usage(
                "PARTIAL_FALLBACK without enumerable gaps or fallback reasons",
            ));
        }
        for g in gaps {
            let code = g.get("code").and_then(Value::as_str).unwrap_or("");
            let target = g.get("target").and_then(Value::as_str).unwrap_or("");
            if code.is_empty() || target.is_empty() {
                return Err(usage("malformed gap entry missing code or target"));
            }
            let pair = format!("{code}:{target}");
            if !approved.contains(pair.as_str()) {
                return Err(usage(format!("unapproved gap: {pair}")));
            }
        }
        for reason in fallback_reasons {
            if !(reason == "incomplete" && !gaps.is_empty()) && !approved.contains(reason.as_str())
            {
                return Err(usage(format!("unapproved fallback reason: {reason}")));
            }
        }
    }
    Ok(PromotionVerdict {
        admitted: true,
        receipt_id: env.receipt_id,
        candidate_digest: opts.rollout_digest.to_string(),
        head_commit: opts.pr_head.to_string(),
    })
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
pub fn verify_argo_rollout(app: &Value, opts: &ArgoRolloutOptions<'_>) -> Result<RolloutVerdict> {
    if !REV_RE.is_match(opts.revision) {
        return Err(usage("use the full GitOps commit"));
    }
    if !IMAGE_RE.is_match(opts.image) {
        return Err(usage("use a digest-pinned image"));
    }
    let parsed: ArgoApplication = serde_json::from_value(app.clone())?;
    if parsed.kind != "Application"
        || parsed.metadata.name != opts.name
        || parsed.spec.project != opts.project
    {
        return Err(usage("unexpected application or project"));
    }
    let Some(src) = &parsed.spec.source else {
        return Err(usage("only single-source applications are supported"));
    };
    if parsed.spec.sources.is_some() || src.repo_url.trim().is_empty() {
        return Err(usage(
            "only single-source applications with non-empty repoURL are supported",
        ));
    }
    if parsed.status.sync.revision != opts.revision || parsed.status.sync.status != "Synced" {
        return Err(LinchpinError::Usage(
            "sync status or GitOps revision mismatch".to_string(),
        ));
    }
    if parsed.status.health.status != "Healthy" {
        return Err(LinchpinError::Usage(
            "application is not healthy".to_string(),
        ));
    }
    if !parsed.status.summary.images.iter().any(|i| i == opts.image) {
        return Err(LinchpinError::Usage(
            "expected image absent from Argo summary".to_string(),
        ));
    }
    let promotion = if let Some(env) = opts.envelope {
        let (_, img_digest) = opts.image.split_once('@').unwrap_or(("", ""));
        Some(verify_promotion(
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
        )?)
    } else {
        None
    };
    Ok(RolloutVerdict {
        app: opts.name.to_string(),
        project: opts.project.to_string(),
        revision: opts.revision.to_string(),
        image: opts.image.to_string(),
        evidence: "argo_summary".to_string(),
        promotion,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_regexes_compile_and_match() {
        assert!(RECEIPT_ID_RE.is_match("rcpt_20261226_abc1234_deadbeef"));
        let zeros = "0".repeat(64);
        assert!(DIGEST_RE.is_match(&format!("sha256:{zeros}")));
        assert!(REV_RE.is_match(&"a".repeat(40)));
        assert!(IMAGE_RE.is_match(&format!("ghcr.io/demo/app@sha256:{zeros}")));
    }

    #[test]
    fn jiff_receipt_date_is_eight_ascii_digits() {
        let date = Timestamp::now().strftime("%Y%m%d").to_string();
        assert_eq!(date.len(), 8, "date={date}");
        assert!(date.bytes().all(|b| b.is_ascii_digit()), "date={date}");
    }
}

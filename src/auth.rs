//! Zero-oracle scoped authorization (`AuthorizedScope` type-state capability token),
//! `grants(user) ∩ grants(workload)` policy with live epoch rotation, HMAC-SHA256 cursors,
//! lock-free `governor` rate limiters, and `prometheus-client` metrics (Invariants B5, B6).

use crate::model::{canonical, LinchpinError, Result};
use crate::repos::RepoDirectory;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use governor::{clock::DefaultClock, state::InMemoryState, state::NotKeyed, Quota, RateLimiter};
use hmac::{Hmac, Mac};
use prometheus_client::encoding::text::encode;
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::registry::Registry;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::RwLock;
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;
type DirectLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

/// Capability token required by `Investigation::open`.
/// Private inner field makes bypassing authorization a compile-time error outside this module.
#[derive(Debug, Clone)]
pub struct AuthorizedScope {
    allowed: Option<BTreeSet<String>>, // `None` only for explicit local CLI/unrestricted mode.
    /// How repos outside and inside the scope may be spelled. Filled in by [`Self::resolve`].
    denied_spellings: BTreeSet<String>,
    allowed_spellings: BTreeSet<String>,
}

impl AuthorizedScope {
    pub fn unrestricted_local() -> Self {
        Self {
            allowed: None,
            denied_spellings: BTreeSet::new(),
            allowed_spellings: BTreeSet::new(),
        }
    }

    pub fn from_repos(repos: BTreeSet<String>) -> Self {
        Self {
            allowed: Some(repos),
            denied_spellings: BTreeSet::new(),
            allowed_spellings: BTreeSet::new(),
        }
    }

    /// The same grants, naming repos by key. A grant on a name covers the repo that has it now,
    /// and never a repo whose name only starts the same way.
    pub fn resolve(&self, repos: &RepoDirectory) -> Self {
        let Some(names) = &self.allowed else {
            return self.clone();
        };
        let allowed: BTreeSet<String> = names.iter().map(|n| repos.key(n)).collect();
        let (denied_spellings, allowed_spellings) = repos.split_spellings(&allowed);
        Self {
            allowed: Some(allowed),
            denied_spellings,
            allowed_spellings,
        }
    }

    /// Whether `text` mentions a repo outside this scope by any name it has had. A longer name of
    /// a repo in scope is not a mention of the shorter one inside it.
    pub(crate) fn mentions_denied_repo(&self, text: &str) -> bool {
        self.denied_spellings.iter().any(|denied| {
            text.match_indices(denied.as_str()).any(|(at, _)| {
                let end = at + denied.len();
                !self.allowed_spellings.iter().any(|ok| {
                    ok.len() > denied.len()
                        && text
                            .match_indices(ok.as_str())
                            .any(|(from, _)| from <= at && end <= from + ok.len())
                })
            })
        })
    }

    pub fn is_unrestricted(&self) -> bool {
        self.allowed.is_none()
    }

    pub fn allows_repo(&self, repo: &str) -> bool {
        match &self.allowed {
            None => true,
            Some(set) => set.contains(repo),
        }
    }

    pub fn allowed_repos(&self) -> Option<&BTreeSet<String>> {
        self.allowed.as_ref()
    }
}

#[derive(Debug, Clone)]
pub struct Principal {
    pub user: String,
    pub workload: String,
    pub lane: String,
    pub epoch: String,
    allowed_repos: BTreeSet<String>,
}

impl Principal {
    pub fn subject(&self) -> String {
        canonical(&[&self.user, &self.workload])
    }

    pub fn scope(&self) -> AuthorizedScope {
        AuthorizedScope::from_repos(self.allowed_repos.clone())
    }

    pub fn allowed_repos(&self) -> &BTreeSet<String> {
        &self.allowed_repos
    }
}

#[derive(Debug, Deserialize)]
struct PolicyFile {
    epoch: String,
    hmac_secret: String,
    #[serde(default)]
    users: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    workloads: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    lanes: Option<BTreeMap<String, usize>>,
}

struct PolicyInner {
    epoch: String,
    hmac_secret: Vec<u8>,
    users: BTreeMap<String, BTreeSet<String>>,
    workloads: BTreeMap<String, BTreeSet<String>>,
    lanes: BTreeMap<String, usize>,
}

/// Thread-safe grant policy enforcing `grants(user) ∩ grants(workload)` with live epoch rotation.
pub struct GrantPolicy {
    inner: RwLock<PolicyInner>,
}

impl GrantPolicy {
    pub fn new(
        epoch: impl Into<String>,
        hmac_secret: Vec<u8>,
        users: BTreeMap<String, BTreeSet<String>>,
        workloads: BTreeMap<String, BTreeSet<String>>,
        lanes: Option<BTreeMap<String, usize>>,
    ) -> Result<Self> {
        let ep = epoch.into();
        if ep.is_empty() || hmac_secret.is_empty() {
            return Err(LinchpinError::Usage(
                "policy requires non-empty epoch and hmac_secret".to_string(),
            ));
        }
        let default_lanes = BTreeMap::from([
            ("human".to_string(), 60),
            ("agent".to_string(), 225),
            ("ci".to_string(), 15),
        ]);
        Ok(Self {
            inner: RwLock::new(PolicyInner {
                epoch: ep,
                hmac_secret,
                users,
                workloads,
                lanes: lanes.unwrap_or(default_lanes),
            }),
        })
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        let parsed: PolicyFile = serde_json::from_str(&raw)?;
        let users = parsed
            .users
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
        let workloads = parsed
            .workloads
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
        Self::new(
            parsed.epoch,
            parsed.hmac_secret.into_bytes(),
            users,
            workloads,
            parsed.lanes,
        )
    }

    pub fn epoch(&self) -> String {
        self.epoch_and_secret().0
    }

    pub fn hmac_secret(&self) -> Vec<u8> {
        self.epoch_and_secret().1
    }

    pub fn try_epoch_and_secret(&self) -> Result<(String, Vec<u8>)> {
        let g = self.inner.read().map_err(|_| {
            LinchpinError::Storage("authorization policy lock poisoned".to_string())
        })?;
        Ok((g.epoch.clone(), g.hmac_secret.clone()))
    }

    pub fn epoch_and_secret(&self) -> (String, Vec<u8>) {
        match self.inner.read() {
            Ok(g) => (g.epoch.clone(), g.hmac_secret.clone()),
            Err(_) => (String::new(), Vec::new()),
        }
    }

    pub fn lanes(&self) -> BTreeMap<String, usize> {
        match self.inner.read() {
            Ok(g) => g.lanes.clone(),
            Err(_) => BTreeMap::new(),
        }
    }

    pub fn authorize(&self, user: &str, workload: &str, lane: &str) -> Principal {
        let Ok(guard) = self.inner.read() else {
            return Principal {
                user: user.to_string(),
                workload: workload.to_string(),
                lane: "unknown".to_string(),
                epoch: "\0poisoned".to_string(),
                allowed_repos: BTreeSet::new(),
            };
        };
        let allowed_repos = match (guard.users.get(user), guard.workloads.get(workload)) {
            (Some(u), Some(w)) => u.intersection(w).cloned().collect(),
            _ => BTreeSet::new(), // Fail closed.
        };
        let chosen_lane = if guard.lanes.contains_key(lane) {
            lane.to_string()
        } else {
            "unknown".to_string()
        };
        Principal {
            user: user.to_string(),
            workload: workload.to_string(),
            lane: chosen_lane,
            epoch: guard.epoch.clone(),
            allowed_repos,
        }
    }

    pub fn rotate_epoch(
        &self,
        new_epoch: impl Into<String>,
        users: Option<BTreeMap<String, BTreeSet<String>>>,
        workloads: Option<BTreeMap<String, BTreeSet<String>>>,
    ) -> Result<()> {
        let ep = new_epoch.into();
        if ep.is_empty() {
            return Err(LinchpinError::Usage("epoch must be non-empty".to_string()));
        }
        let mut guard = self.inner.write().map_err(|_| {
            LinchpinError::Storage("authorization policy lock poisoned".to_string())
        })?;
        let next = PolicyInner {
            epoch: ep,
            hmac_secret: guard.hmac_secret.clone(),
            users: users.unwrap_or_else(|| guard.users.clone()),
            workloads: workloads.unwrap_or_else(|| guard.workloads.clone()),
            lanes: guard.lanes.clone(),
        };
        *guard = next;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CursorPayload {
    pub subject: String,
    pub epoch: String,
    pub view: String,
    pub sort_key: String,
    pub offset: usize,
}

pub fn sign_cursor(
    secret: &[u8],
    subject: &str,
    epoch: &str,
    view: &str,
    sort_key: &str,
    offset: usize,
) -> String {
    let payload = CursorPayload {
        subject: subject.to_string(),
        epoch: epoch.to_string(),
        view: view.to_string(),
        sort_key: sort_key.to_string(),
        offset,
    };
    let encoded = URL_SAFE_NO_PAD.encode(canonical(&payload).as_bytes());
    #[expect(
        clippy::expect_used,
        reason = "RFC 2104 HMAC-SHA256 accepts any key length; KeyInit::new_from_slice is infallible for Hmac<Sha256>"
    )]
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(encoded.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{encoded}.{sig}")
}

pub fn verify_cursor(
    secret: &[u8],
    cursor: &str,
    subject: &str,
    epoch: &str,
    view: &str,
    expected_sort_key: &str,
) -> Result<CursorPayload> {
    let deny = || LinchpinError::Forbidden("cursor revoked or invalid".to_string());
    let (encoded, sig_hex) = cursor.split_once('.').ok_or_else(deny)?;
    if encoded.is_empty() || sig_hex.is_empty() {
        return Err(deny());
    }
    if sig_hex.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(deny());
    }
    let sig_bytes = hex::decode(sig_hex).map_err(|_| deny())?;
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| deny())?;
    mac.update(encoded.as_bytes());
    mac.verify_slice(&sig_bytes).map_err(|_| deny())?;
    let decoded = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| deny())?;
    let payload: CursorPayload = serde_json::from_slice(&decoded).map_err(|_| deny())?;
    if payload.subject != subject
        || payload.epoch != epoch
        || payload.view != view
        || payload.sort_key != expected_sort_key
    {
        return Err(deny());
    }
    Ok(payload)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefsSignedCursorPayload {
    pub subject: String,
    pub epoch: String,
    pub view: String,
    pub query_key: String,
    pub inner_cursor: String,
}

pub fn sign_refs_cursor(
    secret: &[u8],
    subject: &str,
    epoch: &str,
    view: &str,
    query_key: &str,
    inner_cursor: &str,
) -> String {
    let payload = RefsSignedCursorPayload {
        subject: subject.to_string(),
        epoch: epoch.to_string(),
        view: view.to_string(),
        query_key: query_key.to_string(),
        inner_cursor: inner_cursor.to_string(),
    };
    let encoded = URL_SAFE_NO_PAD.encode(canonical(&payload).as_bytes());
    #[expect(
        clippy::expect_used,
        reason = "RFC 2104 HMAC-SHA256 accepts any key length; KeyInit::new_from_slice is infallible for Hmac<Sha256>"
    )]
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(encoded.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{encoded}.{sig}")
}

pub fn verify_refs_cursor(
    secret: &[u8],
    cursor: &str,
    subject: &str,
    epoch: &str,
    view: &str,
    expected_query_key: &str,
) -> Result<RefsSignedCursorPayload> {
    let deny = || LinchpinError::Forbidden("cursor revoked or invalid".to_string());
    let (encoded, sig_hex) = cursor.split_once('.').ok_or_else(deny)?;
    if encoded.is_empty() || sig_hex.is_empty() {
        return Err(deny());
    }
    if sig_hex.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(deny());
    }
    let sig_bytes = hex::decode(sig_hex).map_err(|_| deny())?;
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| deny())?;
    mac.update(encoded.as_bytes());
    mac.verify_slice(&sig_bytes).map_err(|_| deny())?;
    let decoded = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| deny())?;
    let payload: RefsSignedCursorPayload = serde_json::from_slice(&decoded).map_err(|_| deny())?;
    if payload.subject != subject
        || payload.epoch != epoch
        || payload.view != view
        || payload.query_key != expected_query_key
    {
        return Err(deny());
    }
    Ok(payload)
}

fn build_limiter(cap: usize, window: Duration) -> Result<Option<DirectLimiter>> {
    if cap == 0 {
        return Ok(None);
    }
    let burst = NonZeroU32::new(cap.min(u32::MAX as usize) as u32)
        .ok_or_else(|| LinchpinError::Usage("lane capacity must be positive".to_string()))?;
    let period = window
        .checked_div(burst.get())
        .filter(|d| !d.is_zero())
        .unwrap_or_else(|| Duration::from_nanos(1));
    let quota = Quota::with_period(period)
        .ok_or_else(|| LinchpinError::Usage("invalid rate-limit window".to_string()))?
        .allow_burst(burst);
    Ok(Some(RateLimiter::direct(quota)))
}

/// Lock-free per-lane GCRA rate limiter backed by `governor`.
pub struct WeightedFairQueue {
    limiters: BTreeMap<String, Option<DirectLimiter>>,
    window: Duration,
}

impl WeightedFairQueue {
    pub fn new(limits: BTreeMap<String, usize>, window: Duration) -> Result<Self> {
        if window.is_zero() {
            return Err(LinchpinError::Usage("window must be positive".to_string()));
        }
        let mut limiters = BTreeMap::new();
        for (lane, &cap) in &limits {
            limiters.insert(lane.clone(), build_limiter(cap, window)?);
        }
        Ok(Self { limiters, window })
    }

    #[expect(
        clippy::expect_used,
        reason = "compile-time constant non-zero fleet quotas (human=60, agent=225, ci=15, window=1s)"
    )]
    pub fn default_fleet() -> Self {
        Self::new(
            BTreeMap::from([
                ("human".to_string(), 60),
                ("agent".to_string(), 225),
                ("ci".to_string(), 15),
            ]),
            Duration::from_secs(1),
        )
        .expect("default fleet quotas are valid")
    }

    pub fn lane_names(&self) -> BTreeSet<String> {
        self.limiters.keys().cloned().collect()
    }

    pub fn admit(&self, lane: &str) -> Result<()> {
        let retry_after = self.window.as_secs().clamp(1, 60);
        let Some(limiter) = self.limiters.get(lane).and_then(Option::as_ref) else {
            let key = if self.limiters.contains_key(lane) {
                lane
            } else {
                "unknown"
            };
            return Err(LinchpinError::RateLimited {
                lane: key.to_string(),
                retry_after,
            });
        };
        if limiter.check().is_ok() {
            Ok(())
        } else {
            Err(LinchpinError::RateLimited {
                lane: lane.to_string(),
                retry_after,
            })
        }
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ReqLabels {
    op: String,
    outcome: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ShedLabels {
    lane: String,
}

/// Thread-safe lock-free OpenMetrics/Prometheus counter registry backed by `prometheus-client`.
pub struct MetricsRegistry {
    registry: Registry,
    requests: Family<ReqLabels, Counter>,
    sheds: Family<ShedLabels, Counter>,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        let mut registry = Registry::default();
        let requests = Family::<ReqLabels, Counter>::default();
        let sheds = Family::<ShedLabels, Counter>::default();
        registry.register(
            "linchpin_requests",
            "Total Linchpin read requests by operation and outcome.",
            requests.clone(),
        );
        registry.register(
            "linchpin_429",
            "Total rate-limit sheds by traffic lane.",
            sheds.clone(),
        );
        Self {
            registry,
            requests,
            sheds,
        }
    }
}

impl MetricsRegistry {
    pub fn record_request(&self, op: &str, outcome: &str) {
        self.requests
            .get_or_create(&ReqLabels {
                op: op.to_string(),
                outcome: outcome.to_string(),
            })
            .inc();
    }

    pub fn record_shed(&self, lane: &str) {
        self.sheds
            .get_or_create(&ShedLabels {
                lane: lane.to_string(),
            })
            .inc();
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        let _ = encode(&mut out, &self.registry);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_fleet_quotas_initialize() {
        let fq = WeightedFairQueue::default_fleet();
        assert_eq!(
            fq.lane_names(),
            BTreeSet::from(["agent".to_string(), "ci".to_string(), "human".to_string()])
        );
    }

    #[test]
    fn poisoned_grant_policy_fails_closed() {
        let policy = GrantPolicy::new(
            "ep-1",
            b"secret".to_vec(),
            BTreeMap::from([(
                "alice".to_string(),
                BTreeSet::from(["demo/pricing".to_string()]),
            )]),
            BTreeMap::from([(
                "bot".to_string(),
                BTreeSet::from(["demo/pricing".to_string()]),
            )]),
            None,
        )
        .unwrap();
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                let _guard = policy.inner.write().unwrap();
                panic!("intentional poison");
            })
            .join()
        });
        assert!(policy.inner.is_poisoned());
        let principal = policy.authorize("alice", "bot", "human");
        assert!(principal.allowed_repos.is_empty());
        assert_eq!(principal.lane, "unknown");
        assert!(policy.lanes().is_empty());
        assert!(policy.try_epoch_and_secret().is_err());
        assert!(policy.rotate_epoch("ep-2", None, None).is_err());
        assert_ne!(principal.epoch, policy.epoch_and_secret().0);
    }
}

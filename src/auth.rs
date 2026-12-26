//! Pre-routing authorization (B5), epoch-bound signed cursors, weighted fair queues, and SLI metrics.

use crate::model::{canonical, LinchpinError, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

type HmacSha256 = Hmac<Sha256>;

/// Compile-time capability token enforcing pre-routing authorization (Invariant B5).
/// The query engine cannot be constructed without an `AuthorizedScope`.
#[derive(Debug, Clone)]
pub struct AuthorizedScope {
    allowed: Option<BTreeSet<String>>,
}

impl AuthorizedScope {
    /// Local single-user CLI/pilot scope with full repository visibility.
    pub fn unrestricted_local() -> Self {
        Self { allowed: None }
    }

    pub fn from_repos(repos: BTreeSet<String>) -> Self {
        Self {
            allowed: Some(repos),
        }
    }

    pub fn is_unrestricted(&self) -> bool {
        self.allowed.is_none()
    }

    pub fn allowed_repos(&self) -> Option<&BTreeSet<String>> {
        self.allowed.as_ref()
    }

    pub fn allows_repo(&self, repo: &str) -> bool {
        match &self.allowed {
            None => true,
            Some(set) => set.contains(repo),
        }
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
        AuthorizedScope {
            allowed: Some(self.allowed_repos.clone()),
        }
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
        self.inner
            .read()
            .expect("policy lock poisoned")
            .epoch
            .clone()
    }

    pub fn hmac_secret(&self) -> Vec<u8> {
        self.inner
            .read()
            .expect("policy lock poisoned")
            .hmac_secret
            .clone()
    }

    pub fn lanes(&self) -> BTreeMap<String, usize> {
        self.inner
            .read()
            .expect("policy lock poisoned")
            .lanes
            .clone()
    }

    pub fn authorize(&self, user: &str, workload: &str, lane: &str) -> Principal {
        let guard = self.inner.read().expect("policy lock poisoned");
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
        let mut guard = self.inner.write().expect("policy lock poisoned");
        guard.epoch = ep;
        if let Some(u) = users {
            guard.users = u;
        }
        if let Some(w) = workloads {
            guard.workloads = w;
        }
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
    let sig_bytes = hex::decode(sig_hex).map_err(|_| deny())?;
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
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

/// Thread-safe per-lane sliding-window bulkhead reserving capacity for human, agent, and CI traffic.
pub struct WeightedFairQueue {
    limits: BTreeMap<String, usize>,
    window: Duration,
    events: Mutex<BTreeMap<String, VecDeque<Instant>>>,
}

impl WeightedFairQueue {
    pub fn new(limits: BTreeMap<String, usize>, window: Duration) -> Result<Self> {
        if window.is_zero() {
            return Err(LinchpinError::Usage("window must be positive".to_string()));
        }
        Ok(Self {
            limits,
            window,
            events: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn default_fleet() -> Self {
        Self {
            limits: BTreeMap::from([
                ("human".to_string(), 60),
                ("agent".to_string(), 225),
                ("ci".to_string(), 15),
            ]),
            window: Duration::from_secs(1),
            events: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn lane_names(&self) -> BTreeSet<String> {
        self.limits.keys().cloned().collect()
    }

    pub fn admit(&self, lane: &str) -> Result<()> {
        let (key, cap) = if let Some(&c) = self.limits.get(lane) {
            (lane, c)
        } else {
            let min_cap = self.limits.values().copied().min().unwrap_or(1).max(1);
            ("unknown", min_cap)
        };
        let now = Instant::now();
        let mut guard = self.events.lock().expect("fair queue lock poisoned");
        let bucket = guard.entry(key.to_string()).or_default();
        while let Some(&front) = bucket.front() {
            if now.duration_since(front) >= self.window {
                bucket.pop_front();
            } else {
                break;
            }
        }
        if bucket.len() >= cap {
            let wait = bucket
                .front()
                .map(|&f| {
                    let rem = self.window.saturating_sub(now.duration_since(f));
                    rem.as_secs().max(1)
                })
                .unwrap_or(1);
            return Err(LinchpinError::RateLimited {
                lane: key.to_string(),
                retry_after: wait,
            });
        }
        bucket.push_back(now);
        Ok(())
    }
}

/// Thread-safe Prometheus counter registry for SLI and bulkhead shedding telemetry.
#[derive(Default)]
pub struct MetricsRegistry {
    inner: Mutex<MetricsInner>,
}

#[derive(Default)]
struct MetricsInner {
    requests: BTreeMap<(String, String), u64>,
    sheds: BTreeMap<String, u64>,
}

fn escape_prom_label(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

impl MetricsRegistry {
    pub fn record_request(&self, op: &str, outcome: &str) {
        let mut guard = self.inner.lock().expect("metrics lock poisoned");
        *guard
            .requests
            .entry((op.to_string(), outcome.to_string()))
            .or_insert(0) += 1;
    }

    pub fn record_shed(&self, lane: &str) {
        let mut guard = self.inner.lock().expect("metrics lock poisoned");
        *guard.sheds.entry(lane.to_string()).or_insert(0) += 1;
    }

    pub fn snapshot(&self) -> Value {
        let guard = self.inner.lock().expect("metrics lock poisoned");
        serde_json::json!({
            "requests": guard.requests.iter().map(|((o, r), c)| (format!("{o}:{r}"), *c)).collect::<BTreeMap<_, _>>(),
            "sheds": guard.sheds.clone(),
        })
    }

    pub fn render_prometheus(&self) -> String {
        let guard = self.inner.lock().expect("metrics lock poisoned");
        let mut out = String::from(
            "# HELP linchpin_requests_total Total Linchpin read requests by operation and outcome.\n\
             # TYPE linchpin_requests_total counter\n",
        );
        for ((op, outcome), count) in &guard.requests {
            out.push_str(&format!(
                "linchpin_requests_total{{op=\"{}\",outcome=\"{}\"}} {count}\n",
                escape_prom_label(op),
                escape_prom_label(outcome),
            ));
        }
        out.push_str(
            "# HELP linchpin_429_total Total rate-limit sheds by traffic lane.\n\
             # TYPE linchpin_429_total counter\n",
        );
        for (lane, count) in &guard.sheds {
            out.push_str(&format!(
                "linchpin_429_total{{lane=\"{}\"}} {count}\n",
                escape_prom_label(lane),
            ));
        }
        out
    }
}

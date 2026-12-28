//! Stateless HTTP/1.1 + HTTP/2 read service (`axum`) with pre-routing zero-oracle authorization,
//! epoch-bound signed cursors, weighted fair-queue bulkheads (429), strict gap errors (409), and metrics.

use crate::activity::{run_activity, ActivityRequest, GitHub};
use crate::auth::{
    sign_cursor, sign_refs_cursor, verify_cursor, verify_refs_cursor, AuthorizedScope, GrantPolicy,
    MetricsRegistry, Principal, WeightedFairQueue,
};
use crate::engine::{diff, query, scoped_view, QueryRequest};
use crate::model::{digest, LinchpinError, Operation};
use crate::search::{run_refs, search, RefsRequest, SearchMode, SearchRequest};
use crate::store::Store;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use url::Url;

const ALLOWED_HOSTS: &[&str] = &["localhost", "127.0.0.1", "[::1]"];
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn Store>,
    pub policy: Option<Arc<GrantPolicy>>,
    pub fair_queue: Option<Arc<WeightedFairQueue>>,
    pub metrics: Arc<MetricsRegistry>,
}

impl AppState {
    pub fn local(store: Arc<dyn Store>) -> Self {
        Self {
            store,
            policy: None,
            fair_queue: None,
            metrics: Arc::new(MetricsRegistry::default()),
        }
    }
}

#[derive(Clone)]
struct CallerContext {
    scope: AuthorizedScope,
    principal: Option<Principal>,
}

fn error_response(err: LinchpinError) -> Response {
    let status = match &err {
        LinchpinError::Usage(_) => StatusCode::UNPROCESSABLE_ENTITY,
        LinchpinError::NotFound(_) => StatusCode::NOT_FOUND,
        LinchpinError::Forbidden(_) => StatusCode::FORBIDDEN,
        LinchpinError::RateLimited { retry_after, .. } => {
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"detail": err.to_string()})),
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            return resp;
        }
        LinchpinError::Io(_) | LinchpinError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({"detail": err.to_string()}))).into_response()
}

fn bad_req(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"detail": msg}))).into_response()
}

fn json_resp(res: crate::model::Result<Value>) -> Response {
    match res {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(err) => error_response(err),
    }
}

fn strict_json_resp(res: crate::model::Result<Value>, require_complete: bool) -> Response {
    match res {
        Ok(v)
            if require_complete
                && v.get("coverage").and_then(Value::as_str) != Some("indexed_scope") =>
        {
            (StatusCode::CONFLICT, Json(v)).into_response()
        }
        other => json_resp(other),
    }
}

fn valid_port(p: &str) -> bool {
    !p.is_empty()
        && p.bytes().all(|b| b.is_ascii_digit())
        && matches!(p.parse::<u16>(), Ok(1..=65535))
}

fn host_allowed(host_hdr: &str) -> bool {
    if host_hdr.is_empty()
        || host_hdr.contains(['@', '/', '?', '#', '\\', '%'])
        || host_hdr.chars().any(char::is_whitespace)
    {
        return false;
    }
    let raw_host = if let Some(rest) = host_hdr.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() && !after.strip_prefix(':').is_some_and(valid_port) {
            return false;
        }
        format!("[{inner}]")
    } else if let Some((h, p)) = host_hdr.rsplit_once(':') {
        if !valid_port(p) {
            return false;
        }
        h.to_string()
    } else {
        host_hdr.to_string()
    };
    let is_allowed = |h: &str| {
        ALLOWED_HOSTS.contains(
            &h.strip_suffix('.')
                .unwrap_or(h)
                .to_ascii_lowercase()
                .as_str(),
        )
    };
    if !is_allowed(&raw_host) {
        return false;
    }
    Url::parse(&format!("http://{host_hdr}")).is_ok_and(|parsed| {
        parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.port() != Some(0)
            && parsed.query().is_none()
            && parsed.fragment().is_none()
            && parsed.host_str().is_some_and(is_allowed)
    })
}

async fn guard_middleware(
    State(state): State<AppState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let hosts: Vec<_> = req.headers().get_all(header::HOST).iter().collect();
    let host_str = match hosts.as_slice() {
        [] => None,
        [v] => match v.to_str() {
            Ok(s) if host_allowed(s) => Some(s.to_string()),
            _ => return bad_req("invalid host header"),
        },
        _ => return bad_req("duplicate host header"),
    };
    if let Some(auth) = req.uri().authority().map(|a| a.as_str()) {
        if !host_allowed(auth)
            || host_str
                .as_deref()
                .is_some_and(|h| !h.eq_ignore_ascii_case(auth))
        {
            return bad_req("invalid authority header");
        }
    }
    let path = req.uri().path().to_string();
    if !path.starts_with("/v1/") {
        return next.run(req).await;
    }
    let op = path
        .split('/')
        .nth(2)
        .filter(|s| {
            matches!(
                *s,
                "views" | "query" | "diff" | "search" | "refs" | "capsule" | "activity"
            )
        })
        .unwrap_or("other");
    let lane_hdrs: Vec<_> = req.headers().get_all("x-linchpin-lane").iter().collect();
    let lane_hdr = match lane_hdrs.as_slice() {
        [] => "human".to_string(),
        [v] => match v.to_str() {
            Ok(s) => s.to_string(),
            Err(_) => {
                state.metrics.record_request(op, "bad");
                return bad_req("invalid traffic lane");
            }
        },
        _ => {
            state.metrics.record_request(op, "bad");
            return bad_req("duplicate traffic lane header");
        }
    };
    let lane_ok = if let Some(policy) = &state.policy {
        policy.lanes().contains_key(&lane_hdr)
    } else if let Some(fq) = &state.fair_queue {
        fq.lane_names().contains(&lane_hdr)
    } else {
        matches!(lane_hdr.as_str(), "human" | "agent" | "ci")
    };
    if !lane_ok {
        state.metrics.record_request(op, "bad");
        return bad_req("invalid traffic lane");
    }
    for hdr_name in ["x-linchpin-user", "x-linchpin-workload"] {
        if req.headers().get_all(hdr_name).iter().count() > 1 {
            state.metrics.record_request(op, "bad");
            return bad_req("duplicate identity header");
        }
    }
    let caller = if let Some(policy) = &state.policy {
        let hdr = |k: &str| {
            req.headers()
                .get(k)
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.trim().is_empty())
        };
        let (Some(u), Some(w)) = (hdr("x-linchpin-user"), hdr("x-linchpin-workload")) else {
            state.metrics.record_request(op, "bad");
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"detail": "missing caller identity headers"})),
            )
                .into_response();
        };
        let principal = policy.authorize(u, w, &lane_hdr);
        CallerContext {
            scope: principal.scope(),
            principal: Some(principal),
        }
    } else {
        CallerContext {
            scope: AuthorizedScope::unrestricted_local(),
            principal: None,
        }
    };
    let effective_lane = caller
        .principal
        .as_ref()
        .map(|p| p.lane.as_str())
        .unwrap_or(&lane_hdr);
    if let Some(fq) = &state.fair_queue {
        if let Err(err) = fq.admit(effective_lane) {
            state.metrics.record_shed(effective_lane);
            state.metrics.record_request(op, "bad");
            return error_response(err);
        }
    }
    req.extensions_mut().insert(caller);
    let resp = next.run(req).await;
    let outcome = if resp.status().is_success() || resp.status().is_redirection() {
        "good"
    } else {
        "bad"
    };
    state.metrics.record_request(op, outcome);
    resp
}

async fn healthz() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

async fn get_metrics(State(state): State<AppState>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        state.metrics.render_prometheus(),
    )
        .into_response()
}

async fn get_view(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerContext>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    match scoped_view(state.store.as_ref(), &name, &caller.scope) {
        Ok(data) => (StatusCode::OK, Json(data)).into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize)]
struct QueryBody {
    view: String,
    op: Operation,
    node: String,
    #[serde(default)]
    to: Option<String>,
    #[serde(default = "def_n::<6>")]
    depth: usize,
    #[serde(default = "def_n::<500>")]
    limit: usize,
    #[serde(default)]
    kinds: Option<Vec<String>>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    page_size: Option<usize>,
    #[serde(default)]
    require_complete: bool,
}

fn def_n<const N: usize>() -> usize {
    N
}

fn apply_pagination(
    mut result: Value,
    resolved_view: &str,
    query_key: &str,
    cursor: Option<&str>,
    page_size: Option<usize>,
    caller: &CallerContext,
    policy: Option<&GrantPolicy>,
) -> crate::model::Result<Value> {
    if cursor.is_none() && page_size.is_none() {
        return Ok(result);
    }
    let (Some(pol), Some(principal)) = (policy, caller.principal.as_ref()) else {
        return Err(LinchpinError::Forbidden(
            "cursor pagination requires an active GrantPolicy".to_string(),
        ));
    };
    let (epoch, secret) = pol.try_epoch_and_secret()?;
    if principal.epoch != epoch {
        return Err(LinchpinError::Forbidden(
            "principal authorization epoch is stale".to_string(),
        ));
    }
    let offset = match cursor {
        Some(c) => {
            verify_cursor(
                &secret,
                c,
                &principal.subject(),
                &epoch,
                resolved_view,
                query_key,
            )?
            .offset
        }
        None => 0,
    };
    let edges = result
        .get("edges")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let size = page_size.unwrap_or_else(|| edges.len().max(1));
    if !(1..=5000).contains(&size) {
        return Err(LinchpinError::Usage(
            "page_size must be 1..5000".to_string(),
        ));
    }
    let end = (offset + size).min(edges.len());
    let slice = if offset < edges.len() {
        edges[offset..end].to_vec()
    } else {
        Vec::new()
    };
    let next_cursor = (end < edges.len()).then(|| {
        sign_cursor(
            &secret,
            &principal.subject(),
            &epoch,
            resolved_view,
            query_key,
            end,
        )
    });
    result["edges"] = Value::Array(slice);
    result["next_cursor"] = json!(next_cursor);
    Ok(result)
}

async fn post_query(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerContext>,
    Json(body): Json<QueryBody>,
) -> Response {
    let resolved_view = match state.store.resolve_view_name(&body.view) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let query_key = digest(&json!([
        body.op.as_str(),
        &body.node,
        &body.to,
        body.depth,
        body.limit,
        &body.kinds
    ]));
    let kind_refs: Option<Vec<&str>> = body
        .kinds
        .as_ref()
        .map(|ks| ks.iter().map(String::as_str).collect());
    let req = QueryRequest {
        view: &resolved_view,
        op: body.op,
        node: &body.node,
        to: body.to.as_deref(),
        depth: body.depth,
        limit: body.limit,
        kinds: kind_refs.as_deref(),
    };
    strict_json_resp(
        query(state.store.as_ref(), &req, &caller.scope).and_then(|mut r| {
            r["view"] = json!(&body.view);
            apply_pagination(
                r,
                &resolved_view,
                &query_key,
                body.cursor.as_deref(),
                body.page_size,
                &caller,
                state.policy.as_deref(),
            )
        }),
        body.require_complete,
    )
}

#[derive(Deserialize)]
struct DiffBody {
    view: String,
    head: String,
    repo: String,
    #[serde(default = "def_n::<6>")]
    depth: usize,
    #[serde(default = "def_n::<500>")]
    limit: usize,
    #[serde(default)]
    require_complete: bool,
}

async fn post_diff(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerContext>,
    Json(body): Json<DiffBody>,
) -> Response {
    strict_json_resp(
        diff(
            state.store.as_ref(),
            &body.view,
            &body.head,
            &body.repo,
            body.depth,
            body.limit,
            &caller.scope,
        ),
        body.require_complete,
    )
}

#[derive(Deserialize)]
struct SearchBody {
    view: String,
    text: String,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    mode: SearchMode,
    #[serde(default)]
    path: Option<String>,
    #[serde(default = "def_n::<20>")]
    limit: usize,
    #[serde(default)]
    require_complete: bool,
}

async fn post_search(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerContext>,
    Json(body): Json<SearchBody>,
) -> Response {
    let strict = body.require_complete;
    // A text search can take seconds, and other requests must not wait for it.
    let task = tokio::task::spawn_blocking(move || {
        let request = SearchRequest {
            view: &body.view,
            text: &body.text,
            mode: body.mode,
            repo: body.repo.as_deref(),
            path: body.path.as_deref(),
            limit: body.limit,
        };
        search(state.store.as_ref(), &request, &caller.scope)
    });
    let res = task
        .await
        .unwrap_or_else(|e| Err(LinchpinError::Io(format!("search stopped: {e}"))));
    strict_json_resp(res, strict)
}

#[derive(Deserialize)]
struct ActivityBody {
    view: String,
    repo: String,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    about: Option<String>,
    #[serde(default = "def_n::<10>")]
    limit: usize,
}

async fn post_activity(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerContext>,
    Json(body): Json<ActivityBody>,
) -> Response {
    let request = ActivityRequest {
        view: &body.view,
        repo: &body.repo,
        file: body.file.as_deref(),
        about: body.about.as_deref(),
        limit: body.limit,
    };
    let res = match GitHub::from_env() {
        Ok(github) => run_activity(state.store.as_ref(), &github, &request, &caller.scope).await,
        Err(e) => Err(e),
    };
    strict_json_resp(res, false)
}

#[derive(Deserialize)]
struct RefsBody {
    view: String,
    repo: String,
    file: String,
    line: usize,
    column: usize,
    #[serde(default)]
    encoding: Option<String>,
    #[serde(default = "def_n::<20>")]
    limit: usize,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    require_complete: bool,
}

async fn post_refs(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerContext>,
    Json(body): Json<RefsBody>,
) -> Response {
    let resolved_view = match state.store.resolve_view_name(&body.view) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let query_key = digest(&json!([
        &body.repo,
        &body.file,
        body.line,
        body.column,
        &body.encoding
    ]));
    let policy_state = if let Some(pol) = state.policy.as_deref() {
        let Some(principal) = caller.principal.as_ref() else {
            return error_response(LinchpinError::Forbidden(
                "missing authenticated principal".to_string(),
            ));
        };
        let (epoch, secret) = match pol.try_epoch_and_secret() {
            Ok(v) => v,
            Err(err) => return error_response(err),
        };
        if principal.epoch != epoch {
            return error_response(LinchpinError::Forbidden(
                "principal authorization epoch is stale".to_string(),
            ));
        }
        let inner = match body.cursor.as_deref() {
            Some(c) => match verify_refs_cursor(
                &secret,
                c,
                &principal.subject(),
                &epoch,
                &resolved_view,
                &query_key,
            ) {
                Ok(p) => Some(p.inner_cursor),
                Err(err) => return error_response(err),
            },
            None => None,
        };
        Some((principal.subject(), epoch, secret, inner))
    } else {
        None
    };
    let inner_cursor = policy_state
        .as_ref()
        .map(|(_, _, _, c)| c.as_deref())
        .unwrap_or(body.cursor.as_deref());
    let req = RefsRequest {
        view: &resolved_view,
        repo: &body.repo,
        file: &body.file,
        line: body.line,
        column: body.column,
        encoding: body.encoding.as_deref(),
        limit: body.limit,
        cursor: inner_cursor,
    };
    strict_json_resp(
        run_refs(state.store.as_ref(), &req, &caller.scope).map(|mut r| {
            r["view"] = json!(&body.view);
            if let Some((subj, epoch, secret, _)) = policy_state {
                let signed = r.get("next_cursor").and_then(Value::as_str).map(|inner| {
                    sign_refs_cursor(&secret, &subj, &epoch, &resolved_view, &query_key, inner)
                });
                r["next_cursor"] = json!(signed);
            }
            r
        }),
        body.require_complete,
    )
}

#[derive(Deserialize)]
struct CapsuleBody {
    view: String,
    focus: String,
    #[serde(default = "def_n::<2>")]
    radius_hops: usize,
    #[serde(default = "def_n::<3500>")]
    max_tokens: usize,
    #[serde(default)]
    include: Option<Vec<String>>,
    #[serde(default)]
    require_complete: bool,
}

async fn post_capsule(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerContext>,
    Json(body): Json<CapsuleBody>,
) -> Response {
    let opts = crate::primitives::CapsuleOptions {
        view: &body.view,
        focus: &body.focus,
        radius_hops: body.radius_hops,
        max_tokens: body.max_tokens,
        include: body.include.as_deref(),
        workspace_root: None,
        presubmit_policy: None,
    };
    strict_json_resp(
        crate::primitives::capsule(state.store.as_ref(), &opts, &caller.scope),
        body.require_complete,
    )
}

pub fn create_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(get_metrics))
        .route("/v1/views/{*name}", get(get_view))
        .route("/v1/query", post(post_query))
        .route("/v1/diff", post(post_diff))
        .route("/v1/search", post(post_search))
        .route("/v1/refs", post(post_refs))
        .route("/v1/activity", post(post_activity))
        .route("/v1/capsule", post(post_capsule))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            guard_middleware,
        ))
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .with_state(state)
}

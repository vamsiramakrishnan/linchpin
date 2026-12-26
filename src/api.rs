//! Stateless HTTP/1.1 + HTTP/2 read service (`axum`) with pre-routing zero-oracle authorization,
//! epoch-bound signed cursors, weighted fair-queue bulkheads (429), strict gap errors (409), and metrics.

use crate::auth::{
    sign_cursor, verify_cursor, AuthorizedScope, GrantPolicy, MetricsRegistry, Principal,
    WeightedFairQueue,
};
use crate::engine::{diff, filter_view_for_scope, query, QueryRequest};
use crate::model::{digest, LinchpinError, Operation};
use crate::search::{run_refs, run_search, run_zoekt_search, RefsRequest};
use crate::store::Store;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Request, State};
use axum::http::uri::Authority;
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

const ALLOWED_HOSTS: &[&str] = &["localhost", "127.0.0.1", "[::1]"];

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

fn host_allowed(host_hdr: &str) -> bool {
    if host_hdr.contains('@') || host_hdr.chars().any(char::is_whitespace) {
        return false;
    }
    let port_part = if let Some((_, after)) = host_hdr.split_once(']') {
        if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else {
            return false;
        }
    } else if let Some((_, after)) = host_hdr.split_once(':') {
        Some(after)
    } else {
        None
    };
    if let Some(p) = port_part {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if !matches!(p.parse::<u16>(), Ok(1..=65535)) {
            return false;
        }
    }
    let Ok(auth) = host_hdr.parse::<Authority>() else {
        return false;
    };
    let mut host = auth.host().to_ascii_lowercase();
    if host.ends_with('.') && !host.starts_with('[') {
        host.pop();
    }
    ALLOWED_HOSTS.contains(&host.as_str())
}

async fn guard_middleware(
    State(state): State<AppState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_none_or(host_allowed);
    if !host_ok {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"detail": "invalid host header"})),
        )
            .into_response();
    }
    let path = req.uri().path().to_string();
    if !path.starts_with("/v1/") {
        return next.run(req).await;
    }
    let op = path.split('/').nth(2).unwrap_or("unknown").to_string();
    let lane_hdr = req
        .headers()
        .get("x-linchpin-lane")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("human")
        .to_string();

    let lane_ok = if let Some(policy) = &state.policy {
        policy.lanes().contains_key(&lane_hdr)
    } else if let Some(fq) = &state.fair_queue {
        fq.lane_names().contains(&lane_hdr)
    } else {
        matches!(lane_hdr.as_str(), "human" | "agent" | "ci")
    };
    if !lane_ok {
        state.metrics.record_request(&op, "bad");
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"detail": "invalid traffic lane"})),
        )
            .into_response();
    }

    let caller = if let Some(policy) = &state.policy {
        let user = req
            .headers()
            .get("x-linchpin-user")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty());
        let workload = req
            .headers()
            .get("x-linchpin-workload")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty());
        let (Some(u), Some(w)) = (user, workload) else {
            state.metrics.record_request(&op, "bad");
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
            state.metrics.record_request(&op, "bad");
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
    state.metrics.record_request(&op, outcome);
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
    match state.store.view(&name) {
        Ok(data) => (
            StatusCode::OK,
            Json(filter_view_for_scope(data, &caller.scope)),
        )
            .into_response(),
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
    #[serde(default = "default_depth")]
    depth: usize,
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    kinds: Option<Vec<String>>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    page_size: Option<usize>,
}

fn default_depth() -> usize {
    6
}
fn default_limit() -> usize {
    500
}
fn default_search_limit() -> usize {
    20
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
    let secret = pol.hmac_secret();
    let epoch = pol.epoch();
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
    let size = page_size.unwrap_or(edges.len());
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
    let next_cursor = if end < edges.len() {
        Some(sign_cursor(
            &secret,
            &principal.subject(),
            &epoch,
            resolved_view,
            query_key,
            end,
        ))
    } else {
        None
    };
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
        &body.kinds,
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
    let res = query(state.store.as_ref(), &req, &caller.scope).and_then(|r| {
        apply_pagination(
            r,
            &resolved_view,
            &query_key,
            body.cursor.as_deref(),
            body.page_size,
            &caller,
            state.policy.as_deref(),
        )
    });
    match res {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize)]
struct DiffBody {
    view: String,
    head: String,
    repo: String,
    #[serde(default = "default_depth")]
    depth: usize,
    #[serde(default = "default_limit")]
    limit: usize,
}

async fn post_diff(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerContext>,
    Json(body): Json<DiffBody>,
) -> Response {
    match diff(
        state.store.as_ref(),
        &body.view,
        &body.head,
        &body.repo,
        body.depth,
        body.limit,
        &caller.scope,
    ) {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize)]
struct SearchBody {
    view: String,
    text: String,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    zoekt: bool,
    #[serde(default = "default_search_limit")]
    limit: usize,
}

async fn post_search(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerContext>,
    Json(body): Json<SearchBody>,
) -> Response {
    let res = if body.zoekt {
        run_zoekt_search(
            state.store.as_ref(),
            &body.view,
            &body.text,
            body.repo.as_deref(),
            body.limit,
            &caller.scope,
        )
        .await
    } else {
        run_search(
            state.store.as_ref(),
            &body.view,
            &body.text,
            body.repo.as_deref(),
            body.limit,
            &caller.scope,
        )
    };
    match res {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(err) => error_response(err),
    }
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
    #[serde(default = "default_search_limit")]
    limit: usize,
    #[serde(default)]
    require_complete: bool,
}

async fn post_refs(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerContext>,
    Json(body): Json<RefsBody>,
) -> Response {
    let req = RefsRequest {
        view: &body.view,
        repo: &body.repo,
        file: &body.file,
        line: body.line,
        column: body.column,
        encoding: body.encoding.as_deref(),
        limit: body.limit,
    };
    match run_refs(state.store.as_ref(), &req, &caller.scope) {
        Ok(v) => {
            if body.require_complete
                && v.get("coverage").and_then(Value::as_str) != Some("indexed_scope")
            {
                (StatusCode::CONFLICT, Json(v)).into_response()
            } else {
                (StatusCode::OK, Json(v)).into_response()
            }
        }
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize)]
struct CapsuleBody {
    view: String,
    focus: String,
    #[serde(default = "default_radius")]
    radius_hops: usize,
    #[serde(default = "default_max_tokens")]
    max_tokens: usize,
    #[serde(default)]
    include: Option<Vec<String>>,
}

fn default_radius() -> usize {
    2
}
fn default_max_tokens() -> usize {
    3500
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
    match crate::primitives::capsule(state.store.as_ref(), &opts, &caller.scope) {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(err) => error_response(err),
    }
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
        .route("/v1/capsule", post(post_capsule))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            guard_middleware,
        ))
        .with_state(state)
}

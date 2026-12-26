//! Persistent warm stdio JSON-RPC 2.0 MCP server (`linchpin mcp`).
//! Opens the read-only store once at startup and exposes strictly 9 read-only tools.

use crate::auth::AuthorizedScope;
use crate::engine::{diff, filter_view_for_scope, query, QueryRequest};
use crate::model::{LinchpinError, Operation, Result};
use crate::primitives::{
    bisect, capsule, overlay, wave, CapsuleOptions, OverlayOptions, WaveOptions,
};
use crate::search::{run_refs, run_search, run_zoekt_search, RefsRequest};
use crate::store::Store;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::str::FromStr;

fn read_annotations() -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false,
    })
}

pub fn tool_definitions() -> Value {
    let ro = read_annotations();
    json!([
        {
            "name": "view",
            "description": "Show immutable view metadata, pinned commits, and indexing gaps.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"]
            }
        },
        {
            "name": "query",
            "description": "Traverse a pinned cross-repository graph using Roaring bitmap postings and exact SCIP descriptors.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "view": {"type": "string"},
                    "op": {"type": "string", "enum": ["direct", "deps", "reverse", "rdeps", "path", "blast"]},
                    "node": {"type": "string"},
                    "to": {"type": ["string", "null"]},
                    "depth": {"type": "integer", "minimum": 1, "maximum": 32},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 5000},
                    "kinds": {"type": ["array", "null"], "items": {"type": "string"}}
                },
                "required": ["view", "op", "node"]
            }
        },
        {
            "name": "diff",
            "description": "Compare repo across base and head views to compute cross-repo blast radius and gaps.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "view": {"type": "string"},
                    "head": {"type": "string"},
                    "repo": {"type": "string"},
                    "depth": {"type": "integer", "minimum": 1, "maximum": 32},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 5000}
                },
                "required": ["view", "head", "repo"]
            }
        },
        {
            "name": "search",
            "description": "Discover SCIP definition candidates or Zoekt file matches inside a pinned view.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "view": {"type": "string"},
                    "text": {"type": "string"},
                    "repo": {"type": ["string", "null"]},
                    "zoekt": {"type": "boolean"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200}
                },
                "required": ["view", "text"]
            }
        },
        {
            "name": "refs",
            "description": "Resolve an exact 1-based source position and return pin-verified compiler references.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "view": {"type": "string"},
                    "repo": {"type": "string"},
                    "file": {"type": "string"},
                    "line": {"type": "integer", "minimum": 1},
                    "column": {"type": "integer", "minimum": 1},
                    "encoding": {"type": ["string", "null"]},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200}
                },
                "required": ["view", "repo", "file", "line", "column"]
            }
        },
        {
            "name": "linchpin_capsule",
            "description": "Assemble a deterministic, token-budgeted cross-repo context capsule.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "view": {"type": "string"},
                    "focus": {"type": "string"},
                    "radius_hops": {"type": "integer", "minimum": 1, "maximum": 4},
                    "max_tokens": {"type": "integer", "minimum": 256, "maximum": 32000},
                    "include": {"type": ["array", "null"], "items": {"type": "string"}}
                },
                "required": ["view", "focus"]
            }
        },
        {
            "name": "linchpin_overlay",
            "description": "Evaluate dirty uncommitted files against an immutable base view without mutating state.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base_view": {"type": "string"},
                    "workspace_root": {"type": "string"},
                    "dirty_paths": {"type": "array", "items": {"type": "string"}},
                    "repo": {"type": ["string", "null"]},
                    "check_contracts": {"type": "boolean"}
                },
                "required": ["base_view", "workspace_root", "dirty_paths"]
            }
        },
        {
            "name": "linchpin_wave",
            "description": "Synthesize a compatibility-ordered multi-repo PR migration wave plan.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "view": {"type": "string"},
                    "target_symbol": {"type": "string"},
                    "intent": {"type": "string"},
                    "max_lines_per_pr": {"type": "integer", "minimum": 10, "maximum": 1000},
                    "design_doc_threshold": {"type": "integer", "minimum": 1}
                },
                "required": ["view", "target_symbol"]
            }
        },
        {
            "name": "linchpin_bisect",
            "description": "Trace a runtime service or fault span back to changed repo pins and a rollback target.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base_view": {"type": "string"},
                    "head_view": {"type": "string"},
                    "service": {"type": "string"},
                    "fault_span": {"type": ["string", "null"]},
                    "depth": {"type": "integer", "minimum": 1, "maximum": 32}
                },
                "required": ["base_view", "head_view", "service"]
            }
        }
    ])
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| LinchpinError::Usage(format!("missing string argument '{key}'")))
}

async fn dispatch_tool(
    store: &dyn Store,
    name: &str,
    args: &Value,
    scope: &AuthorizedScope,
    allowed_workspace_root: Option<&Path>,
) -> Result<Value> {
    match name {
        "view" => store
            .view(req_str(args, "name")?)
            .map(|data| filter_view_for_scope(data, scope)),
        "query" => {
            let op = Operation::from_str(req_str(args, "op")?)?;
            let kinds: Option<Vec<&str>> = args
                .get("kinds")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect());
            query(
                store,
                &QueryRequest {
                    view: req_str(args, "view")?,
                    op,
                    node: req_str(args, "node")?,
                    to: args.get("to").and_then(Value::as_str),
                    depth: args.get("depth").and_then(Value::as_u64).unwrap_or(6) as usize,
                    limit: args.get("limit").and_then(Value::as_u64).unwrap_or(500) as usize,
                    kinds: kinds.as_deref(),
                },
                scope,
            )
        }
        "diff" => diff(
            store,
            req_str(args, "view")?,
            req_str(args, "head")?,
            req_str(args, "repo")?,
            args.get("depth").and_then(Value::as_u64).unwrap_or(6) as usize,
            args.get("limit").and_then(Value::as_u64).unwrap_or(500) as usize,
            scope,
        ),
        "search" => {
            let view = req_str(args, "view")?;
            let text = req_str(args, "text")?;
            let repo = args.get("repo").and_then(Value::as_str);
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize;
            if args.get("zoekt").and_then(Value::as_bool).unwrap_or(false) {
                run_zoekt_search(store, view, text, repo, limit, scope).await
            } else {
                run_search(store, view, text, repo, limit, scope)
            }
        }
        "refs" => run_refs(
            store,
            &RefsRequest {
                view: req_str(args, "view")?,
                repo: req_str(args, "repo")?,
                file: req_str(args, "file")?,
                line: args.get("line").and_then(Value::as_u64).unwrap_or(0) as usize,
                column: args.get("column").and_then(Value::as_u64).unwrap_or(0) as usize,
                encoding: args.get("encoding").and_then(Value::as_str),
                limit: args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize,
            },
            scope,
        ),
        "linchpin_capsule" => {
            let inc: Option<Vec<String>> = args.get("include").and_then(Value::as_array).map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            });
            capsule(
                store,
                &CapsuleOptions {
                    view: req_str(args, "view")?,
                    focus: req_str(args, "focus")?,
                    radius_hops: args.get("radius_hops").and_then(Value::as_u64).unwrap_or(2)
                        as usize,
                    max_tokens: args
                        .get("max_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(3500) as usize,
                    include: inc.as_deref(),
                    workspace_root: None,
                    presubmit_policy: None,
                },
                scope,
            )
        }
        "linchpin_overlay" => {
            let Some(root) = allowed_workspace_root else {
                return Err(LinchpinError::Forbidden(
                    "linchpin_overlay requires server-configured --workspace-root or LINCHPIN_WORKSPACE_ROOT".to_string(),
                ));
            };
            let root_canon = root
                .canonicalize()
                .map_err(|e| LinchpinError::Usage(format!("invalid configured root: {e}")))?;
            let ws_path = match args.get("workspace_root").and_then(Value::as_str) {
                Some(caller_ws) => {
                    let c = Path::new(caller_ws).canonicalize().map_err(|e| {
                        LinchpinError::Usage(format!("invalid workspace_root: {e}"))
                    })?;
                    if !c.starts_with(&root_canon) {
                        return Err(LinchpinError::Forbidden(
                            "workspace_root escapes server-configured root".to_string(),
                        ));
                    }
                    c
                }
                None => root_canon,
            };
            let dirty: Vec<String> = args
                .get("dirty_paths")
                .and_then(Value::as_array)
                .ok_or_else(|| LinchpinError::Usage("missing dirty_paths array".to_string()))?
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect();
            overlay(
                store,
                &OverlayOptions {
                    base_view: req_str(args, "base_view")?,
                    workspace_root: &ws_path,
                    dirty_paths: &dirty,
                    repo: args.get("repo").and_then(Value::as_str),
                    check_contracts: args
                        .get("check_contracts")
                        .and_then(Value::as_bool)
                        .unwrap_or(true),
                },
                scope,
            )
        }
        "linchpin_wave" => wave(
            store,
            &WaveOptions {
                view: req_str(args, "view")?,
                target_symbol: req_str(args, "target_symbol")?,
                intent: args
                    .get("intent")
                    .and_then(Value::as_str)
                    .unwrap_or("change_signature"),
                max_lines_per_pr: args
                    .get("max_lines_per_pr")
                    .and_then(Value::as_u64)
                    .unwrap_or(100) as usize,
                design_doc_threshold: args
                    .get("design_doc_threshold")
                    .and_then(Value::as_u64)
                    .unwrap_or(2) as usize,
            },
            scope,
        ),
        "linchpin_bisect" => bisect(
            store,
            req_str(args, "base_view")?,
            req_str(args, "head_view")?,
            req_str(args, "service")?,
            args.get("fault_span").and_then(Value::as_str),
            args.get("depth").and_then(Value::as_u64).unwrap_or(6) as usize,
            scope,
        ),
        _ => Err(LinchpinError::Usage(format!("unknown tool: {name}"))),
    }
}

pub async fn run_stdio_mcp(
    store: &dyn Store,
    scope: &AuthorizedScope,
    workspace_root: Option<&Path>,
) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for line_res in stdin.lock().lines() {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {"code": -32700, "message": format!("parse error: {e}")},
                });
                writeln!(out, "{err}")?;
                out.flush()?;
                continue;
            }
        };
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let Some(id) = req.get("id").cloned() else {
            // JSON-RPC notification (e.g., notifications/initialized) has no response.
            continue;
        };
        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "linchpin", "version": env!("CARGO_PKG_VERSION")},
                }
            }),
            "ping" => json!({"jsonrpc": "2.0", "id": id, "result": {}}),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"tools": tool_definitions()},
            }),
            "tools/call" => {
                let params = &req["params"];
                let tname = params.get("name").and_then(Value::as_str).unwrap_or("");
                let targs = params.get("arguments").unwrap_or(&Value::Null);
                match dispatch_tool(store, tname, targs, scope, workspace_root).await {
                    Ok(val) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{"type": "text", "text": serde_json::to_string(&val)?}],
                            "structuredContent": val,
                            "isError": false,
                        }
                    }),
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{"type": "text", "text": e.to_string()}],
                            "isError": true,
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32601, "message": format!("method not found: {method}")},
            }),
        };
        writeln!(out, "{response}")?;
        out.flush()?;
    }
    Ok(())
}

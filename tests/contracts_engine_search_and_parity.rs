use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use linchpin::api::{create_router, AppState};
use linchpin::auth::{AuthorizedScope, GrantPolicy, MetricsRegistry};
use linchpin::engine::{diff, query, QueryRequest};
use linchpin::ingestion::ingest;
use linchpin::model::{Batch, Edge, Gap, Operation};
use linchpin::primitives::{capsule, CapsuleOptions};
use linchpin::search::{run_refs, run_search, RefsRequest};
use linchpin::store::{SQLiteStore, Store};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, OnceLock};
use tempfile::TempDir;
use tower::ServiceExt;

const PRICING_SHA: &str = "89ab61f4ee611432ab2762797dd8dc69f05f2858";
const SHOP_SHA: &str = "ff69c348333c0c5494f68a39480fe596bd5918d6";
const QUOTE: &str = "scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().";
const PRICING_FILE: &str = "file:demo/pricing//index.ts";
const SHOP_FILE: &str = "file:demo/shop//checkout.ts";
const BASE_VIEW: &str = "gap-base";
const HEAD_VIEW: &str = "gap-head";

const GAP_CODES: &[&str] = &[
    "PIN_MISMATCH",
    "UNVERIFIED_BINDING",
    "UNINDEXED",
    "UNVERSIONED_SYMBOL",
    "SCIP_DIAGNOSTIC",
    "INVALID_RANGE",
    "DEPLOYMENT_MISMATCH",
    "INPUTS_CHANGED",
];

const ENV_KEYS: &[&str] = &[
    "LINCHPIN_DB",
    "LINCHPIN_MANIFEST",
    "LINCHPIN_AUTH_POLICY",
    "LINCHPIN_USER",
    "LINCHPIN_WORKLOAD",
    "LINCHPIN_LANE",
    "LINCHPIN_WORKSPACE_ROOT",
    "LINCHPIN_ZOEKT",
    "DEPWALK_DB",
    "DEPWALK_MANIFEST",
    "DEPWALK_AUTH_POLICY",
    "DEPWALK_USER",
    "DEPWALK_WORKLOAD",
    "DEPWALK_LANE",
    "DEPWALK_WORKSPACE_ROOT",
    "DEPWALK_ZOEKT",
];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

enum ScopeSpec<'a> {
    Unrestricted,
    Scoped {
        policy_path: &'a Path,
        user: &'a str,
        workload: &'a str,
    },
}

struct ParityEnv {
    _dir: TempDir,
    db_path: PathBuf,
    policy_path: PathBuf,
    empty_cwd: TempDir,
    store: Arc<SQLiteStore>,
    policy: Arc<GrantPolicy>,
}

fn parity_env() -> &'static ParityEnv {
    static ENV: OnceLock<ParityEnv> = OnceLock::new();
    ENV.get_or_init(|| {
        let dir = TempDir::new().unwrap();
        let empty_cwd = TempDir::new().unwrap();
        let db_path = dir.path().join("parity.sqlite");
        let store = Arc::new(SQLiteStore::open(db_path.to_str().unwrap()).unwrap());
        ingest(store.as_ref(), &root().join("examples/demo.json"), None).unwrap();
        ingest(
            store.as_ref(),
            &root().join("examples/head.json"),
            Some("demo"),
        )
        .unwrap();
        let policy_path = dir.path().join("policy.json");
        std::fs::write(
            &policy_path,
            json!({
                "epoch": "ep-parity-1",
                "hmac_secret": "parity-contract-secret",
                "users": {
                    "alice": ["demo/pricing", "demo/shop"],
                    "bob": ["demo/pricing"],
                    "nobody": []
                },
                "workloads": {
                    "ide": ["demo/pricing", "demo/shop"]
                }
            })
            .to_string(),
        )
        .unwrap();
        let policy = Arc::new(GrantPolicy::from_file(&policy_path).unwrap());
        ParityEnv {
            _dir: dir,
            db_path,
            policy_path,
            empty_cwd,
            store,
            policy,
        }
    })
}

fn scopes(env: &ParityEnv) -> Vec<(&'static str, ScopeSpec<'_>)> {
    vec![
        ("unrestricted", ScopeSpec::Unrestricted),
        (
            "alice",
            ScopeSpec::Scoped {
                policy_path: &env.policy_path,
                user: "alice",
                workload: "ide",
            },
        ),
        (
            "bob",
            ScopeSpec::Scoped {
                policy_path: &env.policy_path,
                user: "bob",
                workload: "ide",
            },
        ),
        (
            "nobody",
            ScopeSpec::Scoped {
                policy_path: &env.policy_path,
                user: "nobody",
                workload: "ide",
            },
        ),
    ]
}

fn router_for_scope(env: &ParityEnv, scope: &ScopeSpec<'_>) -> axum::Router {
    match scope {
        ScopeSpec::Unrestricted => create_router(AppState::local(env.store.clone())),
        ScopeSpec::Scoped { .. } => create_router(AppState {
            store: env.store.clone(),
            policy: Some(env.policy.clone()),
            fair_queue: None,
            metrics: Arc::new(MetricsRegistry::default()),
        }),
    }
}

fn configure_cmd(cmd: &mut Command, db: &Path, scope: &ScopeSpec<'_>) {
    for key in ENV_KEYS {
        cmd.env_remove(key);
    }
    cmd.env("LINCHPIN_DB", db);
    if let ScopeSpec::Scoped {
        policy_path,
        user,
        workload,
    } = scope
    {
        cmd.env("LINCHPIN_AUTH_POLICY", policy_path);
        cmd.env("LINCHPIN_USER", user);
        cmd.env("LINCHPIN_WORKLOAD", workload);
    }
}

fn run_cli(
    db: &Path,
    scope: &ScopeSpec<'_>,
    cwd: Option<&Path>,
    args: &[&str],
) -> (Option<i32>, Value, String) {
    let bin = env!("CARGO_BIN_EXE_linchpin");
    let mut cmd = Command::new(bin);
    configure_cmd(&mut cmd, db, scope);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let out = cmd.args(args).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let val = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "cli {args:?} produced invalid JSON ({e}): stdout={} stderr={stderr}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    (out.status.code(), val, stderr)
}

fn run_mcp(db: &Path, scope: &ScopeSpec<'_>, tool: &str, args: Value) -> Value {
    let bin = env!("CARGO_BIN_EXE_linchpin");
    let mut cmd = Command::new(bin);
    configure_cmd(&mut cmd, db, scope);
    cmd.arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": tool,
                "arguments": args,
            }
        });
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "mcp {tool} exited {:?}: stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let line = stdout
        .lines()
        .find(|l| !l.trim().is_empty())
        .expect("mcp produced no JSON-RPC response line");
    let resp: Value = serde_json::from_str(line).unwrap();
    assert_eq!(
        resp["result"]["isError"],
        json!(false),
        "mcp {tool} returned error: {resp}"
    );
    resp["result"]["structuredContent"].clone()
}

async fn http_call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    scope: &ScopeSpec<'_>,
    payload: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1");
    if let ScopeSpec::Scoped { user, workload, .. } = scope {
        builder = builder
            .header("x-linchpin-user", *user)
            .header("x-linchpin-workload", *workload);
    }
    let body = match payload {
        Some(val) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(val.to_string())
        }
        None => Body::empty(),
    };
    let req = builder.body(body).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "http {method} {uri} returned invalid JSON ({e}): status={status} body={}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, val)
}

#[allow(clippy::too_many_arguments)]
async fn assert_parity(
    endpoint: &str,
    cli_args: &[&str],
    cli_cwd: Option<&Path>,
    http_method: &str,
    http_uri: &str,
    http_body: Option<Value>,
    mcp_tool: &str,
    mcp_args: Value,
) {
    let env = parity_env();
    for (scope_name, scope) in scopes(env) {
        let (cli_code, cli_val, cli_stderr) = run_cli(&env.db_path, &scope, cli_cwd, cli_args);
        assert_eq!(
            cli_code,
            Some(0),
            "{endpoint} [{scope_name}] cli exited {cli_code:?}: stderr={cli_stderr} body={cli_val}"
        );

        let app = router_for_scope(env, &scope);
        let (http_status, http_val) =
            http_call(&app, http_method, http_uri, &scope, http_body.clone()).await;
        assert_eq!(
            http_status,
            StatusCode::OK,
            "{endpoint} [{scope_name}] http status={http_status} body={http_val}"
        );
        if endpoint == "query" {
            assert!(
                http_val.get("next_cursor").is_none(),
                "{endpoint} [{scope_name}] HTTP added next_cursor without pagination params: {http_val}"
            );
        }

        let mcp_val = run_mcp(&env.db_path, &scope, mcp_tool, mcp_args.clone());

        assert_eq!(
            cli_val, http_val,
            "{endpoint} [{scope_name}] CLI != HTTP\nCLI={cli_val}\nHTTP={http_val}"
        );
        assert_eq!(
            http_val, mcp_val,
            "{endpoint} [{scope_name}] HTTP != MCP\nHTTP={http_val}\nMCP={mcp_val}"
        );
    }
}

fn publish_gap_fixture(store: &dyn Store, gaps: &BTreeSet<Gap>) {
    let gap_vec: Vec<Gap> = gaps.iter().cloned().collect();
    let gaps_json = serde_json::to_value(&gap_vec).unwrap();

    let pricing_edge = Edge::new(
        QUOTE,
        "defined_in",
        PRICING_FILE,
        json!({
            "path": "index.ts",
            "range": [1, 16, 1, 21],
            "position_encoding": 2,
        }),
    );
    let shop_edge = Edge::new(
        SHOP_FILE,
        "references",
        QUOTE,
        json!({
            "path": "checkout.ts",
            "range": [3, 9, 3, 14],
            "position_encoding": 2,
        }),
    );

    let mut base_batches = BTreeMap::new();
    base_batches.insert(
        "b-pricing-base".to_string(),
        Batch {
            edges: vec![pricing_edge.clone()],
            gaps: gap_vec.clone(),
            ..Default::default()
        },
    );
    base_batches.insert(
        "b-shop".to_string(),
        Batch {
            edges: vec![shop_edge],
            gaps: Vec::new(),
            ..Default::default()
        },
    );
    let base_manifest = json!({
        "version": 1,
        "view": BASE_VIEW,
        "targets": [
            {
                "repo": "demo/pricing",
                "target": "ts",
                "commit": PRICING_SHA,
                "status": "indexed",
                "files": {
                    PRICING_FILE: "1111111111111111111111111111111111111111111111111111111111111111"
                },
                "gaps": gaps_json.clone(),
                "batch": "b-pricing-base",
            },
            {
                "repo": "demo/shop",
                "target": "ts",
                "commit": SHOP_SHA,
                "status": "indexed",
                "pins": { "demo/pricing": PRICING_SHA },
                "files": {
                    SHOP_FILE: "2222222222222222222222222222222222222222222222222222222222222222"
                },
                "gaps": [],
                "batch": "b-shop",
            },
        ],
    });
    store
        .publish(BASE_VIEW, &base_manifest, &base_batches)
        .unwrap();

    let mut head_batches = BTreeMap::new();
    head_batches.insert(
        "b-pricing-head".to_string(),
        Batch {
            edges: vec![pricing_edge],
            gaps: gap_vec,
            ..Default::default()
        },
    );
    let head_manifest = json!({
        "version": 1,
        "view": HEAD_VIEW,
        "targets": [
            {
                "repo": "demo/pricing",
                "target": "ts",
                "commit": PRICING_SHA,
                "status": "indexed",
                "files": {
                    PRICING_FILE: "3333333333333333333333333333333333333333333333333333333333333333"
                },
                "gaps": gaps_json,
                "batch": "b-pricing-head",
            },
            {
                "repo": "demo/shop",
                "target": "ts",
                "commit": SHOP_SHA,
                "status": "indexed",
                "pins": { "demo/pricing": PRICING_SHA },
                "files": {
                    SHOP_FILE: "2222222222222222222222222222222222222222222222222222222222222222"
                },
                "gaps": [],
                "batch": "b-shop",
            },
        ],
    });
    store
        .publish(HEAD_VIEW, &head_manifest, &head_batches)
        .unwrap();
}

fn parse_gaps(val: &Value) -> Vec<Gap> {
    val.as_array()
        .expect("gaps must be a JSON array")
        .iter()
        .map(|g| serde_json::from_value::<Gap>(g.clone()).expect("gap must deserialize"))
        .collect()
}

fn check_uncapped_gaps(
    label: &str,
    gaps_val: &Value,
    expected: &BTreeSet<Gap>,
) -> std::result::Result<(), TestCaseError> {
    let actual: BTreeSet<Gap> = parse_gaps(gaps_val).into_iter().collect();
    for gap in expected {
        prop_assert!(
            actual.contains(gap),
            "{label}: missing injected gap {gap:?} in {actual:?}"
        );
    }
    prop_assert_eq!(actual, expected.clone(), "{}: gap set mismatch", label);
    Ok(())
}

fn check_capped_gaps(
    label: &str,
    resp: &Value,
    expected: &BTreeSet<Gap>,
) -> std::result::Result<(), TestCaseError> {
    let actual = parse_gaps(&resp["gaps"]);
    let omitted = resp
        .get("omitted_gaps")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    prop_assert_eq!(
        actual.len() + omitted,
        expected.len(),
        "{}: gaps.len() ({}) + omitted_gaps ({}) != expected ({})",
        label,
        actual.len(),
        omitted,
        expected.len()
    );
    if expected.len() <= 10 {
        prop_assert_eq!(omitted, 0, "{}: unexpected omitted_gaps when <= 10", label);
        let actual_set: BTreeSet<Gap> = actual.into_iter().collect();
        for gap in expected {
            prop_assert!(
                actual_set.contains(gap),
                "{label}: missing injected gap {gap:?} in {actual_set:?}"
            );
        }
        prop_assert_eq!(actual_set, expected.clone(), "{}: gap set mismatch", label);
    } else {
        prop_assert_eq!(actual.len(), 10, "{}: expected cap of 10 gaps", label);
        prop_assert_eq!(
            omitted,
            expected.len() - 10,
            "{}: unexpected omitted_gaps count",
            label
        );
        for gap in &actual {
            prop_assert!(
                expected.contains(gap),
                "{label}: unexpected gap {gap:?} not in injected set"
            );
        }
    }
    Ok(())
}

fn gap_strategy() -> impl Strategy<Value = Gap> {
    (prop::sample::select(GAP_CODES.to_vec()), "[a-z0-9_-]{4,24}")
        .prop_map(|(code, detail)| Gap::new(code, "demo/pricing", detail))
}

fn check_endpoint_gaps(
    uri: &str,
    val: &Value,
    expected: &BTreeSet<Gap>,
) -> std::result::Result<(), TestCaseError> {
    prop_assert_eq!(
        val["coverage"].as_str(),
        Some("partial"),
        "{}: expected partial coverage, got {}",
        uri,
        val
    );
    prop_assert_ne!(
        val["coverage"].as_str(),
        Some("indexed_scope"),
        "{}: injected gaps must never certify indexed_scope",
        uri
    );
    match uri {
        "/v1/diff" => {
            check_uncapped_gaps("diff.base", &val["base"]["gaps"], expected)?;
            check_uncapped_gaps("diff.head", &val["head"]["gaps"], expected)?;
        }
        "/v1/search" | "/v1/refs" => {
            check_capped_gaps(uri, val, expected)?;
        }
        _ => {
            check_uncapped_gaps(uri, &val["gaps"], expected)?;
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn injected_gaps_reach_all_outputs_and_yield_http_409(
        injected in prop::collection::btree_set(gap_strategy(), 1..=12)
    ) {
        let store = Arc::new(SQLiteStore::open_memory().unwrap());
        publish_gap_fixture(store.as_ref(), &injected);
        let scope = AuthorizedScope::unrestricted_local();

        let q_val = query(
            store.as_ref(),
            &QueryRequest {
                view: BASE_VIEW,
                op: Operation::Reverse,
                node: QUOTE,
                to: None,
                depth: 6,
                limit: 500,
                kinds: None,
            },
            &scope,
        )
        .unwrap();
        check_endpoint_gaps("/v1/query", &q_val, &injected)?;

        let d_val = diff(
            store.as_ref(),
            BASE_VIEW,
            HEAD_VIEW,
            "demo/pricing",
            6,
            500,
            &scope,
        )
        .unwrap();
        check_endpoint_gaps("/v1/diff", &d_val, &injected)?;

        let s_val = run_search(store.as_ref(), BASE_VIEW, "quote", None, 20, &scope).unwrap();
        check_endpoint_gaps("/v1/search", &s_val, &injected)?;

        let r_val = run_refs(
            store.as_ref(),
            &RefsRequest {
                view: BASE_VIEW,
                repo: "demo/pricing",
                file: "index.ts",
                line: 2,
                column: 17,
                encoding: Some("utf-16"),
                limit: 20,
            cursor: None,
            },
            &scope,
        )
        .unwrap();
        check_endpoint_gaps("/v1/refs", &r_val, &injected)?;

        let c_val = capsule(
            store.as_ref(),
            &CapsuleOptions {
                view: BASE_VIEW,
                focus: "demo/pricing/index.ts#quote",
                radius_hops: 2,
                max_tokens: 3500,
                include: None,
                workspace_root: None,
                presubmit_policy: None,
            },
            &scope,
        )
        .unwrap();
        check_endpoint_gaps("/v1/capsule", &c_val, &injected)?;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let outcome: std::result::Result<(), TestCaseError> = rt.block_on(async {
            let app = create_router(AppState::local(store));
            let cases = vec![
                (
                    "/v1/query",
                    json!({"view": BASE_VIEW, "op": "reverse", "node": QUOTE}),
                ),
                (
                    "/v1/diff",
                    json!({"view": BASE_VIEW, "head": HEAD_VIEW, "repo": "demo/pricing"}),
                ),
                ("/v1/search", json!({"view": BASE_VIEW, "text": "quote"})),
                (
                    "/v1/refs",
                    json!({
                        "view": BASE_VIEW,
                        "repo": "demo/pricing",
                        "file": "index.ts",
                        "line": 2,
                        "column": 17,
                        "encoding": "utf-16",
                    }),
                ),
                (
                    "/v1/capsule",
                    json!({"view": BASE_VIEW, "focus": "demo/pricing/index.ts#quote"}),
                ),
            ];
            for (uri, base_body) in cases {
                let mut non_strict = base_body.clone();
                non_strict["require_complete"] = json!(false);
                let (st_ok, body_ok) =
                    http_call(&app, "POST", uri, &ScopeSpec::Unrestricted, Some(non_strict)).await;
                prop_assert_eq!(
                    st_ok,
                    StatusCode::OK,
                    "{} non-strict body={}",
                    uri,
                    body_ok
                );
                check_endpoint_gaps(uri, &body_ok, &injected)?;

                let mut strict = base_body;
                strict["require_complete"] = json!(true);
                let (st_conflict, body_conflict) =
                    http_call(&app, "POST", uri, &ScopeSpec::Unrestricted, Some(strict)).await;
                prop_assert_eq!(
                    st_conflict,
                    StatusCode::CONFLICT,
                    "{} strict body={}",
                    uri,
                    body_conflict
                );
                check_endpoint_gaps(uri, &body_conflict, &injected)?;
            }
            Ok(())
        });
        outcome?;
    }
}

#[test]
fn cli_require_complete_exits_3_on_injected_gaps() {
    let dir = TempDir::new().unwrap();
    let empty_cwd = TempDir::new().unwrap();
    let db = dir.path().join("gap-cli.sqlite");
    let store = SQLiteStore::open(db.to_str().unwrap()).unwrap();
    let injected = BTreeSet::from([Gap::new(
        "SCIP_DIAGNOSTIC",
        "demo/pricing",
        "injected_diagnostic_gap",
    )]);
    publish_gap_fixture(&store, &injected);
    drop(store);

    let cases: Vec<(&str, Option<&Path>, Vec<&str>)> = vec![
        (
            "query",
            None,
            vec![
                "query",
                "reverse",
                QUOTE,
                "--view",
                BASE_VIEW,
                "--require-complete",
            ],
        ),
        (
            "diff",
            None,
            vec![
                "diff",
                BASE_VIEW,
                HEAD_VIEW,
                "demo/pricing",
                "--require-complete",
            ],
        ),
        (
            "search",
            None,
            vec!["search", "quote", "--view", BASE_VIEW, "--require-complete"],
        ),
        (
            "refs",
            None,
            vec![
                "refs",
                "--view",
                BASE_VIEW,
                "--repo",
                "demo/pricing",
                "--file",
                "index.ts",
                "--line",
                "2",
                "--column",
                "17",
                "--encoding",
                "utf-16",
                "--require-complete",
            ],
        ),
        (
            "capsule",
            Some(empty_cwd.path()),
            vec![
                "capsule",
                "--view",
                BASE_VIEW,
                "--focus",
                "demo/pricing/index.ts#quote",
                "--require-complete",
            ],
        ),
    ];

    for (name, cwd, args) in cases {
        let (code, val, stderr) = run_cli(&db, &ScopeSpec::Unrestricted, cwd, &args);
        assert_eq!(
            code,
            Some(3),
            "{name} --require-complete expected exit 3, got {code:?}: stderr={stderr} body={val}"
        );
        assert_eq!(
            val["coverage"], "partial",
            "{name} expected partial coverage: {val}"
        );
        if name == "diff" {
            let base_gaps: BTreeSet<Gap> = parse_gaps(&val["base"]["gaps"]).into_iter().collect();
            let head_gaps: BTreeSet<Gap> = parse_gaps(&val["head"]["gaps"]).into_iter().collect();
            assert_eq!(base_gaps, injected, "diff base.gaps mismatch: {val}");
            assert_eq!(head_gaps, injected, "diff head.gaps mismatch: {val}");
        } else {
            let actual_gaps: BTreeSet<Gap> = parse_gaps(&val["gaps"]).into_iter().collect();
            assert_eq!(actual_gaps, injected, "{name} gaps mismatch: {val}");
        }
    }
}

#[tokio::test]
async fn parity_view() {
    assert_parity(
        "view",
        &["view", "demo"],
        None,
        "GET",
        "/v1/views/demo",
        None,
        "view",
        json!({"name": "demo"}),
    )
    .await;
}

#[tokio::test]
async fn parity_query() {
    assert_parity(
        "query",
        &["query", "reverse", QUOTE, "--view", "demo"],
        None,
        "POST",
        "/v1/query",
        Some(json!({"view": "demo", "op": "reverse", "node": QUOTE})),
        "query",
        json!({"view": "demo", "op": "reverse", "node": QUOTE}),
    )
    .await;
}

#[tokio::test]
async fn parity_diff() {
    assert_parity(
        "diff",
        &["diff", "demo", "head", "demo/pricing"],
        None,
        "POST",
        "/v1/diff",
        Some(json!({"view": "demo", "head": "head", "repo": "demo/pricing"})),
        "diff",
        json!({"view": "demo", "head": "head", "repo": "demo/pricing"}),
    )
    .await;
}

#[tokio::test]
async fn parity_breaks() {
    assert_parity(
        "breaks",
        &["breaks", "demo/pricing", "--view", "head"],
        None,
        "POST",
        "/v1/breaks",
        Some(json!({"view": "head", "repo": "demo/pricing"})),
        "breaks",
        json!({"view": "head", "repo": "demo/pricing"}),
    )
    .await;
}

#[tokio::test]
async fn parity_search() {
    assert_parity(
        "search",
        &["search", "quote", "--view", "demo"],
        None,
        "POST",
        "/v1/search",
        Some(json!({"view": "demo", "text": "quote"})),
        "search",
        json!({"view": "demo", "text": "quote"}),
    )
    .await;
}

#[tokio::test]
async fn parity_refs() {
    assert_parity(
        "refs",
        &[
            "refs",
            "--view",
            "demo",
            "--repo",
            "demo/pricing",
            "--file",
            "index.ts",
            "--line",
            "2",
            "--column",
            "17",
            "--encoding",
            "utf-16",
        ],
        None,
        "POST",
        "/v1/refs",
        Some(json!({
            "view": "demo",
            "repo": "demo/pricing",
            "file": "index.ts",
            "line": 2,
            "column": 17,
            "encoding": "utf-16",
        })),
        "refs",
        json!({
            "view": "demo",
            "repo": "demo/pricing",
            "file": "index.ts",
            "line": 2,
            "column": 17,
            "encoding": "utf-16",
        }),
    )
    .await;
}

#[tokio::test]
async fn parity_capsule() {
    let env = parity_env();
    assert_parity(
        "capsule",
        &[
            "capsule",
            "--view",
            "demo",
            "--focus",
            "demo/pricing/index.ts#quote",
        ],
        Some(env.empty_cwd.path()),
        "POST",
        "/v1/capsule",
        Some(json!({"view": "demo", "focus": "demo/pricing/index.ts#quote"})),
        "linchpin_capsule",
        json!({"view": "demo", "focus": "demo/pricing/index.ts#quote"}),
    )
    .await;
}

#[tokio::test]
async fn parity_query_preserves_pointer_alias_view_name() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("alias-parity.sqlite");
    let store = Arc::new(SQLiteStore::open(db.to_str().unwrap()).unwrap());
    ingest(
        store.as_ref(),
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/demo.json"),
        None,
    )
    .unwrap();
    store.set_pointer("live", "demo", None).unwrap();

    let policy_path = dir.path().join("auth-policy.json");
    std::fs::write(
        &policy_path,
        json!({
            "epoch": "ep-1",
            "hmac_secret": "alias-secret",
            "users": { "alice": ["demo/pricing"] },
            "workloads": { "ide": ["demo/pricing"] }
        })
        .to_string(),
    )
    .unwrap();
    let policy = Arc::new(GrantPolicy::from_file(&policy_path).unwrap());
    let scope = ScopeSpec::Scoped {
        policy_path: &policy_path,
        user: "alice",
        workload: "ide",
    };

    let (cli_code, cli_val, cli_stderr) = run_cli(
        &db,
        &scope,
        None,
        &["query", "reverse", QUOTE, "--view", "live"],
    );
    assert_eq!(
        cli_code,
        Some(0),
        "cli alias query failed: stderr={cli_stderr} body={cli_val}"
    );

    let app = create_router(AppState {
        store,
        policy: Some(policy),
        fair_queue: None,
        metrics: Arc::new(MetricsRegistry::default()),
    });
    let (http_status, http_val) = http_call(
        &app,
        "POST",
        "/v1/query",
        &scope,
        Some(json!({"view": "live", "op": "reverse", "node": QUOTE})),
    )
    .await;
    assert_eq!(http_status, StatusCode::OK, "http body={http_val}");

    let mcp_val = run_mcp(
        &db,
        &scope,
        "query",
        json!({"view": "live", "op": "reverse", "node": QUOTE}),
    );

    assert_eq!(cli_val["view"], "live");
    assert_eq!(http_val["view"], "live");
    assert_eq!(mcp_val["view"], "live");
    assert_eq!(cli_val, http_val, "CLI != HTTP on pointer alias");
    assert_eq!(http_val, mcp_val, "HTTP != MCP on pointer alias");
}

//! PR 7 contract tests: Decision A2 pinned-commit strict coverage (all 6 conditions),
//! C-4 dependency classification (`immediate_impact` vs `upgrade_impact`, `UNPINNED_RANGE`),
//! and C-2 `scope_restricted` + B5 zero-oracle reachability.

use linchpin::auth::{AuthorizedScope, GrantPolicy};
use linchpin::engine::{diff, query, QueryRequest};
use linchpin::ingestion::ingest;
use linchpin::model::{Batch, Edge, LinchpinError, Operation};
use linchpin::presubmit::{policy_from_bytes, run_presubmit_from_bytes_in, select};
use linchpin::primitives::{capsule, CapsuleOptions};
use linchpin::release::{
    sign_envelope, verify_pr, verify_promotion, PromotionOptions, VerifyPrOptions,
};
use linchpin::search::{run_refs, run_search, RefsRequest};
use linchpin::store::{SQLiteStore, Store};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

const BASE_PRICING_SHA: &str = "89ab61f4ee611432ab2762797dd8dc69f05f2858";
const HEAD_PRICING_SHA: &str = "962cc0b5de5c143233f63fa3efd04479c61aba5f";
const MISSING_SHA: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
const SHOP_SHA: &str = "ff69c348333c0c5494f68a39480fe596bd5918d6";
const OTHER_LIB_SHA: &str = "1111111111111111111111111111111111111111";
const OTHER_CON_SHA: &str = "2222222222222222222222222222222222222222";
const ALT_LIB_SHA: &str = "3333333333333333333333333333333333333333";
const QUOTE: &str = "scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().";
const SECRET: &[u8] = b"pr7-test-hmac-secret";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn setup_demo_and_head() -> (TempDir, SQLiteStore) {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("pr7.sqlite");
    let store = SQLiteStore::open(db.to_str().unwrap()).unwrap();
    ingest(&store, &root().join("examples/demo.json"), None).unwrap();
    ingest(&store, &root().join("examples/head.json"), Some("demo")).unwrap();
    (dir, store)
}

fn publish_view_with_shop_pin(store: &SQLiteStore, view_name: &str, shop_pin: Value) {
    let mut head = store.view("head").unwrap();
    head["view"] = json!(view_name);
    for t in head["targets"].as_array_mut().unwrap() {
        if t["repo"] == json!(store.repos().unwrap().key("demo/shop")) {
            t["pins"] = json!({"demo/pricing": shop_pin});
        }
    }
    store.publish(view_name, &head, &BTreeMap::new()).unwrap();
}

#[test]
fn pr7_pin_matrix_base_and_older_indexed_commit_exit_0_with_upgrade_impact() {
    let (_dir, store) = setup_demo_and_head();
    let scope = AuthorizedScope::unrestricted_local();

    // Case 1: Base commit (shop pins base commit, pricing is at base commit).
    let base_diff = diff(&store, "demo", "demo", "demo/pricing", 6, 500, &scope).unwrap();
    assert_eq!(base_diff["coverage"], "indexed_scope", "{base_diff}");
    assert_eq!(base_diff["immediate_impact"], json!([]));
    assert_eq!(base_diff["upgrade_impact"], json!([]));
    assert_eq!(base_diff["upgrade_pins"], json!([]));
    assert_eq!(base_diff["scope_restricted"], json!(false));

    // Case 2: Older indexed commit (head advances pricing; shop pins base commit indexed in demo).
    let head_diff = diff(&store, "demo", "head", "demo/pricing", 6, 500, &scope).unwrap();
    assert_eq!(
        head_diff["coverage"], "indexed_scope",
        "expected indexed_scope when consumer pins older indexed commit: {head_diff}"
    );
    assert_eq!(head_diff["immediate_impact"], json!([]), "{head_diff}");
    assert_eq!(
        head_diff["upgrade_impact"],
        json!(["demo/shop"]),
        "{head_diff}"
    );
    assert_eq!(
        head_diff["impacted_repos"],
        json!(["demo/shop"]),
        "{head_diff}"
    );
    let upgrade_pins = head_diff["upgrade_pins"].as_array().unwrap();
    assert_eq!(upgrade_pins.len(), 1, "{head_diff}");
    assert_eq!(upgrade_pins[0]["repo"], "demo/shop");
    assert_eq!(upgrade_pins[0]["provider"], "demo/pricing");
    assert_eq!(upgrade_pins[0]["pinned_commit"], BASE_PRICING_SHA);
    assert_eq!(upgrade_pins[0]["head_commit"], HEAD_PRICING_SHA);

    // All strict read queries on head targeting demo/pricing are complete (indexed_scope).
    let r = run_refs(
        &store,
        &RefsRequest {
            view: "head",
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
    assert_eq!(r["coverage"], "indexed_scope", "{r}");

    let q = query(
        &store,
        &QueryRequest {
            view: "head",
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
    assert_eq!(q["coverage"], "indexed_scope", "{q}");

    let s = run_search(&store, "head", "quote", Some("demo/pricing"), 20, &scope).unwrap();
    assert_eq!(s["coverage"], "indexed_scope", "{s}");

    let cap = capsule(
        &store,
        &CapsuleOptions {
            view: "head",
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
    assert_eq!(cap["coverage"], "indexed_scope", "{cap}");
    let pins = cap["pins"].as_array().unwrap();
    assert!(
        pins.iter()
            .any(|p| p["repo"] == "demo/shop" && p["status"] == "PINNED_OLDER_INDEXED"),
        "expected PINNED_OLDER_INDEXED in capsule pins: {cap}"
    );
}

#[test]
fn pr7_upgrade_impact_does_not_block_or_push_unmapped_in_presubmit() {
    let (dir, store) = setup_demo_and_head();
    let scope = AuthorizedScope::unrestricted_local();
    let plan_raw =
        b"[checks.unit]\nargv = [\"python3\", \"-c\", \"print('ok')\"]\ntimeout = 10\n[checks.fb]\nargv = [\"python3\", \"-c\", \"print('fb')\"]\ntimeout = 10\n";
    // demo/shop is intentionally NOT mapped in [repos].
    let policy_raw =
        b"mandatory = [\"unit\"]\nfallback = [\"fb\"]\n\n[repos]\n\"demo/pricing\" = [\"unit\"]\n";
    let (policy, _, _, _) = policy_from_bytes(policy_raw, plan_raw).unwrap();
    let head_diff = diff(&store, "demo", "head", "demo/pricing", 6, 500, &scope).unwrap();
    let (_order, _reasons, fb) = select(&head_diff, &policy);
    assert!(
        !fb.iter().any(|r| r == "unmapped:demo/shop"),
        "upgrade_impact must never push unmapped fallback: {fb:?}"
    );
    assert!(fb.is_empty(), "expected empty fallback_reasons: {fb:?}");

    let pre = run_presubmit_from_bytes_in(
        &store,
        "demo",
        "head",
        "demo/pricing",
        policy_raw,
        plan_raw,
        true,
        &scope,
        &dir.path().join("runs"),
    )
    .unwrap();
    assert_eq!(pre["coverage"], "indexed_scope", "{pre}");
    assert_eq!(pre["fallback_reasons"], json!([]), "{pre}");
    assert_eq!(pre["upgrade_impact"], json!(["demo/shop"]), "{pre}");
    assert_eq!(pre["immediate_impact"], json!([]), "{pre}");
}

#[test]
fn pr7_older_unindexed_pin_fails_closed_across_strict_queries() {
    let (dir, store) = setup_demo_and_head();
    let db = dir.path().join("pr7.sqlite");
    publish_view_with_shop_pin(&store, "head_unindexed_pin", json!(MISSING_SHA));
    let scope = AuthorizedScope::unrestricted_local();

    let d = diff(
        &store,
        "demo",
        "head_unindexed_pin",
        "demo/pricing",
        6,
        500,
        &scope,
    )
    .unwrap();
    assert_eq!(d["coverage"], "partial", "{d}");
    assert!(
        d["head"]["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["code"] == "PIN_MISMATCH"),
        "expected PIN_MISMATCH in diff: {d}"
    );

    let bin = env!("CARGO_BIN_EXE_linchpin");
    let out = std::process::Command::new(bin)
        .env("LINCHPIN_DB", &db)
        .args([
            "diff",
            "demo",
            "head_unindexed_pin",
            "demo/pricing",
            "--require-complete",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));

    let r = run_refs(
        &store,
        &RefsRequest {
            view: "head_unindexed_pin",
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
    assert_eq!(r["coverage"], "partial", "{r}");

    let q = query(
        &store,
        &QueryRequest {
            view: "head_unindexed_pin",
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
    assert_eq!(q["coverage"], "partial", "{q}");

    let cap = capsule(
        &store,
        &CapsuleOptions {
            view: "head_unindexed_pin",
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
    assert_eq!(cap["coverage"], "partial", "{cap}");
}

#[test]
fn pr7_unrelated_stale_pin_does_not_taint_unreached_queries() {
    let (_dir, store) = setup_demo_and_head();
    let scope = AuthorizedScope::unrestricted_local();
    let mut v = store.view("demo").unwrap();
    v["view"] = json!("v_unrelated");
    v["targets"].as_array_mut().unwrap().push(json!({
        "repo": "demo/other_lib",
        "target": "ts",
        "commit": OTHER_LIB_SHA,
        "status": "indexed",
        "batch": "b_other_lib",
        "files": {"file:demo/other_lib//lib.ts": "a".repeat(64)},
        "gaps": [],
    }));
    v["targets"].as_array_mut().unwrap().push(json!({
        "repo": "demo/other_consumer",
        "target": "ts",
        "commit": OTHER_CON_SHA,
        "status": "indexed",
        "batch": "b_other_con",
        "pins": {"demo/other_lib": MISSING_SHA},
        "files": {"file:demo/other_consumer//app.ts": "b".repeat(64)},
        "gaps": [],
    }));
    let b_other_lib = Batch {
        edges: vec![Edge::new(
            "scip:scip-typescript npm @demo/other 1.0.0 `lib.ts`/helper().",
            "defined_in",
            "file:demo/other_lib//lib.ts",
            json!({"path": "lib.ts", "range": [0, 0, 0, 6], "position_encoding": 2}),
        )],
        ..Default::default()
    };
    store
        .publish(
            "v_unrelated",
            &v,
            &BTreeMap::from([
                ("b_other_lib".to_string(), b_other_lib),
                ("b_other_con".to_string(), Batch::default()),
            ]),
        )
        .unwrap();

    // Querying demo/pricing does NOT reach demo/other_lib -> exit 0 / indexed_scope.
    let r_ok = run_refs(
        &store,
        &RefsRequest {
            view: "v_unrelated",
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
    assert_eq!(r_ok["coverage"], "indexed_scope", "{r_ok}");
    assert_eq!(r_ok["gaps"], json!([]), "{r_ok}");

    let d_ok = diff(
        &store,
        "demo",
        "v_unrelated",
        "demo/pricing",
        6,
        500,
        &scope,
    )
    .unwrap();
    assert_eq!(d_ok["coverage"], "indexed_scope", "{d_ok}");

    let q_ok = query(
        &store,
        &QueryRequest {
            view: "v_unrelated",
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
    assert_eq!(q_ok["coverage"], "indexed_scope", "{q_ok}");

    let cap_ok = capsule(
        &store,
        &CapsuleOptions {
            view: "v_unrelated",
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
    assert_eq!(cap_ok["coverage"], "indexed_scope", "{cap_ok}");

    // Querying demo/other_lib DOES reach demo/other_consumer's stale pin -> partial / PIN_MISMATCH.
    let q_bad = query(
        &store,
        &QueryRequest {
            view: "v_unrelated",
            op: Operation::Reverse,
            node: "scip:scip-typescript npm @demo/other 1.0.0 `lib.ts`/helper().",
            to: None,
            depth: 6,
            limit: 500,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert_eq!(q_bad["coverage"], "partial", "{q_bad}");
    assert!(
        q_bad["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["code"] == "PIN_MISMATCH"),
        "{q_bad}"
    );
}

#[test]
fn pr7_c4_pin_specs_classify_immediate_replace_and_unpinned_range() {
    let (dir, store) = setup_demo_and_head();
    let scope = AuthorizedScope::unrestricted_local();
    let plan_raw =
        b"[checks.unit]\nargv = [\"python3\", \"-c\", \"print('ok')\"]\ntimeout = 10\n[checks.fb]\nargv = [\"python3\", \"-c\", \"print('fb')\"]\ntimeout = 10\n";
    let policy_raw =
        b"mandatory = [\"unit\"]\nfallback = [\"fb\"]\n\n[repos]\n\"demo/pricing\" = [\"unit\"]\n";
    let (policy, _, _, _) = policy_from_bytes(policy_raw, plan_raw).unwrap();

    // workspace:*, local replace, and branch:main -> immediate_impact (blocks unmapped presubmit).
    for (vname, spec) in [
        ("v_ws", "workspace:*"),
        ("v_local_dot", "replace:./local-pkg"),
        ("v_local_up", "replace:../sibling"),
        ("v_branch", "branch:main"),
    ] {
        publish_view_with_shop_pin(&store, vname, json!(spec));
        let d = diff(&store, "demo", vname, "demo/pricing", 6, 500, &scope).unwrap();
        assert_eq!(d["coverage"], "indexed_scope", "{vname}: {d}");
        assert_eq!(d["immediate_impact"], json!(["demo/shop"]), "{vname}: {d}");
        assert_eq!(d["upgrade_impact"], json!([]), "{vname}: {d}");
        let (_, _, fb) = select(&d, &policy);
        assert!(
            fb.iter().any(|r| r == "unmapped:demo/shop"),
            "{vname}: expected unmapped:demo/shop in {fb:?}"
        );
    }

    // range:^1.0.0 -> UNPINNED_RANGE gap, partial.
    publish_view_with_shop_pin(&store, "v_range", json!("range:^1.0.0"));
    let d_range = diff(&store, "demo", "v_range", "demo/pricing", 6, 500, &scope).unwrap();
    assert_eq!(d_range["coverage"], "partial", "{d_range}");
    assert!(
        d_range["head"]["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["code"] == "UNPINNED_RANGE"),
        "expected UNPINNED_RANGE: {d_range}"
    );

    // External replace:demo/alt@<indexed_sha> pins demo/alt (satisfies demo/alt, fails closed if unindexed).
    let mut alt_view = store.view("head").unwrap();
    alt_view["view"] = json!("v_alt_ok");
    alt_view["targets"].as_array_mut().unwrap().push(json!({
        "repo": "demo/alt",
        "target": "ts",
        "commit": ALT_LIB_SHA,
        "status": "indexed",
        "batch": "b_alt",
        "files": {},
        "gaps": [],
    }));
    for t in alt_view["targets"].as_array_mut().unwrap() {
        if t["repo"] == json!(store.repos().unwrap().key("demo/shop")) {
            t["pins"] = json!({"demo/pricing": format!("replace:demo/alt@{ALT_LIB_SHA}")});
        }
    }
    store
        .publish(
            "v_alt_ok",
            &alt_view,
            &BTreeMap::from([("b_alt".to_string(), Batch::default())]),
        )
        .unwrap();
    let q_alt_ok = query(
        &store,
        &QueryRequest {
            view: "v_alt_ok",
            op: Operation::Reverse,
            node: "repo:demo/alt",
            to: None,
            depth: 6,
            limit: 500,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert!(
        !q_alt_ok["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["code"] == "PIN_MISMATCH"),
        "expected external replace to satisfy indexed demo/alt pin: {q_alt_ok}"
    );
    // And demo/shop's edge to demo/pricing is NOT satisfied by replace:demo/alt@...
    let d_alt_pricing = diff(&store, "demo", "v_alt_ok", "demo/pricing", 6, 500, &scope).unwrap();
    assert!(
        d_alt_pricing["head"]["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["code"] == "UNVERIFIED_BINDING"),
        "expected replace:demo/alt not to masquerade as a pin for demo/pricing: {d_alt_pricing}"
    );
    let mut alt_bad = alt_view.clone();
    alt_bad["view"] = json!("v_alt_bad");
    for t in alt_bad["targets"].as_array_mut().unwrap() {
        if t["repo"] == json!(store.repos().unwrap().key("demo/shop")) {
            t["pins"] = json!({"demo/pricing": format!("replace:demo/alt@{MISSING_SHA}")});
        }
    }
    store
        .publish("v_alt_bad", &alt_bad, &BTreeMap::new())
        .unwrap();
    let q_alt_bad = query(
        &store,
        &QueryRequest {
            view: "v_alt_bad",
            op: Operation::Reverse,
            node: "repo:demo/alt",
            to: None,
            depth: 6,
            limit: 500,
            kinds: None,
        },
        &scope,
    )
    .unwrap();
    assert!(
        q_alt_bad["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["code"] == "PIN_MISMATCH"),
        "expected unindexed replace target to emit PIN_MISMATCH: {q_alt_bad}"
    );

    // Garbage non-SHA pin values are still rejected at ingest (exit 2).
    for bad in ["not-a-sha", "^1.0.0", ""] {
        let mpath = dir.path().join("bad_pin.json");
        fs::write(
            &mpath,
            json!({
                "view": "bad_pin",
                "targets": [{
                    "repo": "demo/shop",
                    "target": "ts",
                    "commit": SHOP_SHA,
                    "status": "unindexed",
                    "pins": {"demo/pricing": bad}
                }]
            })
            .to_string(),
        )
        .unwrap();
        assert!(
            matches!(ingest(&store, &mpath, None), Err(LinchpinError::Usage(_))),
            "expected Usage error for pin {bad:?}"
        );
    }
}

#[test]
fn pr7_c2_scope_restricted_flag_and_b8_rejection() {
    let (dir, store) = setup_demo_and_head();
    let policy = GrantPolicy::new(
        "ep-1",
        SECRET.to_vec(),
        BTreeMap::from([
            (
                "alice".to_string(),
                BTreeSet::from(["demo/pricing".to_string(), "demo/shop".to_string()]),
            ),
            (
                "carol".to_string(),
                BTreeSet::from(["demo/shop".to_string()]),
            ),
        ]),
        BTreeMap::from([(
            "ide".to_string(),
            BTreeSet::from(["demo/pricing".to_string(), "demo/shop".to_string()]),
        )]),
        None,
    )
    .unwrap();
    let alice_scope = policy.authorize("alice", "ide", "human").scope();
    let carol_scope = policy.authorize("carol", "ide", "human").scope();
    let unres_scope = AuthorizedScope::unrestricted_local();

    // Restricted caller always gets scope_restricted: true even when allowed all repos in view.
    let q_alice = query(
        &store,
        &QueryRequest {
            view: "demo",
            op: Operation::Reverse,
            node: QUOTE,
            to: None,
            depth: 6,
            limit: 500,
            kinds: None,
        },
        &alice_scope,
    )
    .unwrap();
    assert_eq!(q_alice["coverage"], "indexed_scope", "{q_alice}");
    assert_eq!(q_alice["scope_restricted"], json!(true), "{q_alice}");

    let q_unres = query(
        &store,
        &QueryRequest {
            view: "demo",
            op: Operation::Reverse,
            node: QUOTE,
            to: None,
            depth: 6,
            limit: 500,
            kinds: None,
        },
        &unres_scope,
    )
    .unwrap();
    assert_eq!(q_unres["scope_restricted"], json!(false), "{q_unres}");

    // Carol cannot read demo/pricing -> UNVERIFIED_BINDING must NOT name demo/pricing.
    let d_carol = diff(&store, "demo", "demo", "demo/shop", 6, 500, &carol_scope).unwrap();
    assert_eq!(d_carol["scope_restricted"], json!(true), "{d_carol}");
    assert!(
        !d_carol.to_string().contains("demo/pricing"),
        "leaked denied repo: {d_carol}"
    );
    assert!(d_carol["base"]["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["code"] == "UNVERIFIED_BINDING"));

    // verify_pr under restricted scope sets scope_restricted: true, and verify_promotion rejects it.
    let plan = dir.path().join("quality.toml");
    let pol = dir.path().join("presubmit.toml");
    let rcpts = dir.path().join("rcpts");
    fs::write(
        &plan,
        "[checks.unit]\nargv = [\"python3\", \"-c\", \"print('ok')\"]\ntimeout = 10\n[checks.fb]\nargv = [\"python3\", \"-c\", \"print('fb')\"]\ntimeout = 10\n",
    )
    .unwrap();
    fs::write(
        &pol,
        "mandatory = [\"unit\"]\nfallback = [\"fb\"]\n\n[repos]\n\"demo/pricing\" = [\"unit\"]\n\"demo/shop\" = [\"unit\"]\n",
    )
    .unwrap();
    let mut env = verify_pr(
        &store,
        &VerifyPrOptions {
            base: "demo",
            head: "demo",
            repo: "demo/pricing",
            policy_path: &pol,
            plan_path: &plan,
            execute: true,
            oracle_result: None,
            fresh_reviewers: None,
            receipts_dir: Some(&rcpts),
            secret: Some(SECRET),
            allow_unsigned: false,
        },
        &alice_scope,
    )
    .unwrap();
    assert_eq!(env["scope_restricted"], json!(true), "{env}");
    env["axes"]["behavioral_strength"]["status"] = json!("MUTATION_VERIFIED");
    env["signature_sha256"] = json!(sign_envelope(&env, Some(SECRET)));
    let dig = env["candidate_digest"].as_str().unwrap().to_string();
    let sha = env["head_commit"].as_str().unwrap().to_string();
    let res = verify_promotion(
        &env,
        &PromotionOptions {
            rollout_digest: &dig,
            pr_head: &sha,
            allow_partial_with_approval: true,
            approved_gaps: &[],
            allow_unverified_mutation: true,
            allow_unsigned: false,
            secret: Some(SECRET),
        },
    );
    assert!(
        res.is_err(),
        "verify_promotion must reject scope_restricted receipt"
    );
}

#[test]
fn a_symbol_the_pinned_commit_does_not_define_is_a_gap() {
    let store = SQLiteStore::open_memory().unwrap();
    let scope = AuthorizedScope::unrestricted_local();
    let helper = "scip:scip-typescript npm @demo/lib 1.0.0 `lib.ts`/helper().";
    let old = "scip:scip-typescript npm @demo/lib 1.0.0 `lib.ts`/old().";
    let (lib, app) = ("file:demo/lib//lib.ts", "file:demo/app//app.ts");
    let at = |path: &str, line: u32| json!({"path": path, "range": [line, 0, line, 6], "position_encoding": 2});
    let define = |symbols: &[&str]| Batch {
        edges: symbols
            .iter()
            .zip(0..)
            .map(|(s, line)| Edge::new(*s, "defined_in", lib, at("lib.ts", line)))
            .collect(),
        ..Default::default()
    };
    let target = |repo: &str, commit: &str, batch: &str, file: &str, pins: Value| {
        json!({
            "repo": repo, "target": "ts", "commit": commit, "status": "indexed", "verified": true,
            "batch": batch, "files": {file: "a".repeat(64)}, "gaps": [], "pins": pins,
        })
    };
    let publish = |view: &str, targets: Vec<Value>, batches: Vec<(&str, Batch)>| {
        let batches = batches.into_iter().map(|(id, b)| (id.to_string(), b));
        let doc = json!({"version": 1, "view": view, "targets": targets});
        store.publish(view, &doc, &batches.collect()).unwrap();
    };
    publish(
        "before",
        vec![target("demo/lib", OTHER_LIB_SHA, "lib1", lib, json!({}))],
        vec![("lib1", define(&[old]))],
    );
    let uses = Batch {
        edges: vec![
            Edge::new(app, "references", old, at("app.ts", 0)),
            Edge::new(app, "references", helper, at("app.ts", 1)),
        ],
        ..Default::default()
    };
    publish(
        "after",
        vec![
            target("demo/lib", ALT_LIB_SHA, "lib2", lib, json!({})),
            target(
                "demo/app",
                OTHER_CON_SHA,
                "app",
                app,
                json!({"demo/lib": OTHER_LIB_SHA}),
            ),
        ],
        vec![("lib2", define(&[old, helper])), ("app", uses)],
    );
    let users_of = |node: &str| {
        let request = QueryRequest {
            view: "after",
            op: Operation::Reverse,
            node,
            to: None,
            depth: 6,
            limit: 500,
            kinds: None,
        };
        query(&store, &request, &scope).unwrap()
    };
    assert_eq!(users_of(old)["coverage"], "indexed_scope");
    let answer = users_of(helper);
    assert_eq!(answer["coverage"], "partial", "{answer}");
    let gaps = answer["gaps"].to_string();
    assert!(gaps.contains("symbol absent at pinned commit"), "{answer}");
}

#[test]
fn a_commit_is_found_as_soon_as_a_view_with_a_map_of_it_is_stored() {
    let store = SQLiteStore::open_memory().unwrap();
    ingest(&store, &root().join("examples/demo.json"), None).unwrap();
    let key = store.repos().unwrap().key("demo/pricing");
    let maps_of = |commit| {
        let rows = store.find_indexed_targets_for_commit(&key, commit);
        rows.unwrap().len()
    };
    assert_eq!(
        (maps_of(BASE_PRICING_SHA), maps_of(HEAD_PRICING_SHA)),
        (1, 0)
    );

    // Naming the commit isn't enough: a target may have no map.
    let mut planned = store.view("demo").unwrap();
    planned["view"] = json!("planned");
    let targets = planned["targets"].as_array_mut().unwrap();
    let pricing = targets
        .iter_mut()
        .find(|t| t["repo"] == json!(key))
        .unwrap();
    pricing["commit"] = json!(HEAD_PRICING_SHA);
    pricing["status"] = json!("unindexed");
    store
        .publish("planned", &planned, &BTreeMap::new())
        .unwrap();
    assert_eq!(
        (maps_of(BASE_PRICING_SHA), maps_of(HEAD_PRICING_SHA)),
        (1, 0)
    );

    ingest(&store, &root().join("examples/head.json"), Some("demo")).unwrap();
    assert_eq!(
        (maps_of(BASE_PRICING_SHA), maps_of(HEAD_PRICING_SHA)),
        (1, 1)
    );
}

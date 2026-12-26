use linchpin::auth::{sign_cursor, verify_cursor, GrantPolicy, WeightedFairQueue};
use linchpin::engine::{diff, query, QueryRequest};
use linchpin::ingestion::ingest;
use linchpin::model::{LinchpinError, Operation};
use linchpin::search::run_search;
use linchpin::store::{ArtifactStore, SQLiteStore, Store};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;
use tempfile::TempDir;

const QUOTE: &str = "scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn setup() -> (TempDir, SQLiteStore) {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("pointers.sqlite");
    let store = SQLiteStore::open(db.to_str().unwrap()).unwrap();
    ingest(&store, &root().join("examples/demo.json"), None).unwrap();
    ingest(&store, &root().join("examples/head.json"), Some("demo")).unwrap();
    (dir, store)
}

#[test]
fn pointer_cas_and_rollback_preserve_immutable_snapshots() {
    let (_dir, store) = setup();
    let p1 = store.set_pointer("prod", "demo", None).unwrap();
    assert_eq!(p1.old_view, None);
    assert_eq!(p1.view, "demo");
    assert_eq!(store.resolve_view_name("prod").unwrap(), "demo");
    assert_eq!(store.view("prod").unwrap(), store.view("demo").unwrap());
    assert_eq!(store.list_views().unwrap(), vec!["demo", "head"]);

    assert!(store.set_pointer("prod", "head", Some("stale")).is_err());
    assert_eq!(store.get_pointer("prod").unwrap().view, "demo");

    let p2 = store.set_pointer("prod", "head", Some("demo")).unwrap();
    assert_eq!(p2.old_view.as_deref(), Some("demo"));
    assert_eq!(p2.view, "head");

    let rb = store.rollback_pointer("prod", None).unwrap();
    assert_eq!(rb.old_view.as_deref(), Some("head"));
    assert_eq!(rb.view, "demo");
    assert_eq!(store.view("head").unwrap()["view"], "head");
    assert_eq!(store.view("demo").unwrap()["view"], "demo");

    assert!(store.set_pointer("../bad", "demo", None).is_err());

    let artifacts = ArtifactStore::open(&root().join("examples/demo.json")).unwrap();
    assert!(artifacts.set_pointer("prod", "demo", None).is_err());
    assert!(artifacts.rollback_pointer("prod", None).is_err());
}

#[test]
fn zero_oracle_blocks_repo_file_pkg_service_and_existence_leaks() {
    let (_dir, store) = setup();
    let users = BTreeMap::from([
        (
            "alice".to_string(),
            BTreeSet::from(["demo/pricing".to_string(), "demo/shop".to_string()]),
        ),
        (
            "bob".to_string(),
            BTreeSet::from(["demo/pricing".to_string()]),
        ),
        (
            "carol".to_string(),
            BTreeSet::from(["demo/shop".to_string()]),
        ),
    ]);
    let workloads = BTreeMap::from([
        (
            "ide".to_string(),
            BTreeSet::from(["demo/pricing".to_string(), "demo/shop".to_string()]),
        ),
        (
            "narrow".to_string(),
            BTreeSet::from(["demo/pricing".to_string()]),
        ),
    ]);
    let policy = GrantPolicy::new("ep-1", b"secret-key".to_vec(), users, workloads, None).unwrap();

    let p_narrow = policy.authorize("alice", "narrow", "human");
    assert_eq!(
        p_narrow.allowed_repos(),
        &BTreeSet::from(["demo/pricing".to_string()])
    );
    assert!(policy
        .authorize("unknown", "ide", "human")
        .allowed_repos()
        .is_empty());

    let bob_scope = policy.authorize("bob", "ide", "human").scope();
    let res = query(
        &store,
        &QueryRequest {
            view: "demo",
            op: Operation::Reverse,
            node: QUOTE,
            to: None,
            depth: 6,
            limit: 500,
            kinds: Some(&["references"]),
        },
        &bob_scope,
    )
    .unwrap();
    assert!(!res.to_string().contains("demo/shop"));
    assert_eq!(res["edges"], json!([]));

    let bob_diff = diff(&store, "demo", "head", "demo/pricing", 6, 500, &bob_scope).unwrap();
    assert!(
        !bob_diff.to_string().contains("demo/shop"),
        "leaked in diff: {bob_diff}"
    );

    for hidden in [
        "pkg:npm/%40demo/shop@1.0.0",
        "service:demo/store/shop",
        "repo:demo/shop",
    ] {
        let probe = query(
            &store,
            &QueryRequest {
                view: "demo",
                op: Operation::Direct,
                node: hidden,
                to: None,
                depth: 6,
                limit: 500,
                kinds: None,
            },
            &bob_scope,
        )
        .unwrap();
        assert_eq!(probe["nodes"], json!([]));
        assert_eq!(probe["edges"], json!([]));
    }

    let carol_scope = policy.authorize("carol", "ide", "human").scope();
    let carol_diff = diff(&store, "demo", "demo", "demo/shop", 6, 500, &carol_scope).unwrap();
    assert!(
        !carol_diff.to_string().contains("demo/pricing"),
        "leaked provider: {carol_diff}"
    );
    assert!(carol_diff["base"]["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["code"] == "UNVERIFIED_BINDING"));

    let s = run_search(&store, "demo", "quote", Some("demo/shop"), 20, &bob_scope).unwrap();
    assert_eq!(s["results"], json!([]));
    assert_eq!(s["coverage"], "partial");
}

#[test]
fn cursor_epoch_revocation_and_fair_queue() {
    let secret = b"cursor-hmac-secret";
    let cur = sign_cursor(secret, "alice:ide", "ep-1", "demo", "default", 2);
    assert_eq!(
        verify_cursor(secret, &cur, "alice:ide", "ep-1", "demo", "default")
            .unwrap()
            .offset,
        2
    );
    assert!(verify_cursor(secret, &cur, "alice:ide", "ep-1", "demo", "other").is_err());
    assert!(verify_cursor(secret, &cur, "alice:ide", "ep-2", "demo", "default").is_err());
    assert!(verify_cursor(secret, &cur, "bob:ide", "ep-1", "demo", "default").is_err());
    assert!(verify_cursor(secret, &cur, "alice:ide", "ep-1", "head", "default").is_err());
    let mut tampered = cur.clone();
    let last = if tampered.ends_with('0') { '1' } else { '0' };
    tampered.pop();
    tampered.push(last);
    assert!(verify_cursor(secret, &tampered, "alice:ide", "ep-1", "demo", "default").is_err());

    let fq = WeightedFairQueue::new(
        BTreeMap::from([("human".to_string(), 2), ("agent".to_string(), 1)]),
        Duration::from_secs(60),
    )
    .unwrap();
    fq.admit("agent").unwrap();
    assert!(matches!(
        fq.admit("agent"),
        Err(LinchpinError::RateLimited { .. })
    ));
    fq.admit("human").unwrap();
    fq.admit("human").unwrap();
}

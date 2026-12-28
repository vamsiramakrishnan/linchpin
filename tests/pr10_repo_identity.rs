//! Repos are identified by an opaque key and named by `host/path`, at any depth.

use linchpin::artifact_store::ArtifactStore;
use linchpin::auth::AuthorizedScope;
use linchpin::engine::{diff, query, scoped_view, QueryRequest};
use linchpin::ingestion::ingest;
use linchpin::model::{split_file_id, Batch, Edge, Operation, Result};
use linchpin::primitives::{bisect, capsule, wave, CapsuleOptions, WaveOptions};
use linchpin::release::compute_candidate_digest;
use linchpin::repos::{RepoDirectory, RepoName};
use linchpin::search::{run_refs, run_search, RefsRequest};
use linchpin::store::{PointerInfo, SQLiteStore, Store};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Once;
use tempfile::TempDir;

const QUOTE: &str = "scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().";

fn examples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("examples")
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

/// A database and a folder that holds the example indexes.
struct Fixture {
    dir: TempDir,
    store: SQLiteStore,
}

impl Fixture {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        for name in ["pricing", "pricing-next", "shop"] {
            fs::create_dir(dir.path().join(name)).unwrap();
            for entry in fs::read_dir(examples().join(name)).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_file() {
                    fs::copy(entry.path(), dir.path().join(name).join(entry.file_name())).unwrap();
                }
            }
        }
        let store = SQLiteStore::open_memory().unwrap();
        Self { dir, store }
    }

    fn write(&self, view: &str, host: &str, targets: Vec<Value>) -> PathBuf {
        let path = self.dir.path().join(format!("{view}.json"));
        let doc = json!({"version": 2, "host": host, "view": view, "targets": targets});
        fs::write(&path, doc.to_string()).unwrap();
        path
    }

    fn ingest(&self, view: &str, host: &str, targets: Vec<Value>, base: Option<&str>) -> Value {
        ingest(&self.store, &self.write(view, host, targets), base).unwrap()
    }
}

fn example(doc: &str, index: usize, repo: &str, id: Option<&str>, pins: Value) -> Value {
    let mut t = read_json(&examples().join(doc))["targets"][index].take();
    let fields = t.as_object_mut().unwrap();
    fields.remove("purl");
    fields.remove("service");
    t["repo"] = json!(repo);
    t["pins"] = pins;
    if let Some(id) = id {
        t["host_repo_id"] = json!(id);
    }
    t
}

/// Defines `quote`.
fn pricing(repo: &str, id: Option<&str>) -> Value {
    example("demo.json", 0, repo, id, json!({}))
}

fn next_pricing(repo: &str, id: Option<&str>) -> Value {
    example("head.json", 0, repo, id, json!({}))
}

/// Calls `quote`.
fn shop(repo: &str, id: Option<&str>, provider: &str) -> Value {
    let pins = json!({provider: pricing("x/y", None)["commit"]});
    example("demo.json", 1, repo, id, pins)
}

fn grant(repos: &[&str]) -> AuthorizedScope {
    AuthorizedScope::from_repos(repos.iter().map(ToString::to_string).collect())
}

fn everyone() -> AuthorizedScope {
    AuthorizedScope::unrestricted_local()
}

fn ask(
    store: &dyn Store,
    view: &str,
    op: Operation,
    node: &str,
    scope: &AuthorizedScope,
) -> Result<Value> {
    let req = QueryRequest {
        view,
        op,
        node,
        to: None,
        depth: 6,
        limit: 500,
        kinds: None,
    };
    query(store, &req, scope)
}

fn refs(
    store: &dyn Store,
    view: &str,
    repo: &str,
    file: &str,
    at: (usize, usize),
    scope: &AuthorizedScope,
) -> Value {
    let req = RefsRequest {
        view,
        repo,
        file,
        line: at.0,
        column: at.1,
        encoding: Some("utf-16"),
        limit: 100,
        cursor: None,
    };
    run_refs(store, &req, scope).unwrap()
}

fn context(store: &dyn Store, view: &str, focus: &str, scope: &AuthorizedScope) -> Value {
    let opts = CapsuleOptions {
        view,
        focus,
        radius_hops: 2,
        max_tokens: 8000,
        include: None,
        workspace_root: None,
        presubmit_policy: None,
    };
    capsule(store, &opts, scope).unwrap()
}

fn strings(v: &Value) -> Vec<&str> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect()
}

/// Every read a caller can make about `quote`, as one text.
fn everything(store: &dyn Store, view: &str, provider: &str, scope: &AuthorizedScope) -> String {
    let repo = format!("repo:{provider}");
    let file = format!("file:{provider}//index.ts");
    let mut out = vec![
        scoped_view(store, view, scope).unwrap(),
        run_search(store, view, "quote", None, 100, scope).unwrap(),
        refs(store, view, provider, "index.ts", (2, 17), scope),
        diff(store, view, view, provider, 6, 500, scope).unwrap(),
        context(store, view, QUOTE, scope),
    ];
    for node in [&repo, &file, QUOTE] {
        for op in [
            Operation::Deps,
            Operation::Reverse,
            Operation::Rdeps,
            Operation::Blast,
        ] {
            out.push(ask(store, view, op, node, scope).unwrap());
        }
    }
    out.iter().map(Value::to_string).collect()
}

#[test]
fn one_path_on_two_hosts_is_two_repos() {
    let f = Fixture::new();
    f.ingest("hub", "github.com", vec![pricing("acme/api", None)], None);
    let lab = vec![shop("acme/api", None, "github.com/acme/api")];
    f.ingest("both", "gitlab.com", lab, Some("hub"));

    let view = scoped_view(&f.store, "both", &everyone()).unwrap();
    let repos: BTreeSet<&str> = view["targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["repo"].as_str().unwrap())
        .collect();
    assert_eq!(
        repos,
        BTreeSet::from(["github.com/acme/api", "gitlab.com/acme/api"])
    );

    let used = refs(
        &f.store,
        "both",
        "github.com/acme/api",
        "index.ts",
        (2, 17),
        &everyone(),
    );
    let users = used["results"].as_array().unwrap();
    assert!(!users.is_empty());
    for r in users {
        assert_eq!(r["repo"], "gitlab.com/acme/api", "{used}");
    }
    assert_eq!(used["coverage"], "indexed_scope", "{used}");

    let callers = ask(
        &f.store,
        "both",
        Operation::Reverse,
        "repo:github.com/acme/api",
        &everyone(),
    )
    .unwrap();
    assert_eq!(
        strings(&callers["nodes"]),
        ["repo:github.com/acme/api", "repo:gitlab.com/acme/api"]
    );

    // A grant on one host says nothing about the other.
    let seen = everything(
        &f.store,
        "both",
        "github.com/acme/api",
        &grant(&["github.com/acme/api"]),
    );
    assert!(seen.contains("github.com/acme/api"));
    assert!(!seen.contains("gitlab.com"), "{seen}");
    assert!(!seen.contains("checkout.ts"), "{seen}");
}

#[test]
fn a_grant_does_not_cover_repos_nested_under_it() {
    let f = Fixture::new();
    let targets = vec![
        pricing("acme/api", None),
        shop("acme/api/secret", None, "gitlab.com/acme/api"),
    ];
    f.ingest("v", "gitlab.com", targets, None);

    let outer = everything(
        &f.store,
        "v",
        "gitlab.com/acme/api",
        &grant(&["gitlab.com/acme/api"]),
    );
    assert!(outer.contains("gitlab.com/acme/api"));
    let hidden = f.store.repos().unwrap().key("gitlab.com/acme/api/secret");
    assert!(hidden.starts_with("rk_"));
    for leak in ["secret", "checkout.ts", hidden.as_str()] {
        assert!(!outer.contains(leak), "{leak} leaked: {outer}");
    }

    // The other way round, the longer name does not open the shorter one.
    let inner = grant(&["gitlab.com/acme/api/secret"]);
    let found = run_search(&f.store, "v", "quote", None, 100, &inner).unwrap();
    assert!(!found.to_string().contains("index.ts\""), "{found}");
    for node in [
        "repo:gitlab.com/acme/api",
        "file:gitlab.com/acme/api//index.ts",
    ] {
        let known = ask(&f.store, "v", Operation::Deps, node, &inner).unwrap();
        let missing = node.replace("acme/api", "acme/none");
        let unknown = ask(&f.store, "v", Operation::Deps, &missing, &inner).unwrap();
        assert_eq!(
            known.to_string().replace("acme/api", "acme/none"),
            unknown.to_string(),
            "a hidden repo answers differently from one that does not exist"
        );
    }
}

#[test]
fn no_name_a_hidden_repo_ever_had_reaches_the_caller() {
    let f = Fixture::new();
    let secret = |name: &str| shop(name, Some("7"), "github.com/acme/api");
    f.ingest("v1", "github.com", vec![secret("acme/falcon")], None);
    let waiting = |target: &str, reason: &str| {
        json!({
            "repo": "acme/api", "target": target, "reason": reason, "status": "unindexed",
            "commit": pricing("acme/api", None)["commit"],
        })
    };
    let targets = vec![
        secret("acme/merlin"),
        pricing("acme/api", None),
        waiting("a", "waits for acme/falcon"),
        waiting("b", "waits for github.com%2Facme%2Ffalcon"),
        waiting("c", "waits for github.com/acme/merlin"),
        waiting("d", "waits for a compiler"),
    ];
    f.ingest("v2", "github.com", targets, None);

    let scope = grant(&["github.com/acme/api"]);
    let seen = everything(&f.store, "v2", "github.com/acme/api", &scope);
    for leak in ["falcon", "merlin", "checkout.ts"] {
        assert!(!seen.contains(leak), "{leak} leaked: {seen}");
    }
    assert!(seen.contains("waits for a compiler"));

    // The caller still learns that those targets are missing.
    let answer = run_search(&f.store, "v2", "quote", None, 100, &scope).unwrap();
    assert_eq!(answer["coverage"], "partial");
    let missing: BTreeSet<&str> = answer["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["target"].as_str().unwrap())
        .collect();
    assert_eq!(missing.len(), 4, "{answer}");
}

/// Another process ingests `next` and points `prod` at it right after a request's first read.
struct IngestedMidRequest<'a> {
    inner: &'a SQLiteStore,
    next: PathBuf,
    once: Once,
}

impl IngestedMidRequest<'_> {
    fn then_ingest<T>(&self, read: T) -> T {
        self.once.call_once(|| {
            ingest(self.inner, &self.next, None).unwrap();
            self.inner.set_pointer("prod", "v2", None).unwrap();
        });
        read
    }
}

impl Store for IngestedMidRequest<'_> {
    fn facts(
        &self,
        batch_id: &str,
    ) -> linchpin::model::Result<std::sync::Arc<linchpin::facts::FactFile>> {
        self.inner.facts(batch_id)
    }
    fn view(&self, name: &str) -> Result<Value> {
        self.then_ingest(self.inner.view(name))
    }
    fn repos(&self) -> Result<RepoDirectory> {
        self.then_ingest(self.inner.repos())
    }
    fn publish(&self, name: &str, view: &Value, new: &BTreeMap<String, Batch>) -> Result<()> {
        self.inner.publish(name, view, new)
    }
    fn list_views(&self) -> Result<Vec<String>> {
        self.inner.list_views()
    }
    fn resolve_view_name(&self, name: &str) -> Result<String> {
        self.inner.resolve_view_name(name)
    }
    fn set_pointer(&self, _: &str, _: &str, _: Option<&str>) -> Result<PointerInfo> {
        unimplemented!()
    }
    fn get_pointer(&self, _: &str) -> Result<PointerInfo> {
        unimplemented!()
    }
    fn rollback_pointer(&self, _: &str, _: Option<&str>) -> Result<PointerInfo> {
        unimplemented!()
    }
    fn lookup(
        &self,
        batches: &[String],
        nodes: &[String],
        reverse: bool,
        kinds: Option<&[&str]>,
        limit: usize,
    ) -> Result<Vec<(String, Edge)>> {
        self.inner.lookup(batches, nodes, reverse, kinds, limit)
    }
}

type Request = fn(&dyn Store, &str, &AuthorizedScope) -> String;

#[test]
fn a_repo_ingested_during_a_request_does_not_leak() {
    let api = "github.com/acme/api";
    let scope = grant(&[api]);
    let requests: [Request; 3] = [
        |s, _, scope| scoped_view(s, "prod", scope).unwrap().to_string(),
        |s, _, scope| {
            run_search(s, "prod", "quote", None, 100, scope)
                .unwrap()
                .to_string()
        },
        |s, api, scope| refs(s, "prod", api, "index.ts", (2, 17), scope).to_string(),
    ];
    for request in requests {
        let f = Fixture::new();
        f.ingest("v1", "github.com", vec![pricing("acme/api", None)], None);
        f.store.set_pointer("prod", "v1", None).unwrap();
        let waiting = json!({
            "repo": "acme/api", "target": "a", "reason": "waits for acme/falcon",
            "status": "unindexed", "commit": pricing("acme/api", None)["commit"],
        });
        let falcon = shop("acme/falcon", Some("7"), api);
        let next = vec![pricing("acme/api", None), waiting, falcon];
        let store = IngestedMidRequest {
            inner: &f.store,
            next: f.write("v2", "github.com", next),
            once: Once::new(),
        };
        let seen = request(&store, api, &scope);
        assert!(store.once.is_completed());
        assert!(!seen.contains("falcon"), "{seen}");
    }
}

#[test]
fn a_mention_of_a_longer_allowed_name_is_not_a_leak() {
    let f = Fixture::new();
    let shown = |view: &str, reason: &str| {
        let mut late = pricing("acme/api/client", None);
        late["status"] = json!("unindexed");
        late["reason"] = json!(reason);
        f.ingest(
            view,
            "github.com",
            vec![late, shop("acme/api", None, "github.com/x/y")],
            None,
        );
        let scope = grant(&["github.com/acme/api/client"]);
        let view = scoped_view(&f.store, view, &scope).unwrap();
        view.to_string().contains("broke")
    };
    assert!(shown("own", "github.com/acme/api/client broke"));
    // The hidden repo is mentioned as well, before or after the visible one.
    assert!(!shown("first", "acme/api broke acme/api/client"));
    assert!(!shown("last", "acme/api/client broke with acme/api"));
}

#[test]
fn a_renamed_repo_keeps_its_history_and_answers_to_both_names() {
    let f = Fixture::new();
    let before = vec![
        pricing("acme/old", Some("1")),
        shop("acme/web", None, "github.com/acme/old"),
    ];
    f.ingest("v1", "github.com", before, None);
    let (digest, _) =
        compute_candidate_digest(&f.store, "v1", "github.com/acme/old", "p", "q").unwrap();
    let after = vec![next_pricing("acme/new", Some("1"))];
    f.ingest("v2", "github.com", after, Some("v1"));

    let repos = f.store.repos().unwrap();
    assert_eq!(
        repos.key("github.com/acme/old"),
        repos.key("github.com/acme/new")
    );
    for name in ["github.com/acme/old", "github.com/acme/new"] {
        for scope in [everyone(), grant(&[name, "github.com/acme/web"])] {
            let d = diff(&f.store, "v1", "v2", name, 6, 500, &scope).unwrap();
            assert_eq!(d["repo"], "github.com/acme/new");
            assert_eq!(strings(&d["upgrade_impact"]), ["github.com/acme/web"]);
            assert_eq!(d["coverage"], "indexed_scope", "{d}");
        }
        // Receipts signed before the rename still match.
        let (again, _) = compute_candidate_digest(&f.store, "v1", name, "p", "q").unwrap();
        assert_eq!(again, digest);
    }
}

#[test]
fn a_repo_that_takes_over_a_name_starts_afresh() {
    let f = Fixture::new();
    f.ingest(
        "v1",
        "github.com",
        vec![shop("acme/api", Some("1"), "github.com/x/y")],
        None,
    );
    let old = f.store.repos().unwrap().key("github.com/acme/api");
    f.ingest(
        "v2",
        "github.com",
        vec![pricing("acme/api", Some("2"))],
        None,
    );
    let repos = f.store.repos().unwrap();
    let new = repos.key("github.com/acme/api");
    assert_ne!(old, new);

    // The old repo's rows must not be printed under a name that now means another repo.
    let view = scoped_view(&f.store, "v1", &everyone()).unwrap();
    assert_eq!(view["targets"][0]["repo"], json!(old));

    // The name now grants the new repo only, and hides nothing of its own.
    let scope = grant(&["github.com/acme/api"]);
    let v1 = scoped_view(&f.store, "v1", &scope).unwrap();
    assert_eq!(v1["targets"], json!([]));
    let v2 = scoped_view(&f.store, "v2", &scope).unwrap();
    assert_eq!(v2["targets"][0]["repo"], "github.com/acme/api");
}

#[test]
fn a_repo_that_gains_an_id_replaces_its_old_rows() {
    let calls = |f: &Fixture, view: &str| {
        let used = ask(&f.store, view, Operation::Reverse, QUOTE, &everyone()).unwrap();
        assert_eq!(used["coverage"], "indexed_scope", "{used}");
        used["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["kind"] == "references")
            .count()
    };
    let rows = |f: &Fixture, view: &str, repo: &str| {
        let view = scoped_view(&f.store, view, &everyone()).unwrap();
        let targets = view["targets"].as_array().unwrap();
        targets.iter().filter(|t| t["repo"] == repo).count()
    };
    let f = Fixture::new();
    let api = "github.com/acme/api";
    let before = vec![pricing("acme/api", None), shop("acme/web", None, api)];
    f.ingest("v1", "github.com", before, None);
    let found = calls(&f, "v1");
    assert!(found > 0);

    // The caller's pin still means the same repo once that repo has an ID.
    let api_with_id = vec![pricing("acme/api", Some("1"))];
    f.ingest("v2", "github.com", api_with_id, Some("v1"));
    assert_eq!(rows(&f, "v2", api), 1);
    assert_eq!(calls(&f, "v2"), found);

    // The caller gets an ID and stops calling `quote`.
    let mut web = pricing("acme/web", Some("2"));
    web["target"] = shop("acme/web", None, api)["target"].clone();
    f.ingest("v3", "github.com", vec![web], Some("v2"));
    assert_eq!(rows(&f, "v3", "github.com/acme/web"), 1);

    // A later view may start from one made before the IDs.
    let api_with_id = vec![pricing("acme/api", Some("1"))];
    f.ingest("v4", "github.com", api_with_id, Some("v1"));
    assert_eq!(rows(&f, "v4", api), 1);
}

#[test]
fn old_pins_stay_with_the_repo_that_first_gained_an_id() {
    let f = Fixture::new();
    let api = "github.com/acme/api";
    let before = vec![pricing("acme/api", None), shop("acme/web", None, api)];
    f.ingest("v1", "github.com", before, None);
    let first = vec![pricing("acme/api", Some("1"))];
    f.ingest("v2", "github.com", first, Some("v1"));

    // A fork with the same commit takes the name.
    let fork = vec![pricing("acme/api", Some("2"))];
    f.ingest("v3", "github.com", fork.clone(), Some("v2"));
    f.ingest("v4", "github.com", fork, Some("v1"));
    let rows = |view: &str| {
        let view = scoped_view(&f.store, view, &everyone()).unwrap();
        let mut rows: Vec<Value> = view["targets"].as_array().unwrap().clone();
        rows.sort_by_key(|t| t["repo"].to_string());
        rows
    };
    // In both views the caller still pins the repo it was built with, not the fork.
    for view in ["v3", "v4"] {
        let rows = rows(view);
        assert_eq!(rows.len(), 3, "{view}");
        let [fork, web, old] = &rows[..] else {
            unreachable!()
        };
        assert_eq!(fork["repo"], api);
        assert_eq!(web["repo"], "github.com/acme/web");
        let pinned: Vec<&String> = web["pins"].as_object().unwrap().keys().collect();
        assert_eq!(json!(pinned), json!([old["repo"]]), "{view}");
        // Its facts use the same key as its row.
        let files = old["files"].as_object().unwrap();
        let prefix = format!("file:{}//", old["repo"].as_str().unwrap());
        assert!(files.keys().all(|f| f.starts_with(&prefix)), "{old}");
    }

    // An update of the first repo replaces its old row, under whatever name it has now.
    let renamed = vec![pricing("acme/prices", Some("1"))];
    f.ingest("v5", "github.com", renamed, Some("v1"));
    assert_eq!(rows("v5").len(), 2);
    assert!(rows("v5")[1]["pins"]
        .get("github.com/acme/prices")
        .is_some());
}

#[test]
fn a_repo_that_already_has_an_id_does_not_become_the_one_whose_name_it_takes() {
    let f = Fixture::new();
    let before = vec![
        pricing("acme/api", None),
        pricing("acme/fork", Some("2")),
        shop("acme/web", None, "github.com/acme/api"),
    ];
    f.ingest("v1", "github.com", before, None);
    let renamed = vec![pricing("acme/api", Some("2"))];
    f.ingest("v2", "github.com", renamed, Some("v1"));
    let v2 = scoped_view(&f.store, "v2", &everyone()).unwrap();
    assert_eq!(v2["targets"].as_array().unwrap().len(), 3);
}

#[test]
fn two_ids_for_one_repo_at_once_are_refused() {
    let f = Fixture::new();
    f.ingest("v1", "github.com", vec![pricing("acme/api", None)], None);
    let with_id =
        |view: &str, id: &str| f.write(view, "github.com", vec![pricing("acme/api", Some(id))]);
    for (id, ok) in [("1", true), ("2", false)] {
        let f2 = Fixture::new();
        f2.ingest("v1", "github.com", vec![pricing("acme/api", None)], None);
        let racing = IngestedMidRequest {
            inner: &f2.store,
            next: with_id("v2", "1"),
            once: Once::new(),
        };
        let out = ingest(&racing, &with_id("v3", id), None);
        assert_eq!(out.is_ok(), ok, "{out:?}");
        assert_eq!(f2.store.view("v3").is_ok(), ok);
    }
}

#[test]
fn a_target_left_out_when_a_repo_gains_an_id_is_reported() {
    let f = Fixture::new();
    let mut other = pricing("acme/api", None);
    other["target"] = json!("other");
    let before = vec![pricing("acme/api", None), other];
    f.ingest("v1", "github.com", before, None);
    let after = vec![pricing("acme/api", Some("1"))];
    let out = f.ingest("v2", "github.com", after, Some("v1"));
    assert_eq!(out["unindexed"], json!(["github.com/acme/api:other"]));
}

#[test]
fn a_repo_with_an_id_must_keep_giving_it() {
    let f = Fixture::new();
    f.ingest(
        "v1",
        "github.com",
        vec![pricing("acme/api", Some("1"))],
        None,
    );
    let path = f.write("v2", "github.com", vec![pricing("acme/api", None)]);
    let err = ingest(&f.store, &path, None).unwrap_err().to_string();
    assert!(
        err.contains("github.com/acme/api") && err.contains("host_repo_id"),
        "{err}"
    );
    assert!(f.store.view("v2").is_err());
}

#[test]
fn an_old_manifest_does_not_take_a_name_back() {
    let f = Fixture::new();
    let scope = grant(&["github.com/acme/tools"]);
    // Repo 1 was `acme/tools`. It is `acme/secret` now, and repo 2 has the name.
    let private = |name: &str| shop(name, Some("1"), "github.com/x/y");
    f.ingest("old", "github.com", vec![private("acme/tools")], None);
    let now = vec![private("acme/secret"), pricing("acme/tools", Some("2"))];
    f.ingest("now", "github.com", now, None);
    let before = scoped_view(&f.store, "now", &scope).unwrap();

    let path = f.write("again", "github.com", vec![private("acme/tools")]);
    let err = ingest(&f.store, &path, None).unwrap_err().to_string();
    assert!(err.contains("github.com/acme/tools"), "{err}");
    // The name of the repo that has it stays out of the message.
    assert!(!err.contains("secret"), "{err}");
    assert_eq!(scoped_view(&f.store, "now", &scope).unwrap(), before);

    // Its facts can still be ingested under the name it has now.
    f.ingest("again", "github.com", vec![private("acme/secret")], None);
    assert_eq!(scoped_view(&f.store, "now", &scope).unwrap(), before);
}

#[test]
fn a_pin_means_the_same_repo_whenever_that_repo_is_ingested() {
    let f = Fixture::new();
    f.ingest(
        "web",
        "gitlab.com",
        vec![shop("acme/web", None, "github.com/acme/api")],
        None,
    );
    let view = scoped_view(&f.store, "web", &everyone()).unwrap();
    assert!(view["targets"][0]["pins"]["github.com/acme/api"].is_string());

    f.ingest(
        "all",
        "github.com",
        vec![pricing("acme/api", Some("1"))],
        Some("web"),
    );
    let d = diff(
        &f.store,
        "all",
        "all",
        "github.com/acme/api",
        6,
        500,
        &everyone(),
    )
    .unwrap();
    assert_eq!(d["coverage"], "indexed_scope", "{d}");

    // The same path on another host is not what was pinned.
    f.ingest(
        "wrong",
        "gitlab.com",
        vec![pricing("acme/api", None)],
        Some("web"),
    );
    let node = "repo:gitlab.com/acme/api";
    let used = ask(&f.store, "wrong", Operation::Reverse, node, &everyone()).unwrap();
    assert_eq!(used["coverage"], "partial", "{used}");
}

#[test]
fn a_replaced_pin_names_its_repo_by_host_too() {
    let f = Fixture::new();
    let sha = pricing("x/y", None)["commit"].as_str().unwrap().to_string();
    let mut web = shop("acme/web", None, "github.com/upstream/api");
    web["pins"] = json!({
        "github.com/upstream/api": format!("replace:github.com/acme/fork@{sha}"),
        "github.com/acme/local": "replace:../local",
    });
    f.ingest(
        "v",
        "github.com",
        vec![pricing("acme/fork", None), web],
        None,
    );
    let node = "repo:github.com/acme/fork";
    let used = ask(&f.store, "v", Operation::Reverse, node, &everyone()).unwrap();
    assert_eq!(used["coverage"], "indexed_scope", "{used}");
    let view = scoped_view(&f.store, "v", &everyone()).unwrap();
    let web = view["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["repo"] == "github.com/acme/web")
        .unwrap();
    assert_eq!(
        web["pins"],
        json!({
            "github.com/upstream/api": format!("replace:github.com/acme/fork@{sha}"),
            "github.com/acme/local": "replace:../local",
        })
    );
}

#[test]
fn unclear_manifests_are_refused() {
    let f = Fixture::new();
    let good = || pricing("acme/api", Some("1"));
    let with = |field: &str, value: Value| {
        let mut t = good();
        t[field] = value;
        t
    };
    let other_target = |name: &str, id: Option<&str>| {
        let mut t = pricing(name, id);
        t["target"] = json!("other");
        t
    };
    let sha = good()["commit"].clone();
    for (host, targets, why) in [
        ("github", vec![good()], "full host name"),
        ("git hub.com", vec![good()], "full host name"),
        ("-.com", vec![good()], "full host name"),
        (
            "github.com",
            vec![with("repo", json!("acme//api"))],
            "component",
        ),
        (
            "github.com",
            vec![with("repo", json!("../api"))],
            "component",
        ),
        (
            "github.com",
            vec![with("repo", json!("@supply"))],
            "reserved",
        ),
        (
            "github.com",
            vec![with("host_repo_id", json!(12))],
            "host_repo_id",
        ),
        (
            "github.com",
            vec![with("host_repo_id", json!(" "))],
            "host_repo_id",
        ),
        (
            "github.com",
            vec![with("pins", json!({"acme/web": sha}))],
            "must start with its host",
        ),
        (
            "github.com",
            vec![with(
                "pins",
                json!({"github.com/a/b": "1".repeat(40), "GitHub.com/a/b": "2".repeat(40)}),
            )],
            "pinned twice",
        ),
        (
            "github.com",
            vec![good(), other_target("acme/api", Some("2"))],
            "disagree",
        ),
        (
            "github.com",
            vec![good(), other_target("acme/renamed", Some("1"))],
            "disagree",
        ),
    ] {
        let path = f.write("bad", host, targets);
        let err = ingest(&f.store, &path, None).unwrap_err().to_string();
        assert!(err.contains(why), "expected {why:?}, got {err}");
    }
    for (field, value, why) in [
        ("version", json!(3), "unsupported manifest version"),
        ("version", json!("2"), "unsupported manifest version"),
        ("version", json!(1), "`host`"),
        ("host", json!(7), "`host`"),
    ] {
        let path = f.write("bad", "github.com", vec![good()]);
        let mut doc = read_json(&path);
        doc[field] = value;
        fs::write(&path, doc.to_string()).unwrap();
        let err = ingest(&f.store, &path, None).unwrap_err().to_string();
        assert!(err.contains(why), "expected {why:?}, got {err}");
    }
    assert!(f.store.list_views().unwrap().is_empty());
    assert_eq!(
        f.store.repos().unwrap().key("github.com/acme/api"),
        "github.com/acme/api"
    );
}

#[test]
fn names_read_and_print_one_way() {
    for (given, printed) in [
        ("demo/shop", "demo/shop"),
        ("local/demo/shop", "demo/shop"),
        ("local/example.org/pricing", "local/example.org/pricing"),
        ("GitHub.com/Acme/Api", "github.com/Acme/Api"),
        ("git.corp:8443/a/b/c/d", "git.corp:8443/a/b/c/d"),
        ("gitlab.com/group", "gitlab.com/group"),
    ] {
        let name = RepoName::parse(given).unwrap();
        assert_eq!(name.to_string(), printed);
        assert_eq!(RepoName::parse(printed).unwrap(), name);
    }
    for bad in [
        "",
        "shop",
        "/demo/shop",
        "demo//shop",
        "demo/../shop",
        "github.com/",
    ] {
        assert!(RepoName::parse(bad).is_err(), "{bad:?} was accepted");
    }
}

#[test]
fn a_file_id_splits_at_exactly_one_double_slash() {
    assert_eq!(
        split_file_id("file:acme/api//src/a%20b.ts"),
        Some(("acme/api".to_string(), "src/a b.ts".to_string()))
    );
    for bad in [
        "file:acme/api/src/a.ts",
        "file:acme//api//a.ts",
        "file:acme/api///a.ts",
        "file:acme/api//",
        "file://a.ts",
        "file:acme/api//../b.ts",
        "file:acme/api//%2E%2E/b.ts",
        "file:acme/api//a%2F%2Fb.ts",
        "file:acme/api//a%252F%252Fb.ts",
        "file:acme/api%2F%2Fa.ts",
        "repo:acme/api//a.ts",
    ] {
        assert_eq!(split_file_id(bad), None, "{bad} was accepted");
    }
}

#[test]
fn the_schemas_agree_on_file_ids() {
    let schemas = Path::new(env!("CARGO_MANIFEST_DIR")).join("schema");
    let mut patterns = 0;
    for name in ["node.schema.json", "edge.schema.json"] {
        let text = fs::read_to_string(schemas.join(name)).unwrap();
        for line in text.lines().filter(|l| l.contains("^file:")) {
            let quoted: Value = serde_json::from_str(&format!("{{{line}}}")).unwrap();
            let re = regex::Regex::new(quoted["pattern"].as_str().unwrap()).unwrap();
            assert!(re.is_match("file:github.com/acme/api//src/a%20b.ts"));
            for bad in [
                "file:a/b/c.ts",
                "file:a//b//c.ts",
                "file:a///b.ts",
                "file:a//",
            ] {
                assert!(!re.is_match(bad), "{name} accepts {bad}");
            }
            patterns += 1;
        }
    }
    assert_eq!(patterns, 4);
}

#[test]
fn a_path_that_fits_two_repos_is_reported_not_guessed() {
    let f = Fixture::new();
    let nested = f.dir.path().join("pricing-next/client");
    fs::create_dir(&nested).unwrap();
    // `acme/api` + `client/index.ts` and `acme/api/client` + `index.ts` read the same.
    let sha = "3".repeat(64);
    let row = |repo: &str, file: &str, batch: &str| {
        json!({
            "repo": repo, "target": "ts", "status": "indexed", "commit": "a".repeat(40),
            "batch": batch, "gaps": [], "files": {format!("file:{repo}//{file}"): sha},
        })
    };
    let manifest = json!({"view": "v", "targets": [
        row("acme/api", "client/index.ts", "b1"),
        row("acme/api/client", "index.ts", "b2"),
    ]});
    let batches = ["b1", "b2"].map(|b| (b.to_string(), Default::default()));
    f.store.publish("v", &manifest, &batches.into()).unwrap();

    let codes = |focus: &str| -> Vec<String> {
        let answer = context(&f.store, "v", focus, &everyone());
        assert_eq!(answer["coverage"], "partial");
        let gaps = answer["gaps"].as_array().unwrap().clone();
        gaps.iter()
            .map(|g| g["code"].as_str().unwrap().to_string())
            .collect()
    };
    assert!(codes("acme/api/client/index.ts#quote").contains(&"AMBIGUOUS_FOCUS".to_string()));
    let exact = codes("acme/api//client/index.ts#quote");
    assert!(!exact.contains(&"AMBIGUOUS_FOCUS".to_string()), "{exact:?}");
}

#[test]
fn answers_never_print_a_key_for_a_repo_that_has_a_name() {
    let store = SQLiteStore::open_memory().unwrap();
    let mut seen = Vec::new();
    seen.push(ingest(&store, &examples().join("demo.json"), None).unwrap());
    seen.push(ingest(&store, &examples().join("head.json"), Some("demo")).unwrap());
    let all = everyone();
    let plan = WaveOptions {
        view: "demo",
        target_symbol: QUOTE,
        intent: "rename",
        max_lines_per_pr: 100,
        design_doc_threshold: 5,
    };
    seen.push(wave(&store, &plan, &all).unwrap());
    let service = "service:demo/store/shop";
    seen.push(bisect(&store, "demo", "head", service, None, 6, &all).unwrap());
    seen.push(diff(&store, "demo", "head", "demo/pricing", 6, 500, &all).unwrap());
    let mut text = seen.iter().map(Value::to_string).collect::<String>();
    text += &everything(&store, "demo", "demo/pricing", &all);
    assert!(text.contains("repo:demo/pricing"));
    assert!(!text.contains("rk_"), "{text}");
}

#[test]
fn a_manifest_answers_the_same_with_and_without_a_database() {
    let f = Fixture::new();
    let targets = vec![
        pricing("acme/api", Some("1")),
        shop("acme/deep/er/web", None, "github.com/acme/api"),
    ];
    let path = f.write("v", "github.com", targets);
    ingest(&f.store, &path, None).unwrap();
    let files = ArtifactStore::open(&path).unwrap();
    for scope in [everyone(), grant(&["github.com/acme/api"])] {
        let mut decoded = BTreeSet::new();
        for node in ["repo:github.com/acme/api", QUOTE] {
            for op in [Operation::Reverse, Operation::Blast] {
                let a = ask(&f.store, "v", op, node, &scope).unwrap();
                let mut b = ask(&files, "v", op, node, &scope).unwrap();
                let execution = b.as_object_mut().unwrap().remove("execution").unwrap();
                decoded.insert(execution["decoded_targets"].to_string());
                assert_eq!(a, b);
            }
        }
        // Not even the key of a hidden repo, because it can be worked out from a guessed name.
        let web = files.repos().unwrap().key("github.com/acme/deep/er/web");
        let named = |s: &String| s.contains("acme/deep/er/web") || s.contains(&web);
        assert_eq!(
            decoded.iter().any(named),
            scope.is_unrestricted(),
            "{decoded:?}"
        );
    }
}

#[test]
fn one_manifest_can_hold_repos_of_several_hosts() {
    let world = Fixture::new();
    let commit = "1111111111111111111111111111111111111111";
    let pins = json!({"github.com/acme/api": commit});
    let api = example("demo.json", 0, "acme/api", None, json!({}));
    let mut web = example("demo.json", 1, "team/web", None, pins);
    web["host"] = json!("gitlab.com");
    world.ingest("both", "github.com", vec![api.clone(), web.clone()], None);
    let view = scoped_view(&world.store, "both", &AuthorizedScope::unrestricted_local()).unwrap();
    let rows = view["targets"].as_array().unwrap().iter();
    let mut names: Vec<&str> = rows.clone().map(|r| r["repo"].as_str().unwrap()).collect();
    names.sort_unstable();
    assert_eq!(names, ["github.com/acme/api", "gitlab.com/team/web"]);
    assert!(rows.clone().all(|r| r.get("host").is_none()));

    web["host"] = json!(1);
    let bad = world.write("bad", "github.com", vec![api, web]);
    assert!(ingest(&world.store, &bad, None).is_err());

    // Version 1 has local repos only.
    let commit = "1".repeat(40);
    let target = json!({"repo": "a/b", "host": "github.com", "commit": commit, "target": "t"});
    let old = json!({"version": 1, "view": "old", "targets": [target]});
    std::fs::write(&bad, old.to_string()).unwrap();
    let error = ingest(&world.store, &bad, None).unwrap_err().to_string();
    assert!(error.contains("version 2"), "{error}");
}

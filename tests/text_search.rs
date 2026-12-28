//! Search the text of loaded repositories.

use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use linchpin::api::{create_router, AppState};
use linchpin::auth::AuthorizedScope;
use linchpin::ingestion::ingest;
use linchpin::mcp::run_mcp_io;
use linchpin::search::{search, SearchMode, SearchRequest};
use linchpin::store::{SQLiteStore, Store};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

const OLD: &str = "1111111111111111111111111111111111111111";
const NEW: &str = "2222222222222222222222222222222222222222";

struct World {
    dir: TempDir,
    store: SQLiteStore,
}

impl World {
    /// View `v` has `acme/api` and `acme/web` at NEW, and view `old` has `acme/api` at OLD.
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = SQLiteStore::open(dir.path().join("db").to_str().unwrap()).unwrap();
        let world = Self { dir, store };
        world.view("v", &["acme/api", "acme/web"], NEW);
        world.view("old", &["acme/api"], OLD);
        world
    }

    fn view(&self, name: &str, repos: &[&str], commit: &str) {
        let target = |repo: &&str| json!({"repo": repo, "commit": commit, "target": "t"});
        let targets: Vec<Value> = repos.iter().map(target).collect();
        let doc =
            json!({"version": 2, "host": "git.example.com", "view": name, "targets": targets});
        let path = self.dir.path().join(format!("{name}.json"));
        fs::write(&path, doc.to_string()).unwrap();
        ingest(&self.store, &path, None).unwrap();
    }

    fn put(&self, repo: &str, commit: &str, files: &[(&str, &str)]) {
        let dir = TempDir::new().unwrap();
        for (name, text) in files {
            let path = dir.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        self.put_dir(repo, commit, dir.path());
    }

    fn put_dir(&self, repo: &str, commit: &str, dir: &Path) {
        let repo = format!("git.example.com/{repo}");
        let key = self.store.repos().unwrap().key(&repo);
        self.store.put_text(&key, commit, dir).unwrap();
    }

    fn find(&self, request: &SearchRequest<'_>) -> Value {
        search(&self.store, request, &AuthorizedScope::unrestricted_local()).unwrap()
    }
}

fn text(text: &str) -> SearchRequest<'_> {
    SearchRequest {
        view: "v",
        text,
        mode: SearchMode::Text,
        repo: None,
        path: None,
        limit: 20,
    }
}

fn places(answer: &Value) -> Vec<String> {
    let results = answer["results"].as_array().unwrap().iter();
    results
        .map(|r| {
            let repo = r["repo"].as_str().unwrap().rsplit('/').next().unwrap();
            format!(
                "{repo} {} {}:{}",
                r["file"].as_str().unwrap(),
                r["line"],
                r["column"]
            )
        })
        .collect()
}

#[test]
fn it_finds_text_in_every_repository_at_the_commit_of_the_view() {
    let world = World::new();
    world.put("acme/api", OLD, &[("a.sql", "select old_name")]);
    world.put(
        "acme/api",
        NEW,
        &[("a.sql", "\nselect new_name"), ("b/c.yaml", "New_name: 1")],
    );
    world.put("acme/web", NEW, &[("x.ts", "// new_name")]);

    let answer = world.find(&text("new_name"));
    assert_eq!(
        places(&answer),
        ["api a.sql 2:8", "api b/c.yaml 1:1", "web x.ts 1:4"]
    );
    assert_eq!(answer["results"][0]["text"], "select new_name");
    assert_eq!(answer["results"][0]["commit"], NEW);
    assert_eq!(answer["results"][0]["repo"], "git.example.com/acme/api");
    assert_eq!(answer["gaps"], json!([]));
    assert_eq!(answer["coverage"], "discovery_only");

    assert_eq!(places(&world.find(&text("old_name"))), [""; 0]);
    let old = SearchRequest {
        view: "old",
        ..text("name")
    };
    assert_eq!(places(&world.find(&old)), ["api a.sql 1:12"]);
    let web = SearchRequest {
        repo: Some("git.example.com/acme/web"),
        ..text("new_name")
    };
    assert_eq!(places(&world.find(&web)), ["web x.ts 1:4"]);
    let yaml = SearchRequest {
        path: Some(".yaml"),
        ..text("new_name")
    };
    assert_eq!(places(&world.find(&yaml)), ["api b/c.yaml 1:1"]);
    let regex = SearchRequest {
        mode: SearchMode::Regex,
        ..text(r"^\w+ new")
    };
    assert_eq!(places(&world.find(&regex)), ["api a.sql 2:1"]);
}

#[test]
fn it_says_when_there_are_more_results() {
    let world = World::new();
    world.put("acme/api", NEW, &[("a", "x\nx\nx")]);
    world.put("acme/web", NEW, &[("b", "x")]);
    for (limit, found, more) in [(3, 3, true), (4, 4, false), (5, 4, false)] {
        let answer = world.find(&SearchRequest { limit, ..text("x") });
        assert_eq!(places(&answer).len(), found);
        assert_eq!(answer["truncated"], more);
        let coverage = if more { "partial" } else { "discovery_only" };
        assert_eq!(answer["coverage"], coverage);
    }
}

#[test]
fn it_says_which_text_it_does_not_have() {
    let world = World::new();
    let large = "x".repeat((10 << 20) + 1);
    world.put("acme/api", NEW, &[("a", "x"), ("large", &large)]);
    let answer = world.find(&text("x"));
    assert_eq!(places(&answer), ["api a 1:1"]);
    assert_eq!(answer["coverage"], "partial");
    let gap = |repo: &str, detail: &str| {
        let target = format!("git.example.com/acme/{repo}");
        json!({"code": "INCOMPLETE_TEXT", "target": target, "detail": detail})
    };
    let expected = json!([
        gap("api", "files too large to search (over 10 MiB): 1"),
        gap("web", "the text of this repository was not loaded"),
    ]);
    assert_eq!(answer["gaps"], expected);
    let unknown = SearchRequest {
        repo: Some("git.example.com/acme/nothing"),
        ..text("x")
    };
    let answer = world.find(&unknown);
    assert_eq!(answer["gaps"][0]["code"], "UNINDEXED");
    assert_eq!(answer["coverage"], "partial");
}

#[test]
fn a_restricted_caller_learns_nothing_about_other_repositories() {
    let world = World::new();
    world.put("acme/api", NEW, &[("a", "x")]);
    let scope = AuthorizedScope::from_repos(BTreeSet::from(["git.example.com/acme/api".into()]));
    let ask = |request: &SearchRequest<'_>| search(&world.store, request, &scope).unwrap();
    let one = SearchRequest {
        limit: 1,
        ..text("x")
    };
    let secret = SearchRequest {
        repo: Some("git.example.com/acme/web"),
        ..text("x")
    };
    let nothing = SearchRequest {
        repo: Some("git.example.com/acme/nope"),
        ..text("x")
    };

    // Whether the other repository has text, and what is in it, makes no difference.
    let before = [ask(&one), ask(&secret)];
    assert_eq!(places(&before[0]), ["api a 1:1"]);
    assert_eq!(before[0]["gaps"], json!([]));
    assert_eq!(before[0]["truncated"], false);
    assert_eq!(before[0]["scope_restricted"], true);
    world.put("acme/web", NEW, &[("b", "x")]);
    assert_eq!([ask(&one), ask(&secret)], before);
    // A repository that the caller may not see looks like one that isn't there.
    let hidden = ask(&secret).to_string();
    assert_eq!(
        hidden.replace("acme/web", "acme/nope"),
        ask(&nothing).to_string()
    );
}

#[test]
fn text_is_kept_once_and_survives_a_restart() {
    let world = World::new();
    world.put("acme/api", NEW, &[("a", "x")]);
    world.put("acme/web", NEW, &[("a", "x")]);
    // A commit never changes, so later text for it is ignored.
    world.put("acme/web", NEW, &[("a", "y")]);
    let folder = world.dir.path().join("db.blobs/sha256");
    let pieces = || -> Vec<_> {
        let files = fs::read_dir(&folder).unwrap().map(|f| f.unwrap().path());
        files.filter(|f| f.extension().unwrap() == "text").collect()
    };
    assert_eq!(pieces().len(), 1);
    let again = SQLiteStore::open(world.dir.path().join("db").to_str().unwrap()).unwrap();
    let scope = AuthorizedScope::unrestricted_local();
    let answer = search(&again, &text("x"), &scope).unwrap();
    assert_eq!(places(&answer), ["api a 1:1", "web a 1:1"]);

    fs::write(&pieces()[0], "damaged").unwrap();
    let error = search(&again, &text("x"), &scope).unwrap_err().to_string();
    assert!(error.contains("damaged"), "{error}");
    fs::remove_file(&pieces()[0]).unwrap();
    assert!(search(&again, &text("x"), &scope).is_err());
}

#[test]
fn a_bad_search_is_refused() {
    let world = World::new();
    let scope = AuthorizedScope::unrestricted_local();
    for request in [
        text(" "),
        text("a\nb"),
        SearchRequest {
            limit: 0,
            ..text("x")
        },
        SearchRequest {
            limit: 201,
            ..text("x")
        },
        SearchRequest {
            mode: SearchMode::Regex,
            ..text("(")
        },
        SearchRequest {
            mode: SearchMode::Definitions,
            path: Some("a"),
            ..text("x")
        },
        SearchRequest {
            view: "none",
            ..text("x")
        },
    ] {
        assert!(search(&world.store, &request, &scope).is_err());
    }
}

#[tokio::test]
async fn every_interface_gives_the_same_answer() {
    let world = World::new();
    world.put("acme/api", NEW, &[("a", "x"), ("b", "x")]);
    world.put("acme/web", NEW, &[]);
    let expected = world.find(&SearchRequest {
        path: Some("b"),
        ..text("x")
    });
    assert_eq!(places(&expected), ["api b 1:1"]);

    let out = Command::new(env!("CARGO_BIN_EXE_linchpin"))
        .env("LINCHPIN_DB", world.dir.path().join("db"))
        .args([
            "search", "x", "--view", "v", "--mode", "text", "--path", "b",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(answer, expected);

    let args = json!({"view": "v", "text": "x", "mode": "text", "path": "b"});
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "search", "arguments": args}});
    let mut out = Vec::new();
    let scope = AuthorizedScope::unrestricted_local();
    let input = format!("{call}\n");
    run_mcp_io(input.as_bytes(), &mut out, &world.store, &scope, None)
        .await
        .unwrap();
    let reply: Value = serde_json::from_slice(&out).unwrap();
    let answer = reply["result"]["content"][0]["text"].as_str().unwrap();
    assert_eq!(serde_json::from_str::<Value>(answer).unwrap(), expected);

    let app = create_router(AppState::local(Arc::new(world.store)));
    let request = Request::post("/v1/search")
        .header("content-type", "application/json")
        .body(Body::from(args.to_string()))
        .unwrap();
    let reply = app.oneshot(request).await.unwrap();
    let body = reply.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
}

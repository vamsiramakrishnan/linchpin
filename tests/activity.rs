//! Changes, pull requests, issues and builds, read from a stand-in for GitHub.

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::{Json, Router};
use http_body_util::BodyExt;
use linchpin::activity::{run_activity, ActivityRequest, GitHub};
use linchpin::api::{create_router, AppState};
use linchpin::auth::AuthorizedScope;
use linchpin::ingestion::ingest;
use linchpin::mcp::run_mcp_io;
use linchpin::store::SQLiteStore;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tower::ServiceExt;

const COMMIT: &str = "1111111111111111111111111111111111111111";
const REPO: &str = "github.com/acme/api";

#[derive(Clone, Default)]
struct Site {
    /// Replies by path. Any other path is not found.
    replies: Arc<Mutex<BTreeMap<String, (u16, Value)>>>,
    /// Each request: its path and query, and its token.
    seen: Arc<Mutex<Vec<(String, String)>>>,
}

async fn answer(State(site): State<Site>, request: Request) -> (StatusCode, Json<Value>) {
    let token = request.headers().get("authorization");
    let token = token.map(|t| t.to_str().unwrap().to_string());
    let url = request.uri().to_string();
    site.seen
        .lock()
        .unwrap()
        .push((url, token.unwrap_or_default()));
    let replies = site.replies.lock().unwrap();
    let (status, body) = match replies.get(request.uri().path()) {
        Some((status, body)) => (*status, body.clone()),
        None => (404, json!({"message": "Not Found"})),
    };
    (StatusCode::from_u16(status).unwrap(), Json(body))
}

struct World {
    dir: TempDir,
    store: SQLiteStore,
    site: Site,
    address: String,
}

fn commit(sha: &str, message: &str) -> Value {
    json!({"sha": sha, "commit": {"message": message, "committer": {"date": "2026-01-02T03:04:05Z"}}})
}

fn pull(repo: &str, number: u64, body: &str) -> Value {
    json!({
        "number": number, "title": format!("Pull {number}"), "state": "closed", "body": body,
        "merged_at": "2026-01-02T00:00:00Z", "html_url": format!("https://example.org/{number}"),
        "base": {"repo": {"full_name": repo}},
    })
}

fn issue(repo: &str, number: u64) -> Value {
    json!({
        "number": number, "title": format!("Issue {number}"), "state": "closed", "body": "It broke",
        "html_url": "https://example.org/i", "updated_at": "2026-01-01T00:00:00Z",
        "repository_url": format!("https://api.github.com/repos/{repo}"),
    })
}

fn run(name: &str, status: &str, conclusion: Option<&str>) -> Value {
    json!({"name": name, "status": status, "conclusion": conclusion, "html_url": "u", "completed_at": "t"})
}

impl World {
    /// View `v` has `acme/api` and `acme/secret`. GitHub knows two changes of `acme/api`.
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = SQLiteStore::open(dir.path().join("db").to_str().unwrap()).unwrap();
        let target = |repo: &str| json!({"repo": repo, "commit": COMMIT, "target": "t"});
        let mut elsewhere = target("team/web");
        elsewhere["host"] = json!("gitlab.com");
        let targets = [target("acme/api"), target("acme/secret"), elsewhere];
        let doc = json!({"version": 2, "host": "github.com", "view": "v", "targets": targets});
        let manifest = dir.path().join("m.json");
        fs::write(&manifest, doc.to_string()).unwrap();
        ingest(&store, &manifest, None).unwrap();

        let site = Site::default();
        let app = Router::new().fallback(answer).with_state(site.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let world = Self {
            dir,
            store,
            site,
            address,
        };
        world.reply(
            "commits",
            json!([
                commit("c2", "Round up\n\nmore"),
                commit("c1", "Start, fixes #5")
            ]),
        );
        world.reply(
            "commits/c2/pulls",
            json!([pull("Acme/API", 7, "Closes #3 and #4")]),
        );
        world.reply("commits/c1/pulls", json!([]));
        world.reply("issues/3", issue("acme/api", 3));
        world.reply("issues/5", issue("acme/api", 5));
        world.reply(
            &format!("commits/{COMMIT}/check-runs"),
            json!({"total_count": 0, "check_runs": []}),
        );
        world.reply(
            &format!("commits/{COMMIT}/status"),
            json!({"total_count": 0, "statuses": []}),
        );
        world
    }

    fn reply_with(&self, status: u16, path: &str, body: Value) {
        let path = match path {
            "search/issues" => format!("/{path}"),
            _ => format!("/repos/acme/api/{path}"),
        };
        self.site
            .replies
            .lock()
            .unwrap()
            .insert(path, (status, body));
    }

    fn reply(&self, path: &str, body: Value) {
        self.reply_with(200, path, body);
    }

    fn github(&self) -> GitHub {
        GitHub::new(&self.address, Some("t0ken".to_string())).unwrap()
    }

    async fn ask(&self, request: ActivityRequest<'_>) -> Value {
        let scope = AuthorizedScope::unrestricted_local();
        run_activity(&self.store, &self.github(), &request, &scope)
            .await
            .unwrap()
    }

    fn seen(&self) -> Vec<(String, String)> {
        std::mem::take(&mut *self.site.seen.lock().unwrap())
    }
}

const ALL: ActivityRequest<'static> = ActivityRequest {
    view: "v",
    repo: REPO,
    file: None,
    about: None,
    limit: 10,
};

fn numbers(rows: &Value) -> Vec<u64> {
    let rows = rows.as_array().unwrap().iter();
    rows.map(|r| r["number"].as_u64().unwrap()).collect()
}

fn problems(answer: &Value) -> Vec<&str> {
    let gaps = answer["gaps"].as_array().unwrap().iter();
    let details: Vec<&str> = gaps
        .map(|g| {
            assert_eq!(g["code"], "UNREAD_ACTIVITY");
            g["detail"].as_str().unwrap()
        })
        .collect();
    let coverage = if details.is_empty() && answer["truncated"] == false {
        "discovery_only"
    } else {
        "partial"
    };
    assert_eq!(answer["coverage"], coverage);
    details
}

#[tokio::test]
async fn it_leads_from_a_file_to_its_pull_requests_and_issues() {
    let world = World::new().await;
    world.reply("issues/4", issue("acme/api", 4));
    let answer = world
        .ask(ActivityRequest {
            file: Some("src/a b.go"),
            ..ALL
        })
        .await;
    assert_eq!(problems(&answer), [""; 0]);
    let first = json!({"commit": "c2", "date": "2026-01-02T03:04:05Z", "title": "Round up", "pull_requests": [7]});
    assert_eq!(answer["changes"][0], first);
    assert_eq!(answer["changes"][1]["pull_requests"], json!([]));
    assert_eq!(numbers(&answer["pull_requests"]), [7]);
    assert_eq!(answer["pull_requests"][0]["state"], "merged");
    // GitHub closes only the issue right after the word, not the next one.
    assert_eq!(answer["pull_requests"][0]["closes"], json!([3]));
    assert_eq!(numbers(&answer["issues"]), [3, 5]);
    assert_eq!(answer["issues"][0]["description"], "It broke");
    assert_eq!(answer["commit"], COMMIT);

    let seen = world.seen();
    assert!(seen.iter().all(|(_, token)| token == "Bearer t0ken"));
    let query = format!("/repos/acme/api/commits?sha={COMMIT}&per_page=11&path=src%2Fa+b.go");
    assert_eq!(seen[0].0, query);
}

#[tokio::test]
async fn it_shows_builds_with_the_failed_ones_first() {
    let world = World::new().await;
    let runs = [
        run("a", "completed", Some("success")),
        run("b", "in_progress", None),
        run("c", "completed", Some("failure")),
        run("d", "completed", Some("skipped")),
    ];
    let runs = json!({"total_count": 4, "check_runs": runs});
    world.reply(&format!("commits/{COMMIT}/check-runs"), runs.clone());
    let status = json!({"context": "ci", "state": "error", "target_url": "u", "updated_at": "t"});
    world.reply(
        &format!("commits/{COMMIT}/status"),
        json!({"total_count": 1, "statuses": [status]}),
    );
    let builds = |answer: &Value| -> Vec<String> {
        let rows = answer["builds"].as_array().unwrap().iter();
        rows.map(|b| format!("{} {}", b["name"], b["result"]).replace('"', ""))
            .collect()
    };
    let answer = world.ask(ALL).await;
    assert_eq!(
        builds(&answer),
        [
            "b in_progress",
            "c failure",
            "ci error",
            "a success",
            "d skipped"
        ]
    );
    assert_eq!(answer["builds"][1]["finished_at"], "t");
    assert_eq!(problems(&answer), [""; 0]);

    let mut more = runs;
    more["total_count"] = json!(5);
    world.reply(&format!("commits/{COMMIT}/check-runs"), more);
    assert_eq!(
        problems(&world.ask(ALL).await),
        ["builds: only the first 4 were read"]
    );
}

#[tokio::test]
async fn it_never_shows_anything_from_another_repository() {
    let world = World::new().await;
    // A fork's commit, a closing word for another repository, and an issue that moved away.
    let body =
        "Fixes acme/secret#8, fixes acme/api#3, resolves https://github.com/acme/secret/issues/9";
    let pulls = json!([
        pull("acme/api", 7, body),
        pull("acme/secret", 66, "Closes #5")
    ]);
    world.reply("commits/c2/pulls", pulls);
    world.reply("issues/3", issue("acme/secret", 77));
    let found = json!({"items": [issue("acme/secret", 88), issue("acme/api", 6)]});
    world.reply("search/issues", found);
    let answer = world
        .ask(ActivityRequest {
            about: Some("x"),
            ..ALL
        })
        .await;
    assert_eq!(numbers(&answer["pull_requests"]), [7]);
    assert_eq!(answer["pull_requests"][0]["closes"], json!([3]));
    assert_eq!(numbers(&answer["issues"]), [5]);
    assert_eq!(numbers(&answer["open_issues"]), [6]);
    let why = "some belong to another repository, or this one was renamed";
    let expected = ["issues", "open issues", "pull requests"].map(|what| format!("{what}: {why}"));
    assert_eq!(problems(&answer), expected);
}

#[tokio::test]
async fn words_to_search_for_cannot_change_the_search() {
    let world = World::new().await;
    world.reply(
        "search/issues",
        json!({"items": [], "incomplete_results": false}),
    );
    let about = r#"a" repo:acme/secret \"b"#;
    let answer = world
        .ask(ActivityRequest {
            about: Some(about),
            ..ALL
        })
        .await;
    assert_eq!(problems(&answer), [""; 0]);
    let seen = world.seen();
    let search = &seen.iter().find(|s| s.0.starts_with("/search")).unwrap().0;
    let url = url::Url::parse(&format!("http://h{search}")).unwrap();
    let query: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(
        query["q"],
        r#""a repo:acme/secret b" repo:acme/api is:issue is:open"#
    );

    world.reply(
        "search/issues",
        json!({"items": [], "incomplete_results": true}),
    );
    let answer = world
        .ask(ActivityRequest {
            about: Some("x"),
            ..ALL
        })
        .await;
    assert_eq!(
        problems(&answer),
        ["open issues: GitHub stopped the search before it was done"]
    );
}

#[tokio::test]
async fn whatever_it_cannot_read_is_named() {
    let world = World::new().await;
    // Pull 7 closes issue 3, and nothing answers for 3 now.
    world
        .site
        .replies
        .lock()
        .unwrap()
        .remove("/repos/acme/api/issues/3");
    let status = format!("commits/{COMMIT}/status");
    for (code, why) in [
        (401, "builds: GitHub refused the token"),
        (
            403,
            "builds: GitHub refused: too many requests, or the token may not read this",
        ),
        (
            429,
            "builds: GitHub refused: too many requests, or the token may not read this",
        ),
        (500, "builds: GitHub answered 500 Internal Server Error"),
        (200, "builds: GitHub's answer has an unknown form"),
    ] {
        world.reply_with(code, &status, json!({"message": "x"}));
        let answer = world.ask(ALL).await;
        let missing = "issue 3: GitHub has nothing there, or the token may not read it";
        assert_eq!(problems(&answer), [why, missing]);
        assert_eq!(numbers(&answer["issues"]), [5]);
    }

    // A reply of 16 MiB is read, and one more byte is too many. The text has two quotes around it.
    for (length, why) in [
        (16 << 20, "builds: GitHub's answer has an unknown form"),
        ((16 << 20) + 1, "builds: GitHub's answer is too long"),
    ] {
        world.reply_with(200, &status, json!("x".repeat(length - 2)));
        assert_eq!(problems(&world.ask(ALL).await)[0], why);
    }

    let nobody = GitHub::new(&world.address, Some(" ".to_string())).unwrap();
    world.seen();
    let scope = AuthorizedScope::unrestricted_local();
    let answer = run_activity(&world.store, &nobody, &ALL, &scope)
        .await
        .unwrap();
    assert!(problems(&answer)[1].ends_with("or it is private. Set GITHUB_TOKEN"));
    assert!(world.seen().iter().all(|(_, token)| token.is_empty()));

    let away = GitHub::new("http://me:hunter2@127.0.0.1:1", None).unwrap();
    let answer = run_activity(&world.store, &away, &ALL, &scope)
        .await
        .unwrap();
    assert!(
        problems(&answer)[1].starts_with("changes: cannot reach GitHub"),
        "{answer}"
    );
    assert!(!answer.to_string().contains("hunter2"));

    // A misspelled file must not look like one that nobody ever changed.
    world.reply("commits", json!([]));
    let answer = world
        .ask(ActivityRequest {
            file: Some("nope"),
            ..ALL
        })
        .await;
    assert!(answer["gaps"].to_string().contains("Is it spelled right?"));
}

#[tokio::test]
async fn it_says_when_there_is_more() {
    let world = World::new().await;
    world.reply("issues/4", issue("acme/api", 4));
    let answer = world.ask(ActivityRequest { limit: 2, ..ALL }).await;
    assert_eq!(answer["truncated"], false);
    world.reply(
        "search/issues",
        json!({"items": [issue("acme/api", 1), issue("acme/api", 2)]}),
    );
    let answer = world.ask(ActivityRequest { limit: 1, ..ALL }).await;
    assert_eq!(
        (
            answer["changes"].as_array().unwrap().len(),
            &answer["truncated"]
        ),
        (1, &json!(true))
    );
    world.reply("commits", json!([]));
    let answer = world
        .ask(ActivityRequest {
            limit: 1,
            about: Some("x"),
            ..ALL
        })
        .await;
    assert_eq!(
        (numbers(&answer["open_issues"]), &answer["truncated"]),
        (vec![1], &json!(true))
    );
    let answer = world
        .ask(ActivityRequest {
            limit: 2,
            about: Some("x"),
            ..ALL
        })
        .await;
    assert_eq!(
        (numbers(&answer["open_issues"]), &answer["truncated"]),
        (vec![1, 2], &json!(false))
    );

    let long = format!("{}é", "x".repeat(1000));
    world.reply("commits", json!([commit("c2", "x")]));
    world.reply("commits/c2/pulls", json!([pull("acme/api", 7, &long)]));
    let answer = world.ask(ALL).await;
    let expected = format!("{}…", "x".repeat(1000));
    assert_eq!(answer["pull_requests"][0]["description"], expected);
}

#[tokio::test]
async fn a_repository_that_the_caller_may_not_see_is_never_asked_about() {
    let world = World::new().await;
    let scope = AuthorizedScope::from_repos(BTreeSet::from([REPO.to_string()]));
    let github = world.github();
    let ask = |repo| {
        let request = ActivityRequest { repo, ..ALL };
        let (store, github, scope) = (&world.store, &github, &scope);
        async move {
            run_activity(store, github, &request, scope)
                .await
                .unwrap()
                .to_string()
        }
    };
    let hidden = ask("github.com/acme/secret").await;
    let nothing = ask("github.com/acme/nope").await;
    assert_eq!(hidden.replace("acme/secret", "acme/nope"), nothing);
    assert!(hidden.contains("UNINDEXED"));
    let web = world
        .ask(ActivityRequest {
            repo: "gitlab.com/team/web",
            ..ALL
        })
        .await;
    assert_eq!(
        problems(&web),
        ["only repositories on github.com have this"]
    );
    assert_eq!(world.seen(), []);
}

#[tokio::test]
async fn a_bad_request_is_refused() {
    let world = World::new().await;
    let scope = AuthorizedScope::unrestricted_local();
    let long = "x".repeat(201);
    for request in [
        ActivityRequest { limit: 0, ..ALL },
        ActivityRequest { limit: 31, ..ALL },
        ActivityRequest {
            file: Some("../x"),
            ..ALL
        },
        ActivityRequest {
            about: Some(" "),
            ..ALL
        },
        ActivityRequest {
            about: Some(&long),
            ..ALL
        },
        ActivityRequest {
            view: "none",
            ..ALL
        },
    ] {
        assert!(
            run_activity(&world.store, &world.github(), &request, &scope)
                .await
                .is_err()
        );
    }
    let longest = ActivityRequest {
        about: Some(&long[1..]),
        ..ALL
    };
    world.ask(longest).await;
    assert!(GitHub::new("not an address", None).is_err());
    assert!(GitHub::new("mailto:a@b", None).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_command_reads_its_token_from_the_environment() {
    let world = World::new().await;
    world.reply("issues/4", issue("acme/api", 4));
    let command = |token: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_linchpin"));
        command
            .env("LINCHPIN_DB", world.dir.path().join("db"))
            .env("LINCHPIN_GITHUB_API", &world.address)
            .env_remove("GITHUB_TOKEN")
            .env_remove("GH_TOKEN")
            .env(token, token)
            .env("NO_PROXY", "127.0.0.1")
            .args(["activity", "--view", "v", "--repo", REPO]);
        command.output().unwrap()
    };
    for token in ["GITHUB_TOKEN", "GH_TOKEN"] {
        let out = command(token);
        assert!(out.status.success(), "{out:?}");
        let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(numbers(&answer["pull_requests"]), [7]);
        assert_eq!(world.seen()[0].1, format!("Bearer {token}"));
    }

    // An agent can ask too, and a repository elsewhere needs no network.
    let args = json!({"view": "v", "repo": "gitlab.com/team/web"});
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "activity", "arguments": args}});
    let mut out = Vec::new();
    let scope = AuthorizedScope::unrestricted_local();
    run_mcp_io(
        format!("{call}\n").as_bytes(),
        &mut out,
        &world.store,
        &scope,
        None,
    )
    .await
    .unwrap();
    let reply: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(reply["result"]["isError"], false);
    assert!(reply
        .to_string()
        .contains("only repositories on github.com"));

    let app = create_router(AppState::local(Arc::new(world.store)));
    let request = Request::post("/v1/activity")
        .header("content-type", "application/json")
        .body(Body::from(args.to_string()))
        .unwrap();
    let reply = app.oneshot(request).await.unwrap();
    assert_eq!(reply.status(), StatusCode::OK);
    let body = reply.into_body().collect().await.unwrap().to_bytes();
    let answer: Value = serde_json::from_slice(&body).unwrap();
    let why = "only repositories on github.com have this";
    assert_eq!(problems(&answer), [why]);
}

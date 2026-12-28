//! What happened around a piece of code: its latest changes, the pull requests they came from, the
//! issues those closed, and the build results of the loaded commit.
//!
//! All of it is read from GitHub when someone asks, because issues and builds change while commits
//! don't. Whatever can't be read is a gap, so an empty list always means that there is nothing.

use crate::auth::AuthorizedScope;
use crate::engine::scoped_commits;
use crate::model::{env_get, relative, Gap, LinchpinError, Result};
use crate::store::Store;
use regex::Regex;
use reqwest::header::{ACCEPT, USER_AGENT};
use reqwest::StatusCode;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio::time::Instant;
use url::Url;

const MAX_TIME: Duration = Duration::from_secs(10);
const MAX_REPLY_BYTES: usize = 16 << 20;
const MAX_DESCRIPTION: usize = 1000;
/// The most that GitHub puts in one reply.
const PAGE: usize = 100;

/// The words that make GitHub close an issue when a pull request is merged.
#[allow(clippy::expect_used)]
static CLOSES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?):?\s+(?:https://github\.com/([\w.-]+/[\w.-]+)/issues/|([\w.-]+/[\w.-]+)?#)(\d+)\b",
    )
    .expect("a valid pattern")
});

pub struct ActivityRequest<'a> {
    pub view: &'a str,
    pub repo: &'a str,
    /// Only changes to this file or folder.
    pub file: Option<&'a str>,
    /// Also find open issues that mention this.
    pub about: Option<&'a str>,
    /// How many changes and open issues to return at most.
    pub limit: usize,
}

/// Where to read, and as whom.
#[derive(Clone)]
pub struct GitHub {
    client: reqwest::Client,
    base: Url,
    token: Option<String>,
}

type Read<T> = std::result::Result<T, String>;

impl GitHub {
    pub fn new(base: &str, token: Option<String>) -> Result<Self> {
        let usage = |e: String| LinchpinError::Usage(format!("LINCHPIN_GITHUB_API: {e}"));
        let base = Url::parse(base).map_err(|e| usage(e.to_string()))?;
        if base.cannot_be_a_base() {
            return Err(usage("not a web address".to_string()));
        }
        let client = reqwest::Client::builder()
            .timeout(MAX_TIME)
            .build()
            .map_err(|e| LinchpinError::Io(e.to_string()))?;
        Ok(Self {
            client,
            base,
            token: token.filter(|t| !t.trim().is_empty()),
        })
    }

    /// The token comes from `GITHUB_TOKEN` or `GH_TOKEN`, as in GitHub's own tools.
    pub fn from_env() -> Result<Self> {
        let base = env_get("GITHUB_API").unwrap_or_else(|| "https://api.github.com".to_string());
        let token = ["GITHUB_TOKEN", "GH_TOKEN"];
        Self::new(&base, token.iter().find_map(|t| std::env::var(t).ok()))
    }

    async fn get(&self, path: &[&str], query: &[(&str, &str)]) -> Read<Value> {
        let mut url = self.base.clone();
        if let Ok(mut segments) = url.path_segments_mut() {
            segments.pop_if_empty().extend(path);
        }
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let mut request = self.client.get(url).header(USER_AGENT, "linchpin");
        request = request.header(ACCEPT, "application/vnd.github+json");
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let mut reply = request.send().await.map_err(explain)?;
        match reply.status() {
            status if status.is_success() => {}
            StatusCode::UNAUTHORIZED => return Err("GitHub refused the token".to_string()),
            StatusCode::NOT_FOUND if self.token.is_none() => {
                return Err("GitHub has nothing there, or it is private. Set GITHUB_TOKEN".into())
            }
            StatusCode::NOT_FOUND => {
                return Err("GitHub has nothing there, or the token may not read it".to_string())
            }
            StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS => {
                let hint = "GitHub refused: too many requests, or the token may not read this";
                return Err(hint.to_string());
            }
            status => return Err(format!("GitHub answered {status}")),
        }
        let mut body = Vec::new();
        while let Some(chunk) = reply.chunk().await.map_err(explain)? {
            body.extend(chunk);
            if body.len() > MAX_REPLY_BYTES {
                return Err("GitHub's answer is too long".to_string());
            }
        }
        serde_json::from_slice(&body).map_err(|_| "GitHub's answer isn't JSON".to_string())
    }
}

/// Never repeat the address, because the setting that gives it may hold a password.
fn explain(error: reqwest::Error) -> String {
    let error = error.without_url();
    if error.is_timeout() {
        return "GitHub took too long to answer".to_string();
    }
    let mut why = error.to_string();
    let mut cause = std::error::Error::source(&error);
    while let Some(next) = cause {
        why = next.to_string();
        cause = next.source();
    }
    format!("cannot reach GitHub: {why}")
}

fn text(value: &Value, field: &str) -> String {
    value[field].as_str().unwrap_or_default().to_string()
}

/// The start of a text that someone wrote on GitHub.
fn beginning(value: &Value) -> String {
    let whole = value.as_str().unwrap_or_default().trim();
    let mut out: String = whole.chars().take(MAX_DESCRIPTION).collect();
    if out.len() < whole.len() {
        out.push('…');
    }
    out
}

fn list(reply: &Value) -> Read<&Vec<Value>> {
    reply
        .as_array()
        .ok_or_else(|| "GitHub's answer has an unknown form".to_string())
}

/// Do `work` for every item at once. The answers come back in order, and an item that isn't done by
/// the deadline fails.
async fn all<T, F>(items: Vec<T>, deadline: Instant, work: impl Fn(T) -> F) -> Vec<Read<Value>>
where
    F: Future<Output = Read<Value>> + Send + 'static,
{
    let mut tasks = JoinSet::new();
    let mut out: Vec<Read<Value>> = Vec::new();
    for (at, item) in items.into_iter().enumerate() {
        out.push(Err("GitHub took too long to answer".to_string()));
        let work = work(item);
        tasks.spawn(async move { (at, tokio::time::timeout_at(deadline, work).await) });
    }
    while let Some(done) = tasks.join_next().await {
        if let Ok((at, Ok(answer))) = done {
            if let Some(place) = out.get_mut(at) {
                *place = answer;
            }
        }
    }
    out
}

struct Reader<'a> {
    github: &'a GitHub,
    owner: String,
    name: String,
    commit: String,
    deadline: Instant,
    problems: BTreeSet<String>,
    more: bool,
}

impl Reader<'_> {
    fn full_name(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }

    /// Read several paths below this repository.
    async fn read(
        &self,
        paths: Vec<Vec<String>>,
        query: Vec<(&'static str, String)>,
    ) -> Vec<Read<Value>> {
        let work = |path: Vec<String>| {
            let github = self.github.clone();
            let (owner, name, query) = (self.owner.clone(), self.name.clone(), query.clone());
            async move {
                let mut whole = vec!["repos", owner.as_str(), name.as_str()];
                whole.extend(path.iter().map(String::as_str));
                let query: Vec<(&str, &str)> =
                    query.iter().map(|(k, v)| (*k, v.as_str())).collect();
                github.get(&whole, &query).await
            }
        };
        all(paths, self.deadline, work).await
    }

    fn note<T>(&mut self, what: &str, answer: Read<T>) -> Option<T> {
        answer
            .map_err(|why| self.problems.insert(format!("{what}: {why}")))
            .ok()
    }

    async fn commits(&mut self, file: Option<&str>, limit: usize) -> Vec<Value> {
        let mut query = vec![
            ("sha", self.commit.clone()),
            ("per_page", (limit + 1).to_string()),
        ];
        query.extend(file.map(|f| ("path", f.to_string())));
        let answer = self
            .read(vec![vec!["commits".into()]], query)
            .await
            .remove(0);
        let commits = answer.and_then(|a| list(&a).cloned());
        let mut commits = self.note("changes", commits).unwrap_or_default();
        self.more |= commits.len() > limit;
        commits.truncate(limit);
        commits
    }

    /// The pull requests that each commit came from.
    async fn pulls(&mut self, commits: &[Value]) -> Vec<Vec<Value>> {
        let path = |c: &Value| vec!["commits".into(), text(c, "sha"), "pulls".into()];
        let answers = self
            .read(commits.iter().map(path).collect(), Vec::new())
            .await;
        let full_name = self.full_name();
        let mut out = Vec::new();
        for answer in answers {
            let answer = answer.and_then(|a| list(&a).cloned());
            let mut found = self.note("pull requests", answer).unwrap_or_default();
            let before = found.len();
            // A fork's commits can belong to pull requests of the repository it was forked from.
            found.retain(|p| {
                let base = p["base"]["repo"]["full_name"].as_str().unwrap_or_default();
                base.eq_ignore_ascii_case(&full_name)
            });
            if found.len() < before {
                self.elsewhere("pull requests");
            }
            out.push(found);
        }
        out
    }

    fn elsewhere(&mut self, what: &str) {
        let why = "some belong to another repository, or this one was renamed";
        self.problems.insert(format!("{what}: {why}"));
    }

    /// The numbers of issues in this repository that a text says it closes.
    fn closes(&self, text: &str) -> BTreeSet<u64> {
        let here = |repo: &str| repo.eq_ignore_ascii_case(&self.full_name());
        let named = CLOSES.captures_iter(text).filter(|c| {
            let repo = c.get(1).or_else(|| c.get(2));
            repo.is_none_or(|r| here(r.as_str()))
        });
        named.filter_map(|c| c[3].parse().ok()).collect()
    }

    fn is_here(&self, issue: &Value) -> bool {
        let end = format!("/repos/{}", self.full_name()).to_ascii_lowercase();
        text(issue, "repository_url")
            .to_ascii_lowercase()
            .ends_with(&end)
    }

    async fn issues(&mut self, numbers: BTreeSet<u64>) -> Vec<Value> {
        let path = |n: &u64| vec!["issues".into(), n.to_string()];
        let answers = self
            .read(numbers.iter().map(path).collect(), Vec::new())
            .await;
        let mut out = Vec::new();
        for (number, answer) in numbers.iter().zip(answers) {
            let Some(issue) = self.note(&format!("issue {number}"), answer) else {
                continue;
            };
            // An issue can move to another repository, and GitHub then leads there.
            if !self.is_here(&issue) {
                self.elsewhere("issues");
            } else if issue.get("pull_request").is_none() {
                out.push(issue_row(&issue));
            }
        }
        out
    }

    /// Open issues that mention `about`.
    async fn open_issues(&mut self, about: &str, limit: usize) -> Vec<Value> {
        // Inside quotes nothing is special to GitHub's search except quotes and backslashes.
        let about: String = about.chars().filter(|c| !matches!(c, '"' | '\\')).collect();
        let query = format!("\"{about}\" repo:{} is:issue is:open", self.full_name());
        let github = self.github.clone();
        let work = move |query: String| {
            let github = github.clone();
            async move {
                let page = PAGE.to_string();
                let query = [("q", query.as_str()), ("per_page", &page)];
                github.get(&["search", "issues"], &query).await
            }
        };
        let answer = all(vec![query], self.deadline, work).await.remove(0);
        let Some(answer) = self.note("open issues", answer) else {
            return Vec::new();
        };
        let Some(items) = self.note("open issues", list(&answer["items"]).cloned()) else {
            return Vec::new();
        };
        if answer["incomplete_results"] == true {
            let why = "open issues: GitHub stopped the search before it was done";
            self.problems.insert(why.to_string());
        }
        let here: Vec<Value> = items
            .iter()
            .filter(|i| self.is_here(i))
            .map(issue_row)
            .collect();
        if here.len() < items.len() {
            self.elsewhere("open issues");
        }
        self.more |= here.len() > limit || items.len() >= PAGE;
        here.into_iter().take(limit).collect()
    }

    /// What GitHub Actions and other build systems said about the loaded commit.
    async fn builds(&self) -> [Read<Value>; 2] {
        let path = |last: &str| vec!["commits".into(), self.commit.clone(), last.to_string()];
        let query = vec![("per_page", PAGE.to_string())];
        let mut answers = self
            .read(vec![path("check-runs"), path("status")], query)
            .await;
        let statuses = answers.remove(1);
        [answers.remove(0), statuses]
    }

    fn build_rows(&mut self, answers: [Read<Value>; 2]) -> Vec<Value> {
        let mut out = Vec::new();
        for (answer, rows) in answers.into_iter().zip(["check_runs", "statuses"]) {
            let answer = answer.and_then(|a| Ok((list(&a[rows])?.clone(), a)));
            let Some((found, answer)) = self.note("builds", answer) else {
                continue;
            };
            if answer["total_count"].as_u64().unwrap_or(0) > found.len() as u64 {
                let why = format!("builds: only the first {} were read", found.len());
                self.problems.insert(why);
            }
            out.extend(found.iter().map(|b| {
                if rows == "check_runs" {
                    let result = if b["status"] == "completed" { "conclusion" } else { "status" };
                    json!({"name": b["name"], "result": b[result], "url": b["html_url"], "finished_at": b["completed_at"]})
                } else {
                    json!({"name": b["context"], "result": b["state"], "url": b["target_url"], "finished_at": b["updated_at"]})
                }
            }));
        }
        let fine = |b: &Value| {
            let result = b["result"].as_str().unwrap_or_default();
            matches!(result, "success" | "skipped" | "neutral")
        };
        out.sort_by_key(|b| (fine(b), text(b, "name")));
        out
    }
}

fn issue_row(issue: &Value) -> Value {
    json!({
        "number": issue["number"],
        "title": issue["title"],
        "state": issue["state"],
        "url": issue["html_url"],
        "updated_at": issue["updated_at"],
        "description": beginning(&issue["body"]),
    })
}

/// Read the activity around a repository, or one file of it, in a view.
pub async fn run_activity(
    store: &dyn Store,
    github: &GitHub,
    request: &ActivityRequest<'_>,
    scope: &AuthorizedScope,
) -> Result<Value> {
    if !(1..=30).contains(&request.limit) {
        return Err(LinchpinError::Usage("limit must be 1..30".to_string()));
    }
    if let Some(file) = request.file {
        relative(file)?;
    }
    if request
        .about
        .is_some_and(|a| a.trim().is_empty() || a.len() > 200)
    {
        let message = "`about` needs 1..200 nonblank characters";
        return Err(LinchpinError::Usage(message.to_string()));
    }
    let commits = scoped_commits(store, request.view, Some(request.repo), scope)?;
    let mut out = json!({
        "view": request.view,
        "repo": request.repo,
        "file": request.file,
        "changes": [], "pull_requests": [], "issues": [], "open_issues": [], "builds": [],
        "truncated": false,
        "scope_restricted": !scope.is_unrestricted(),
    });
    let Some((name, _, commit)) = commits.into_iter().next() else {
        let gap = Gap::new("UNINDEXED", request.repo, "no selected repositories");
        out["gaps"] = json!([gap]);
        out["coverage"] = json!("partial");
        return Ok(out);
    };
    out["repo"] = json!(name);
    out["commit"] = json!(commit);
    let parts: Vec<&str> = name.split('/').collect();
    let ["github.com", owner, repo] = parts.as_slice() else {
        let why = "only repositories on github.com have this";
        out["gaps"] = json!([Gap::new("UNREAD_ACTIVITY", name.clone(), why)]);
        out["coverage"] = json!("partial");
        return Ok(out);
    };
    let mut reader = Reader {
        github,
        owner: (*owner).to_string(),
        name: (*repo).to_string(),
        commit,
        deadline: Instant::now() + MAX_TIME,
        problems: BTreeSet::new(),
        more: false,
    };

    let commits = reader.commits(request.file, request.limit).await;
    if commits.is_empty() && reader.problems.is_empty() && request.file.is_some() {
        let why = "changes: GitHub knows none for this path. Is it spelled right?";
        reader.problems.insert(why.to_string());
    }
    let from = reader.pulls(&commits).await;
    let mut closed = BTreeSet::new();
    let mut changes = Vec::new();
    let mut pulls: BTreeMap<u64, Value> = BTreeMap::new();
    for (commit, from) in commits.iter().zip(&from) {
        let message = text(&commit["commit"], "message");
        closed.extend(reader.closes(&message));
        let numbers: BTreeSet<u64> = from.iter().filter_map(|p| p["number"].as_u64()).collect();
        changes.push(json!({
            "commit": commit["sha"],
            "date": commit["commit"]["committer"]["date"],
            "title": message.lines().next().unwrap_or_default(),
            "pull_requests": numbers,
        }));
        for pull in from {
            let said = format!("{}\n{}", text(pull, "title"), text(pull, "body"));
            let closes = reader.closes(&said);
            closed.extend(&closes);
            let merged = pull["merged_at"].is_string();
            let row = json!({
                "number": pull["number"],
                "title": pull["title"],
                "state": if merged { "merged" } else { pull["state"].as_str().unwrap_or_default() },
                "url": pull["html_url"],
                "merged_at": pull["merged_at"],
                "description": beginning(&pull["body"]),
                "closes": closes,
            });
            pulls.insert(pull["number"].as_u64().unwrap_or_default(), row);
        }
    }
    let builds = reader.builds().await;
    out["builds"] = json!(reader.build_rows(builds));
    out["issues"] = json!(reader.issues(closed).await);
    if let Some(about) = request.about {
        out["open_issues"] = json!(reader.open_issues(about, request.limit).await);
    }
    out["changes"] = json!(changes);
    // The latest first, as in the changes.
    out["pull_requests"] = json!(pulls.into_values().rev().collect::<Vec<_>>());
    let gap = |why: &String| Gap::new("UNREAD_ACTIVITY", name.clone(), why.clone());
    let gaps: Vec<Gap> = reader.problems.iter().map(gap).collect();
    let whole = gaps.is_empty() && !reader.more;
    out["coverage"] = json!(if whole { "discovery_only" } else { "partial" });
    out["gaps"] = json!(gaps);
    out["truncated"] = json!(reader.more);
    out["read_at"] = json!(jiff::Timestamp::now().to_string());
    Ok(out)
}

//! Repository identity. A repo is stored under an opaque key that survives renames, and is read
//! and printed as `host/path`. Names become keys when a request arrives, and keys become names
//! just before an answer leaves, so nothing in between depends on what a repo is called today.

use crate::auth::AuthorizedScope;
use crate::model::{digest, file_id, relative, repo_id, LinchpinError, Result};
use percent_encoding::percent_decode_str;
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::LazyLock;

/// Host of repos that a manifest names without one.
pub const LOCAL_HOST: &str = "local";

/// Lists of repo or node names that are printed in name order.
const SORTED_LISTS: [&str; 7] = [
    "nodes",
    "impacted_repos",
    "build_impact",
    "behavioral_impact",
    "immediate_impact",
    "upgrade_impact",
    "implicated_repos",
];

#[expect(
    clippy::expect_used,
    reason = "compile-time constant regex literal verified by tests"
)]
static KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("rk_[0-9a-f]{32}").expect("valid static regex literal"));

fn usage(why: impl Into<String>) -> LinchpinError {
    LinchpinError::Usage(why.into())
}

/// Where a repo is found: `github.com` + `acme/api`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RepoName {
    host: String,
    path: String,
}

fn looks_like_host(segment: &str) -> bool {
    segment == LOCAL_HOST || segment.contains(['.', ':'])
}

impl RepoName {
    pub fn new(host: &str, path: &str) -> Result<Self> {
        let host = host.to_ascii_lowercase();
        let host_ok = looks_like_host(&host)
            && host.starts_with(|c: char| c.is_ascii_alphanumeric())
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
        if !host_ok {
            return Err(usage(format!(
                "expected a full host name such as github.com, got {host:?}"
            )));
        }
        relative(path)?;
        if path.starts_with('@') {
            return Err(usage("reserved evidence source"));
        }
        if host == LOCAL_HOST && !path.contains('/') {
            return Err(usage("use a unique namespace/repository identifier"));
        }
        Ok(Self {
            host,
            path: path.to_string(),
        })
    }

    /// Read `host/path`. A name whose first segment is not a host is local, so `demo/shop` and
    /// `local/demo/shop` are the same repo.
    pub fn parse(name: &str) -> Result<Self> {
        match name.split_once('/') {
            Some((host, path)) if looks_like_host(host) => Self::new(host, path),
            _ => Self::new(LOCAL_HOST, name),
        }
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    pub(crate) fn path(&self) -> &str {
        &self.path
    }

    /// The name with its host, even for a local repo. Pins need this form.
    pub(crate) fn with_host(&self) -> String {
        format!("{}/{}", self.host, self.path)
    }

    /// Every way to write this name so that it leads back here.
    fn spellings(&self) -> [String; 2] {
        [self.to_string(), self.with_host()]
    }

    /// Every way text may mention this repo. People leave the host out, but one bare word such
    /// as `docs` could mean anything.
    fn mentions(&self) -> impl Iterator<Item = String> {
        let bare = self.path.contains('/').then(|| self.path.clone());
        self.spellings().into_iter().chain(bare)
    }
}

/// Prints the shortest form that [`RepoName::parse`] reads back as the same repo.
impl fmt::Display for RepoName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let first = self.path.split('/').next().unwrap_or_default();
        if self.host == LOCAL_HOST && !looks_like_host(first) {
            f.write_str(&self.path)
        } else {
            write!(f, "{}/{}", self.host, self.path)
        }
    }
}

/// The one spelling used to compare names that people write by hand, such as policy entries.
pub fn canonical_name(name: &str) -> String {
    RepoName::parse(name).map_or_else(|_| name.to_string(), |n| n.to_string())
}

/// A repo as one manifest describes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoRecord {
    pub repo_key: String,
    pub host: String,
    /// The host's own ID for the repo. Without one, a renamed repo is a new repo.
    pub host_repo_id: Option<String>,
    pub path: String,
    /// The key the repo had until this manifest gave it an ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_key: Option<String>,
}

impl RepoRecord {
    fn new(name: &RepoName, host_repo_id: Option<&str>) -> Self {
        let seed = match host_repo_id {
            Some(id) => json!(["repo", name.host, "id", id]),
            None => json!(["repo", name.host, "path", name.path]),
        };
        Self {
            repo_key: format!("rk_{}", &digest(&seed)[..32]),
            host: name.host.clone(),
            host_repo_id: host_repo_id.map(String::from),
            path: name.path.clone(),
            old_key: None,
        }
    }
}

#[derive(Debug, Clone)]
struct Names {
    current: RepoName,
    /// Every name the repo has had, including ones that now belong to another repo.
    all: BTreeSet<RepoName>,
}

/// Every known repo and its names.
#[derive(Debug, Clone, Default)]
pub struct RepoDirectory {
    repos: BTreeMap<String, Names>,
    /// Who holds each name now. An old name keeps working until another repo takes it.
    holders: BTreeMap<RepoName, String>,
    /// The key each repo got with its ID, by the key it had before.
    new_keys: BTreeMap<String, String>,
}

impl RepoDirectory {
    /// Add one stored alias. `current` marks the name the repo was last seen under.
    pub(crate) fn add_alias(&mut self, key: &str, name: RepoName, active: bool, current: bool) {
        let names = self.repos.entry(key.to_string()).or_insert_with(|| Names {
            current: name.clone(),
            all: BTreeSet::new(),
        });
        if current {
            names.current = name.clone();
        }
        names.all.insert(name.clone());
        if active {
            self.holders.insert(name, key.to_string());
        }
    }

    pub(crate) fn add_new_key(&mut self, old: String, new: String) {
        self.new_keys.insert(old, new);
    }

    /// Record what a manifest says. A repo that reuses another's name takes the name over. But if
    /// that name's holder has no ID, and no manifest gave this ID before, they are one repo that
    /// has just gained its ID.
    pub(crate) fn register(&mut self, record: &RepoRecord) -> Result<()> {
        let name = RepoName::new(&record.host, &record.path)?;
        let old = RepoRecord::new(&name, None).repo_key;
        if !self.repos.contains_key(&record.repo_key) && self.holders.get(&name) == Some(&old) {
            self.add_new_key(old, record.repo_key.clone());
        }
        self.add_alias(&record.repo_key, name, true, true);
        Ok(())
    }

    /// Give a row of an older view the new keys of the repos in `updates`. Otherwise their old
    /// rows would stay beside their new ones, and pins on them would no longer match. Other repos
    /// keep their old keys, because their facts still use them.
    pub(crate) fn update_keys(&self, row: &mut Value, updates: &BTreeSet<String>) {
        let new = |key: &str| {
            let new = self.new_keys.get(key).filter(|new| updates.contains(*new));
            new.map_or(key, String::as_str).to_string()
        };
        if let Some(repo) = row["repo"].as_str().map(new) {
            row["repo"] = json!(repo);
        }
        if let Some(pins) = row.get_mut("pins").and_then(Value::as_object_mut) {
            *pins = std::mem::take(pins)
                .into_iter()
                .map(|(repo, spec)| {
                    let spec = match spec.as_str().and_then(replaced_repo) {
                        Some((repo, sha)) => json!(format!("replace:{}@{sha}", new(repo))),
                        None => spec,
                    };
                    (new(&repo), spec)
                })
                .collect();
        }
    }

    /// The key of the repo that `name` names now, or the name itself if no known repo has it.
    /// A key is returned unchanged.
    pub fn key(&self, name: &str) -> String {
        if self.repos.contains_key(name) {
            return name.to_string();
        }
        match RepoName::parse(name) {
            Ok(n) => self
                .holders
                .get(&n)
                .cloned()
                .unwrap_or_else(|| n.to_string()),
            Err(_) => name.to_string(),
        }
    }

    /// A name that leads back to `key`. A repo that lost its only name is printed as its key,
    /// because its old name now means another repo.
    pub fn name(&self, key: &str) -> String {
        let Some(names) = self.repos.get(key) else {
            return key.to_string();
        };
        let held = |n: &&RepoName| self.holders.get(*n).is_some_and(|k| k == key);
        std::iter::once(&names.current)
            .chain(&names.all)
            .find(held)
            .map_or_else(|| key.to_string(), ToString::to_string)
    }

    /// Every name `key` answers to now, as `host/path` and in its printed form.
    pub(crate) fn spellings(&self, key: &str) -> BTreeSet<String> {
        let held = self.repos.get(key).map(|names| {
            let held = |n: &&RepoName| self.holders.get(*n).is_some_and(|k| k == key);
            names.all.iter().filter(held).flat_map(RepoName::spellings)
        });
        held.into_iter()
            .flatten()
            .chain([key.to_string()])
            .collect()
    }

    /// The part of the directory a caller may see. Names of other repos then look unknown.
    pub fn visible_to(&self, scope: &AuthorizedScope) -> Self {
        let scope = scope.resolve(self);
        let mut out = self.clone();
        out.repos.retain(|key, _| scope.allows_repo(key));
        out.holders.retain(|_, key| scope.allows_repo(key));
        out
    }

    /// Keys and names, past and present, of the repos outside and inside `allowed`. A name that an
    /// allowed repo holds now is not listed as denied: it tells the caller nothing.
    pub(crate) fn split_spellings(
        &self,
        allowed: &BTreeSet<String>,
    ) -> (BTreeSet<String>, BTreeSet<String>) {
        let (mut outside, mut inside) = (BTreeSet::new(), BTreeSet::new());
        for (key, names) in &self.repos {
            let held = |n: &&RepoName| self.holders.get(*n).is_some_and(|k| allowed.contains(k));
            if allowed.contains(key) {
                inside.insert(key.clone());
                inside.extend(names.all.iter().filter(held).flat_map(RepoName::mentions));
            } else {
                outside.insert(key.clone());
                let hidden = names.all.iter().filter(|n| !held(n));
                outside.extend(hidden.flat_map(RepoName::mentions));
            }
        }
        outside.retain(|name| !inside.contains(name));
        (outside, inside)
    }

    /// Turn a `repo:` or `file:` ID that uses names into the stored form. Others are unchanged.
    pub fn node(&self, node: &str) -> String {
        let decode = |s: &str| percent_decode_str(s).decode_utf8_lossy().into_owned();
        let stored = if let Some(name) = node.strip_prefix("repo:") {
            repo_id(&self.key(&decode(name)))
        } else if let Some((name, path)) = node
            .strip_prefix("file:")
            .and_then(|body| body.split_once("//"))
        {
            file_id(&self.key(&decode(name)), &decode(path))
        } else {
            return node.to_string();
        };
        stored.unwrap_or_else(|_| node.to_string())
    }

    fn text(&self, s: &str) -> String {
        KEY_RE
            .replace_all(s, |c: &Captures<'_>| {
                let name = self.name(&c[0]);
                let before = c.get(0).map_or("", |m| &s[..m.start()]);
                if before.ends_with("repo:") || before.ends_with("file:") {
                    relative(&name).unwrap_or(name)
                } else {
                    name
                }
            })
            .into_owned()
    }

    /// Replace every key in an answer with the repo's name.
    pub fn render(&self, value: Value) -> Value {
        match value {
            Value::String(s) => Value::String(self.text(&s)),
            Value::Array(items) => items.into_iter().map(|v| self.render(v)).collect(),
            Value::Object(map) => Value::Object(
                map.into_iter()
                    .map(|(k, v)| {
                        let mut v = self.render(v);
                        if let (true, Some(list)) =
                            (SORTED_LISTS.contains(&k.as_str()), v.as_array_mut())
                        {
                            list.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                        }
                        (self.text(&k), v)
                    })
                    .collect(),
            ),
            other => other,
        }
    }

    /// Replace repo names in a target's `pins` with keys, where the repo is known. If two names
    /// of one repo carry different pins, the second keeps its name, so it cannot match a commit
    /// and is reported as a gap.
    pub(crate) fn resolve_pins(&self, target: &mut Value) {
        let Some(pins) = target.get_mut("pins").and_then(Value::as_object_mut) else {
            return;
        };
        let mut resolved = Map::new();
        for (name, spec) in std::mem::take(pins) {
            let spec = match spec.as_str() {
                Some(s) => Value::String(self.pin_spec(s)),
                None => spec,
            };
            let key = self.key(&name);
            let taken = resolved.get(&key).is_some_and(|prev| *prev != spec);
            resolved.insert(if taken { name } else { key }, spec);
        }
        *pins = resolved;
    }

    /// `replace:<repo>@<sha>` names a repo too. Local paths and other specs are unchanged.
    fn pin_spec(&self, spec: &str) -> String {
        match replaced_repo(spec) {
            Some((name, sha)) => format!("replace:{}@{sha}", self.key(name)),
            None => spec.to_string(),
        }
    }
}

/// The repo and commit of a `replace:<repo>@<sha>` pin. A local path has neither.
fn replaced_repo(spec: &str) -> Option<(&str, &str)> {
    spec.strip_prefix("replace:")
        .filter(|rest| !rest.starts_with('.'))?
        .split_once('@')
}

/// A manifest whose targets name repos by key.
pub(crate) struct IdentifiedManifest {
    pub targets: Vec<Value>,
    /// The repos the manifest describes, sorted by key.
    pub records: Vec<RepoRecord>,
    /// Everything known before, plus `records`.
    pub directory: RepoDirectory,
}

/// Work out which repo each target of a manifest belongs to. Version 1 manifests have no host, so
/// their repos and pins are all local.
pub(crate) fn identify(doc: &Value, known: RepoDirectory) -> Result<IdentifiedManifest> {
    let hosted = match doc.get("version") {
        None => false,
        Some(v) if v == 1 => false,
        Some(v) if v == 2 => true,
        Some(v) => return Err(usage(format!("unsupported manifest version {v}"))),
    };
    let host = match doc.get("host") {
        None => LOCAL_HOST,
        Some(Value::String(h)) if hosted => h,
        Some(_) => return Err(usage("`host` must be a string in a version 2 manifest")),
    };
    let mut directory = known.clone();
    let mut records: BTreeMap<String, RepoRecord> = BTreeMap::new();
    let mut keys: BTreeMap<RepoName, String> = BTreeMap::new();
    let mut targets = doc
        .get("targets")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for target in &mut targets {
        let path = target
            .get("repo")
            .and_then(Value::as_str)
            .ok_or_else(|| usage("target missing repo"))?;
        // One manifest can hold repos of several hosts.
        let host = match target.get("host") {
            None => host,
            Some(Value::String(h)) if hosted => h,
            Some(_) => return Err(usage("`host` must be a string in a version 2 manifest")),
        };
        let name = RepoName::new(host, path)?;
        let id = match target.get("host_repo_id") {
            None => None,
            Some(Value::String(id)) if hosted && !id.trim().is_empty() => Some(id.as_str()),
            Some(_) => {
                return Err(usage(
                    "`host_repo_id` must be a non-empty string in a version 2 manifest",
                ))
            }
        };
        let record = RepoRecord::new(&name, id);
        let key = record.repo_key.clone();
        let same_key = keys
            .insert(name.clone(), key.clone())
            .is_none_or(|prev| prev == key);
        let same_name = records
            .insert(key.clone(), record.clone())
            .is_none_or(|prev| prev == record);
        if !same_key || !same_name {
            return Err(usage(format!(
                "targets disagree about the name or host_repo_id of {name}"
            )));
        }
        directory.register(&record)?;
        target["repo"] = json!(key);
        if let Some(fields) = target.as_object_mut() {
            fields.remove("host_repo_id");
            fields.remove("host");
        }
    }
    for target in &mut targets {
        qualify_pins(target, hosted)?;
        directory.resolve_pins(target);
        let unresolved = target["pins"].as_object().into_iter().flatten();
        for (name, _) in unresolved {
            if directory.key(name) != *name {
                return Err(usage(format!(
                    "{name} is pinned twice, to different versions"
                )));
            }
        }
    }
    for (old, new) in &directory.new_keys {
        if let (false, Some(record)) = (known.new_keys.contains_key(old), records.get_mut(new)) {
            record.old_key = Some(old.clone());
        }
    }
    Ok(IdentifiedManifest {
        targets,
        records: records.into_values().collect(),
        directory,
    })
}

/// Rewrite pin names so that they mean the same repo outside the manifest.
fn qualify_pins(target: &mut Value, hosted: bool) -> Result<()> {
    let Some(pins) = target.get_mut("pins").and_then(Value::as_object_mut) else {
        return Ok(());
    };
    let qualify = |name: &str| -> Result<String> {
        if !hosted {
            return Ok(RepoName::new(LOCAL_HOST, name)?.to_string());
        }
        if !name.split('/').next().is_some_and(looks_like_host) {
            return Err(usage(format!(
                "pin {name:?} must start with its host, as in github.com/acme/api"
            )));
        }
        Ok(RepoName::parse(name)?.to_string())
    };
    let mut out = Map::new();
    for (name, spec) in std::mem::take(pins) {
        crate::model::parse_pin_spec(&name, spec.as_str().unwrap_or(""))?;
        let spec = match spec.as_str().and_then(replaced_repo) {
            Some((repo, sha)) => json!(format!("replace:{}@{sha}", qualify(repo)?)),
            None => spec,
        };
        let repo = qualify(&name)?;
        if out
            .insert(repo, spec.clone())
            .is_some_and(|prev| prev != spec)
        {
            return Err(usage(format!(
                "{name} is pinned twice, to different versions"
            )));
        }
    }
    *pins = out;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "rk_00000000000000000000000000000001";

    fn directory() -> RepoDirectory {
        let mut names = RepoDirectory::default();
        let old = RepoName::parse("github.com/acme/old").unwrap();
        let new = RepoName::parse("github.com/acme/a b").unwrap();
        names.add_alias(KEY, old, true, false);
        names.add_alias(KEY, new, true, true);
        names
    }

    #[test]
    fn a_repo_is_escaped_inside_a_node_id_only() {
        let names = directory();
        let text = format!("repo:{KEY} file:{KEY}//x.ts {KEY}");
        assert_eq!(
            names.text(&text),
            "repo:github.com/acme/a%20b file:github.com/acme/a%20b//x.ts github.com/acme/a b"
        );
    }

    #[test]
    fn two_names_of_one_repo_share_a_pin_only_when_it_is_the_same() {
        let resolve = |old: &str, new: &str| {
            let pins = json!({"github.com/acme/a b": new, "github.com/acme/old": old});
            let mut target = json!({ "pins": pins });
            directory().resolve_pins(&mut target);
            target["pins"].clone()
        };
        let (one, two) = ("1".repeat(40), "2".repeat(40));
        assert_eq!(resolve(&one, &one), json!({ KEY: one }));
        assert_eq!(
            resolve(&two, &one),
            json!({ KEY: one, "github.com/acme/old": two })
        );
    }
}

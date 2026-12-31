//! How the loaded TypeScript repositories use each other's published packages.
//!
//! A map names the package, its version and a compiled file. This module finds the commit that the
//! version was released from. The source at that commit then says where a name was defined.

use crate::load::{Language, Snapshot, Source, Workshop};
use crate::typescript::Package;
use serde_json::Value;
use std::collections::BTreeMap;

/// How many changes of a `package.json` to look through for a version that has no tag.
const LOOK_BACK: &str = "--max-count=50";

/// Which repository has each package. A name that two of them claim leads nowhere.
pub(crate) fn providers(snapshots: &[Snapshot]) -> BTreeMap<&str, Option<(usize, &Package)>> {
    let mut found = BTreeMap::new();
    for snapshot in snapshots {
        for module in &snapshot.modules {
            let (Language::TypeScript, Ok(map)) = (module.language, &module.map) else {
                continue;
            };
            for (name, package) in &map.npm {
                found
                    .entry(name.as_str())
                    .and_modify(|other| *other = None)
                    .or_insert(Some((snapshot.source, package)));
            }
        }
    }
    found
}

/// A package in use, at one version.
pub(crate) struct Used<'a> {
    pub(crate) name: &'a str,
    pub(crate) folder: &'a str,
    pub(crate) version: &'a str,
}

impl Used<'_> {
    /// The version in the package's own file at `commit`. An empty one means that the file is
    /// there and leaves it to the release.
    fn version_at(&self, shop: &Workshop<'_>, source: &Source, commit: &str) -> Option<String> {
        let file = match self.folder {
            "" => format!("{commit}:package.json"),
            folder => format!("{commit}:{folder}/package.json"),
        };
        let text = shop
            .git(&shop.mirror(source), &["cat-file", "blob", &file])
            .ok()?;
        let json: Value = serde_json::from_str(&text).ok()?;
        if json["name"] != self.name {
            return None;
        }
        let version = json["version"].as_str().unwrap_or("");
        let placeholder = version.starts_with("0.0.0");
        Some(if placeholder { "" } else { version }.to_string())
    }

    fn is_at(&self, shop: &Workshop<'_>, source: &Source, commit: &str) -> bool {
        self.version_at(shop, source, commit).as_deref() == Some(self.version)
    }

    /// The commit that this version was released from.
    pub(crate) fn release(&self, shop: &Workshop<'_>, source: &Source) -> Option<String> {
        let mirror = shop.mirror(source);
        let (name, version) = (self.name, self.version);
        let short = name.rsplit('/').next().unwrap_or(name);
        for tag in [
            format!("{name}@{version}"),
            format!("{short}@{version}"),
            format!("{short}-v{version}"),
            format!("{short}/v{version}"),
            format!("v{version}"),
            version.to_string(),
        ] {
            let Some(commit) = shop.commit(&mirror, &format!("refs/tags/{tag}")) else {
                continue;
            };
            // Another package of the repository can have this version too.
            let own = self.version_at(shop, source, &commit);
            if own.is_some_and(|own| own.is_empty() || own == version) {
                return Some(commit);
            }
        }
        // Without a tag, the version was released when `package.json` got it.
        let file = match self.folder {
            "" => "package.json".to_string(),
            folder => format!("{folder}/package.json"),
        };
        let log = ["log", LOOK_BACK, "--format=%H", "HEAD", "--", &file];
        let log = shop.git(&mirror, &log).ok()?;
        let has_it = |commit: &&str| self.is_at(shop, source, commit);
        let newer = log.lines().skip_while(|commit| !has_it(commit));
        newer.take_while(has_it).last().map(String::from)
    }
}

/// The one commit that has all these versions. Packages of one repository are often released at
/// different times, but each stays at its version until its next release.
pub(crate) fn one_commit(
    shop: &Workshop<'_>,
    source: &Source,
    uses: &[(Used<'_>, String)],
) -> Option<String> {
    let mut commits = uses.iter().map(|(_, commit)| commit);
    let fits = |commit: &&String| {
        let mut uses = uses.iter();
        uses.all(|(used, own)| own == *commit || used.is_at(shop, source, commit))
    };
    commits.find(fits).cloned()
}

//! Which projects break when they move to the version of a library in a view.
//!
//! Each project is compared at the version it uses now. A name counts as broken only when it is
//! certain: a Go name that the new version no longer has, where nothing else can take its place.
//! Anything that needs a compiler to settle is listed as `may_break`, and a project that could not
//! be compared in full is `not_checked`, never fine.

use crate::auth::AuthorizedScope;
use crate::engine::{
    check_bounds, edge_allowed, go_is_exported, go_pkg_of, is_evidence_row, outside_note,
    scip_symbol_ident_and_role, Investigation, PinBindingStatus,
};
use crate::facts::FactFile;
use crate::go_signature::{body, included_name, is_plain, with_any, Function};
use crate::go_use::{still_compiles, Source};
use crate::model::{
    parse_scip_symbol, repo_id, split_file_id, symbol_join_key, symbol_package_key, Between, Edge,
    EpistemicCoverage, Gap, PackageKey, PackageVersionsMap, Place, Result, SkippedFileRecord,
    SymbolMeta,
};
use crate::parallel::{cores, in_parallel};
use crate::store::Store;
use crate::text::read_files;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const FIELD: i32 = 15;
const INTERFACE: i32 = 21;
const METHOD: i32 = 26;
const STRUCT: i32 = 49;
const TYPE_ALIAS: i32 = 55;
const INTERFACE_METHOD: i32 = 67;
/// Places listed for each name. `uses` counts all of them.
const PLACES: usize = 5;
/// An alias can point to an alias. A longer chain is not followed.
const ALIAS_HOPS: usize = 8;
/// Every file that uses a name, or null if that isn't known. No answer shows it.
pub(crate) const ALL_FILES: &str = "all_files";
/// Marks a file that was too large to read or was not text, so nothing is known about it.
const UNREAD: &str = "oversized_or_binary";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Removed,
    MemberRemoved,
    SignatureChanged,
    SignatureUnknown,
    AccessChanged,
    NewMethodRequired,
    UsesChangedType,
}

impl Change {
    fn as_str(self) -> &'static str {
        match self {
            Self::Removed => "removed",
            Self::MemberRemoved => "member_removed",
            Self::SignatureChanged => "signature_changed",
            Self::SignatureUnknown => "signature_unknown",
            Self::AccessChanged => "access_changed",
            Self::NewMethodRequired => "new_method_required",
            Self::UsesChangedType => "uses_changed_type",
        }
    }
}

/// What a call of a function says about a changed signature.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Calls {
    /// Nothing: it is not a function, or a call may mean another one now.
    SayNothing,
    /// That the call breaks. If it doesn't, something else may: a method can be there to fit an
    /// interface, and a type that the function takes can have changed.
    ShowBreaks,
    /// Everything there is to know.
    Decide,
}

struct Difference {
    change: Change,
    calls: Calls,
    /// For a member, a project that uses the name can still turn out to be fine.
    certain: bool,
    /// Whether code that uses the name may now get a value of another type.
    gives_another: bool,
    before: String,
    after: String,
}

/// What one version of the library defines. Names are join keys, so versions can be compared.
struct Version<'a> {
    store: &'a dyn Store,
    scope: AuthorizedScope,
    denied: BTreeSet<String>,
    batches: Vec<String>,
    /// Where each name is defined: its file and line.
    defined: BTreeMap<String, Vec<(String, Option<i64>)>>,
    metas: BTreeMap<String, SymbolMeta>,
    members: BTreeMap<String, BTreeSet<String>>,
    packages: BTreeSet<PackageKey>,
    /// Where the files of each Go package are.
    folders: BTreeMap<String, BTreeSet<String>>,
    skipped: Vec<SkippedFileRecord>,
    modules: Vec<Module>,
    complete: bool,
}

/// One module of the library, and the commits of other repositories that it uses.
struct Module {
    batch: String,
    /// What it defines, with the versions its names carry.
    packages: PackageVersionsMap,
    pins: Value,
}

fn row_complete(row: &Value) -> bool {
    row["status"] == "indexed"
        && row["batch"].is_string()
        && row["gaps"].as_array().is_none_or(Vec::is_empty)
}

impl<'a> Version<'a> {
    fn load(w: &Investigation<'a>, rows: &[Value]) -> Result<Self> {
        let mut batches = Vec::new();
        let mut files = Vec::new();
        let mut modules = Vec::new();
        for row in rows {
            let indexed = row["status"].as_str() == Some("indexed");
            if let Some(id) = row["batch"].as_str().filter(|_| indexed) {
                batches.push(id.to_string());
                modules.push(Module {
                    batch: id.to_string(),
                    packages: PackageVersionsMap::new(),
                    pins: row["pins"].clone(),
                });
                files.extend(row["files"].as_object().into_iter().flatten().map(|f| f.0));
            }
        }
        let files: Vec<String> = files.into_iter().cloned().collect();
        let mut version = Self {
            store: w.store,
            scope: w.scope.clone(),
            denied: w.denied_nodes.clone(),
            defined: BTreeMap::new(),
            metas: BTreeMap::new(),
            members: BTreeMap::new(),
            packages: BTreeSet::new(),
            folders: BTreeMap::new(),
            skipped: Vec::new(),
            modules,
            complete: rows.iter().all(row_complete),
            batches,
        };
        for (id, module) in version.batches.iter().zip(&mut version.modules) {
            let facts = w.store.facts(id)?;
            for edge in facts.lookup(&files, true, Some(&["defined_in"]))? {
                if !edge_allowed(&edge, &w.scope, &w.denied_nodes) {
                    continue;
                }
                if let Some(package) = symbol_package_key(&edge.src) {
                    let versions = module.packages.entry(package).or_default();
                    let version = parse_scip_symbol(&edge.src).map_or("", |s| s.version);
                    if !versions.contains(version) {
                        versions.insert(version.to_string());
                    }
                }
                let at = (edge.dst.clone(), line_of(&edge));
                let key = symbol_join_key(&edge.src);
                if let Some((_, path)) = split_file_id(&edge.dst).filter(|_| is_go(&key)) {
                    let folders = version.folders.entry(go_pkg_of(&key)).or_default();
                    folders.insert(folder_of(&path).to_string());
                }
                version.defined.entry(key).or_default().push(at);
            }
            for meta in facts.symbol_metas()? {
                if !version.defined.contains_key(&meta.join_key) {
                    continue;
                }
                if !meta.enclosing_type.is_empty() {
                    let members = version.members.entry(meta.enclosing_type.clone());
                    members.or_default().insert(meta.join_key.clone());
                }
                version.metas.insert(meta.join_key.clone(), meta);
            }
            version.packages.extend(module.packages.keys().cloned());
            version.skipped.extend_from_slice(facts.skipped_files());
        }
        for meta in version.metas.values_mut().filter(|m| is_go(&m.join_key)) {
            let own_any = format!("{}any#", package_part(&meta.join_key));
            let text =
                with_any(&meta.signature).filter(|_| !version.defined.contains_key(&own_any));
            meta.signature = text.unwrap_or(std::mem::take(&mut meta.signature));
        }
        Ok(version)
    }

    fn has(&self, name: &str) -> bool {
        self.defined.contains_key(name)
    }

    /// The type that `name` stands for, following aliases. None if one can't be followed.
    fn resolve_type(&self, name: &str) -> Result<Option<String>> {
        let mut name = name.to_string();
        for _ in 0..ALIAS_HOPS {
            let Some(meta) = self.metas.get(&name).filter(|m| is_alias(m)) else {
                return Ok(Some(name));
            };
            let Some(target) = alias_target(&meta.signature) else {
                return Ok(None);
            };
            let mut found = BTreeSet::new();
            for (file, line) in self.defined.get(&name).into_iter().flatten() {
                let file = std::slice::from_ref(file);
                let kinds = Some(["references"].as_slice());
                for (_, edge) in self
                    .store
                    .lookup(&self.batches, file, false, kinds, usize::MAX)?
                {
                    if line.is_none() || !edge_allowed(&edge, &self.scope, &self.denied) {
                        continue;
                    }
                    let key = symbol_join_key(&edge.dst);
                    let (ident, _, _) = scip_symbol_ident_and_role(&key);
                    if key.ends_with('#') && ident == target && line_of(&edge) == *line {
                        found.insert(key);
                    }
                }
            }
            match (found.pop_first(), found.is_empty()) {
                (Some(only), true) => name = only,
                _ => return Ok(None),
            }
        }
        Ok(None)
    }

    /// Where to find `name` in this version: itself, or the same member of the type its own type
    /// is now an alias of.
    fn find(&self, name: &str) -> Result<Option<String>> {
        if self.has(name) {
            return Ok(Some(name.to_string()));
        }
        let Some((owner, member)) = split_member(name) else {
            return Ok(None);
        };
        if !self.metas.get(owner).is_some_and(is_alias) {
            return Ok(None);
        }
        let moved = self.resolve_type(owner)?.map(|t| format!("{t}{member}"));
        Ok(moved.filter(|m| self.has(m)))
    }

    /// Whether a value of the Go type `owner` surely has no field or method `ident`, neither its
    /// own nor one of a type that it includes.
    fn lacks(&self, owner: &str, ident: &str) -> Result<bool> {
        let mut types = vec![owner.to_string()];
        let mut seen = BTreeSet::new();
        while let Some(owner) = types.pop() {
            let real = self.resolve_type(&owner)?;
            let meta = real.and_then(|name| self.metas.get(&name));
            let Some(meta) = meta.filter(|m| !m.sig_truncated) else {
                return Ok(false);
            };
            // Two types can include each other.
            if !seen.insert(&meta.join_key) {
                continue;
            }
            let mut members = self.members.get(&meta.join_key).into_iter().flatten();
            let known = members.any(|m| scip_symbol_ident_and_role(m).0 == ident);
            if known || self.may_hide(&format!("{}{ident}().", meta.join_key)) {
                return Ok(false);
            }
            if !matches!(meta.kind, STRUCT | INTERFACE) {
                if is_plain(&meta.signature) {
                    continue;
                }
                return Ok(false);
            }
            let Some(body) = body(&meta.signature).filter(|b| !b.own.contains_key(ident)) else {
                return Ok(false);
            };
            for included in body.includes {
                // The map doesn't say which package `log` in `log.Base` is.
                let (None, name) = included_name(included) else {
                    return Ok(false);
                };
                types.push(format!("{}{name}#", package_part(&meta.join_key)));
            }
        }
        Ok(true)
    }

    /// Whether a file that is not in the map may still define this Go name or package.
    fn may_hide(&self, name: &str) -> bool {
        let (ident, _, package) = scip_symbol_ident_and_role(name);
        // All files of a Go package are in one folder. If the map knows the folder, no other file
        // can define the name.
        let home = self.folders.get(&go_pkg_of(name)).filter(|_| !package);
        let declared = self.metas.get(package_part(name));
        let declared = declared.and_then(|m| m.signature.strip_prefix("package "));
        let owner = split_member(name).map(|(owner, _)| scip_symbol_ident_and_role(owner).0);
        self.skipped.iter().any(|file| {
            let folder = folder_of(&file.path);
            if home.is_some_and(|home| !home.contains(folder)) {
                return false;
            }
            if has_flag(file, UNREAD) {
                return true;
            }
            // Its folder can also hold tests, which no other package can use, and programs that
            // are a package of their own.
            let other = declared.is_some_and(|d| d.trim() != file.package_name);
            let own = file.package_name.is_empty() || !other;
            if is_go(name) && (file.path.ends_with("_test.go") || !own) {
                return false;
            }
            let in_package = package && go_pkg_of(name).ends_with(folder);
            in_package || may_define(file, owner.as_deref(), &ident)
        })
    }
}

/// What changed between the version a project uses and the new one.
struct Comparison<'a> {
    old: Version<'a>,
    /// Changed and removed names, other than new interface methods.
    changed: BTreeMap<String, Difference>,
    /// Interfaces that ask for more than before.
    grown: BTreeMap<String, Difference>,
    /// Fields that only the signature of their type tells about.
    borrowed: BTreeSet<String>,
}

impl<'a> Comparison<'a> {
    fn new(old: Version<'a>, new: &Version<'a>, new_is_whole: bool) -> Result<Self> {
        let mut changed = BTreeMap::new();
        let mut grown = BTreeMap::new();
        let mut changed_types = BTreeSet::new();
        let renamed = renamed_types(&old, new);
        let includes = Includes::new(old.metas.values());
        for name in old.defined.keys() {
            let before = old.metas.get(name);
            let found = match new.find(name)? {
                Some(found) => Some(found),
                None => split_member(name)
                    .and_then(|(owner, member)| Some(format!("{}{member}", renamed.get(owner)?))),
            };
            let Some(found) = found else {
                let hidden = !new_is_whole || new.may_hide(name);
                let member = split_member(name).is_some();
                let sure = is_go(name) && !hidden && (!member || gone_from(&includes, new, name)?);
                let change = if member {
                    Change::MemberRemoved
                } else {
                    Change::Removed
                };
                let difference = Difference {
                    certain: sure,
                    ..uncertain(change, before, None)
                };
                changed.insert(name.clone(), difference);
                continue;
            };
            let after = new.metas.get(&found);
            let after = after.map(|after| with_old_names(new, after, &renamed));
            let (Some(before), Some(after)) = (before, after.as_ref()) else {
                // A package has no signature to compare.
                if !name.ends_with('/') {
                    let unknown = uncertain(Change::SignatureUnknown, before, None);
                    changed.insert(name.clone(), unknown);
                }
                continue;
            };
            if let Some(change) = compare(&old, before, new, after)? {
                changed.insert(name.clone(), uncertain(change, Some(before), Some(after)));
            }
            let dropped = |t: &String| !after.embedded_types.contains(t);
            if before.embedded_types.iter().any(dropped) {
                changed_types.insert(name.clone());
            }
            if before.kind == INTERFACE && grew(&old, before, new, after) {
                let difference = uncertain(Change::NewMethodRequired, Some(before), Some(after));
                grown.insert(name.clone(), difference);
            }
        }
        for name in changed.keys().chain(grown.keys()) {
            // A lost or changed member changes its type.
            match split_member(name) {
                Some((owner, _)) if !is_go(name) || go_fits_by(&old, name) => {
                    changed_types.insert(owner.to_string());
                }
                Some(_) => {}
                // Whoever doesn't name a renamed type sees no difference.
                None if renamed.contains_key(name) => {}
                None => {
                    changed_types.insert(name.clone());
                }
            }
        }
        let reached = reached_by_types(&old, changed_types);
        let functions = changed.iter_mut().filter(|(name, difference)| {
            is_go(name) && difference.change == Change::SignatureChanged
        });
        for (name, difference) in functions {
            let whole = |v: &Version<'_>| v.metas.get(name).is_some_and(|m| !m.sig_truncated);
            let texts = [&difference.before, &difference.after];
            if !whole(&old) || !whole(new) || texts.iter().any(|t| Function::read(t).is_none()) {
                continue;
            }
            difference.calls = match split_member(name) {
                Some((owner, _)) if same_way_to(&old, new, &includes, owner, name) => {
                    Calls::ShowBreaks
                }
                Some(_) => Calls::SayNothing,
                None if reached.contains(name) => Calls::ShowBreaks,
                None => Calls::Decide,
            };
        }
        for name in reached {
            let meta = old.metas.get(&name);
            let because_of_type = || uncertain(Change::UsesChangedType, meta, None);
            changed.entry(name).or_insert_with(because_of_type);
        }
        let borrowed = compare_borrowed((&old, &includes), new, new_is_whole, &mut changed)?;
        Ok(Self {
            old,
            changed,
            grown,
            borrowed,
        })
    }
}

/// Go types of the old version that only have another name in the new one, and that name. Which
/// type it was meant to be makes no difference: if the two are the same in everything but the name,
/// code that doesn't name them can't tell them apart.
fn renamed_types(old: &Version<'_>, new: &Version<'_>) -> BTreeMap<String, String> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    let only_in = |a: &Version<'_>, b: &Version<'_>| -> Vec<SymbolMeta> {
        let types = a.metas.values().filter(|m| m.join_key.ends_with('#'));
        let types = types.filter(|m| is_go(&m.join_key) && !is_alias(m) && !m.sig_truncated);
        let types = types.filter(|m| !m.signature.is_empty() && !b.has(&m.join_key));
        types.cloned().collect()
    };
    let added = only_in(new, old);
    for gone in only_in(old, new) {
        for added in &added {
            if go_pkg_of(&gone.join_key) != go_pkg_of(&added.join_key) {
                continue;
            }
            let pair = BTreeMap::from([(gone.join_key.clone(), added.join_key.clone())]);
            let same = |before: &SymbolMeta, after: &SymbolMeta| {
                let after = with_old_names(new, after, &pair);
                before.signature == after.signature && before.embedded_types == after.embedded_types
            };
            let members = |v: &Version<'_>, owner: &str| {
                let members = v.members.get(owner).into_iter().flatten();
                let tail = |m: &String| m[owner.len()..].to_string();
                members.map(tail).collect::<BTreeSet<_>>()
            };
            // A member that changed counts as a change of its own.
            if same(&gone, added) && members(old, &gone.join_key) == members(new, &added.join_key) {
                pairs.push((gone.join_key.clone(), added.join_key.clone()));
            }
        }
    }
    let alone = |pair: &(String, String)| {
        let other = |p: &&(String, String)| p.0 == pair.0 || p.1 == pair.1;
        pairs.iter().filter(other).count() == 1
    };
    pairs.iter().filter(|p| alone(p)).cloned().collect()
}

/// `meta` as it reads with the old names of the renamed types.
fn with_old_names(
    new: &Version<'_>,
    meta: &SymbolMeta,
    renamed: &BTreeMap<String, String>,
) -> SymbolMeta {
    let mut meta = meta.clone();
    for (before, after) in renamed {
        for included in &mut meta.embedded_types {
            if included == after {
                included.clone_from(before);
            }
        }
        if go_mentions(new, &meta.signature, after, &meta.join_key) {
            let (ident, _, _) = scip_symbol_ident_and_role(before);
            let mut text = String::new();
            let is_word = |c: char| c.is_alphanumeric() || c == '_' || c == '.';
            for part in meta.signature.split_inclusive(|c| !is_word(c)) {
                let word = part.trim_end_matches(|c| !is_word(c));
                if go_mentions(new, word, after, &meta.join_key) {
                    let kept = word.rfind('.').map_or(0, |at| at + 1);
                    text = text + &word[..kept] + &ident + &part[word.len()..];
                } else {
                    text += part;
                }
            }
            meta.signature = text;
        }
    }
    meta
}

/// Whether nothing takes the place of a Go field or method that the new version doesn't define:
/// neither for its own type, nor for the types of the library that included it.
fn gone_from(old: &Includes, new: &Version<'_>, name: &str) -> Result<bool> {
    let Some((owner, _)) = split_member(name) else {
        return Ok(false);
    };
    let (ident, _, _) = scip_symbol_ident_and_role(name);
    if !new.lacks(owner, &ident)? {
        return Ok(false);
    }
    for (ty, _) in old.including(owner) {
        if !new.lacks(ty, &ident)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether a call of the Go method `name` on a value of some type still means this method: no type of
/// the library got a member of that name, and those that include `owner` are as they were.
fn same_way_to(
    old: &Version<'_>,
    new: &Version<'_>,
    includes: &Includes,
    owner: &str,
    name: &str,
) -> bool {
    let (ident, _, _) = scip_symbol_ident_and_role(name);
    let added = new.metas.iter().any(|(ty, meta)| {
        let mut members = new.members.get(ty).into_iter().flatten();
        let added = members.any(|m| scip_symbol_ident_and_role(m).0 == ident && !old.has(m));
        let lists =
            |m: &SymbolMeta| body(&m.signature).is_some_and(|b| b.own.contains_key(&*ident));
        added || (lists(meta) && !old.metas.get(ty).is_some_and(lists))
    });
    let same = |ty: &str| match (old.metas.get(ty), new.metas.get(ty)) {
        (Some(a), Some(b)) => a.signature == b.signature && !a.sig_truncated && !b.sig_truncated,
        _ => false,
    };
    !added
        && includes
            .including(owner)
            .into_iter()
            .all(|(ty, _)| same(ty))
}

/// Which Go types include which others.
#[derive(Default)]
struct Includes {
    /// Every struct and interface, and how many types it includes. None if there is no telling.
    types: Vec<(String, Option<usize>)>,
    /// The types that include one of this name, by their place in `types`.
    of: BTreeMap<String, Vec<usize>>,
}

impl Includes {
    fn new<'m>(metas: impl Iterator<Item = &'m SymbolMeta>) -> Self {
        let mut includes = Self::default();
        for ty in metas.filter(|m| is_go(&m.join_key) && matches!(m.kind, STRUCT | INTERFACE)) {
            let body = body(&ty.signature).filter(|_| !ty.sig_truncated);
            let count = body.as_ref().map(|b| b.includes.len());
            for included in body.into_iter().flat_map(|b| b.includes) {
                let (_, name) = included_name(included);
                let types = includes.of.entry(name.to_string()).or_default();
                types.push(includes.types.len());
            }
            includes.types.push((ty.join_key.clone(), count));
        }
        includes
    }

    /// The types that include `ty`, or include one that does. Another type with the same short name
    /// counts as well, and so does a type that can't be read.
    fn including(&self, ty: &str) -> Vec<&(String, Option<usize>)> {
        let unread = self.types.iter().enumerate().filter(|(_, t)| t.1.is_none());
        let mut found: BTreeSet<usize> = unread.map(|(at, _)| at).collect();
        let mut queue = vec![scip_symbol_ident_and_role(ty).0];
        while let Some(name) = queue.pop() {
            for &at in self.of.get(&name).into_iter().flatten() {
                if found.insert(at) {
                    queue.push(scip_symbol_ident_and_role(&self.types[at].0).0);
                }
            }
        }
        found.into_iter().map(|at| &self.types[at]).collect()
    }
}

/// With `type A B`, the fields of `B` are fields of `A` too. The map doesn't define them again, but
/// the signature of `A` lists them. Returns these names, and adds the changed ones to `changed`.
fn compare_borrowed(
    (old, includes): (&Version<'_>, &Includes),
    new: &Version<'_>,
    new_is_whole: bool,
    changed: &mut BTreeMap<String, Difference>,
) -> Result<BTreeSet<String>> {
    let mut borrowed = BTreeSet::new();
    let mut found = Vec::new();
    let mut changed_types: BTreeMap<String, Vec<&String>> = BTreeMap::new();
    for name in changed.keys().filter(|n| n.ends_with('#')) {
        let (ident, _, _) = scip_symbol_ident_and_role(name);
        changed_types.entry(ident).or_default().push(name);
    }
    for (owner, before) in &old.metas {
        let Some(fields) = listed_fields(before) else {
            continue;
        };
        let fields: Vec<_> = fields
            .into_iter()
            .map(|(field, ty)| (format!("{owner}{field}."), field, ty))
            .filter(|(name, _, _)| !old.has(name))
            .collect();
        if fields.is_empty() {
            continue;
        }
        let after = new.find(owner)?.and_then(|name| new.metas.get(&name));
        let after = after.and_then(listed_fields);
        for (name, field, ty) in fields {
            let field_now = after.as_ref().map(|fields| fields.get(field).copied());
            let change = match field_now {
                // The type is gone, or it is no longer a struct that can be read.
                None => continue,
                Some(None) => Some(Change::MemberRemoved),
                Some(Some(now)) if now != ty => Some(Change::SignatureChanged),
                _ => {
                    let words = ty.split(|c: char| !(c.is_alphanumeric() || c == '_'));
                    let mut types = words.filter_map(|w| changed_types.get(w)).flatten();
                    let other = types.any(|t| go_mentions(old, ty, t, &name));
                    other.then_some(Change::UsesChangedType)
                }
            };
            if let Some(change) = change {
                let text = |ty: &str| format!("struct field {field} {ty}");
                let removed = change == Change::MemberRemoved;
                let difference = Difference {
                    calls: Calls::SayNothing,
                    change,
                    certain: removed && new_is_whole && gone_from(includes, new, &name)?,
                    gives_another: change == Change::SignatureChanged,
                    before: text(ty),
                    after: field_now.flatten().map(text).unwrap_or_default(),
                };
                found.push((name.clone(), difference));
            }
            borrowed.insert(name);
        }
    }
    changed.extend(found);
    Ok(borrowed)
}

/// The named fields in the signature of a Go struct, and their types. None if it isn't one, or if
/// a part of the signature is missing or not understood.
fn listed_fields(meta: &SymbolMeta) -> Option<BTreeMap<&str, &str>> {
    if !is_go(&meta.join_key) || meta.kind != STRUCT || meta.sig_truncated {
        return None;
    }
    body(&meta.signature).map(|body| body.own)
}

fn uncertain(
    change: Change,
    before: Option<&SymbolMeta>,
    after: Option<&SymbolMeta>,
) -> Difference {
    let text = |m: Option<&SymbolMeta>| m.map(|m| oneline(&m.signature)).unwrap_or_default();
    let (before, after) = (text(before), text(after));
    let gives_another = match change {
        // What a function takes makes no difference to what it gives.
        Change::SignatureChanged => {
            let (old, new) = (Function::read(&before), Function::read(&after));
            old.is_none() || old.map(|f| f.gives) != new.map(|f| f.gives)
        }
        Change::SignatureUnknown | Change::AccessChanged => true,
        _ => false,
    };
    Difference {
        change,
        calls: Calls::SayNothing,
        certain: false,
        gives_another,
        before,
        after,
    }
}

/// Whether a Go type can stop fitting an interface when it loses this member: a method that other
/// packages can call, or a type it includes.
fn go_fits_by(version: &Version<'_>, name: &str) -> bool {
    let (ident, _, _) = scip_symbol_ident_and_role(name);
    let kind = version.metas.get(name).map_or(0, |m| m.kind);
    let method = name.ends_with("().") || matches!(kind, METHOD | INTERFACE_METHOD);
    (method && go_is_exported(&ident)) || go_includes(version, name)
}

/// Whether `name` is a type that a Go struct includes, and not a field with a name of its own.
fn go_includes(version: &Version<'_>, name: &str) -> bool {
    let is_field = version.metas.get(name).is_some_and(|m| m.kind == FIELD);
    let owner = split_member(name).and_then(|(owner, _)| version.metas.get(owner));
    let Some(owner) = owner.filter(|_| is_field) else {
        return false;
    };
    let (ident, _, _) = scip_symbol_ident_and_role(name);
    // If the owner can't be read, it may.
    let body = body(&owner.signature).filter(|_| !owner.sig_truncated);
    body.is_none_or(|b| b.includes.iter().any(|ty| included_name(ty).1 == ident))
}

/// The part of a name that says which package it is in.
fn package_part(name: &str) -> &str {
    name.rfind('/').map_or(name, |at| &name[..=at])
}

/// A project can depend on a type it never names, such as when it passes a function's result to an
/// interface. So a changed type also reaches every name whose signature mentions it, and every type
/// that includes it.
fn reached_by_types(old: &Version<'_>, types: BTreeSet<String>) -> BTreeSet<String> {
    let mut reached = BTreeSet::new();
    let mut queue: Vec<String> = types.into_iter().filter(|t| t.ends_with('#')).collect();
    let mut seen: BTreeSet<String> = queue.iter().cloned().collect();
    if queue.is_empty() {
        return reached;
    }
    // Look up candidate signatures once per pin. Re-scanning every declaration
    // for every changed type makes a large removal quadratic.
    let mut by_word: BTreeMap<String, BTreeSet<&String>> = BTreeMap::new();
    for (name, meta) in &old.metas {
        let shape = shape(meta);
        let go = is_go(name);
        let signature = if go { without_receiver(&shape) } else { &shape };
        for word in
            signature.split(|c: char| !(c.is_alphanumeric() || c == '_' || (!go && c == '$')))
        {
            if !word.is_empty() {
                by_word.entry(word.to_owned()).or_default().insert(name);
            }
        }
        for embedded in &meta.embedded_types {
            by_word
                .entry(scip_symbol_ident_and_role(embedded).0)
                .or_default()
                .insert(name);
        }
    }
    while let Some(ty) = queue.pop() {
        let (ident, _, _) = scip_symbol_ident_and_role(&ty);
        for &name in by_word.get(&ident).into_iter().flatten() {
            if is_go(name) != is_go(&ty) {
                continue;
            }
            let meta = &old.metas[name];
            let includes = meta.embedded_types.contains(&ty);
            let mentions = includes
                || !is_go(name)
                || go_mentions(old, without_receiver(&shape(meta)), &ty, name);
            if *name == ty || !mentions || !reached.insert(name.clone()) {
                continue;
            }
            let owner = match split_member(name) {
                Some(_) if is_go(name) && !go_includes(old, name) => continue,
                Some((owner, _)) => owner,
                None => name.as_str(),
            };
            if owner.ends_with('#') && seen.insert(owner.to_string()) {
                queue.push(owner.to_string());
            }
        }
        reached.insert(ty);
    }
    reached
}

/// Whether the signature of `name` mentions the Go type `ty`: `Config` within its package, and
/// `log.Config` elsewhere.
fn go_mentions(version: &Version<'_>, signature: &str, ty: &str, name: &str) -> bool {
    let (ident, _, _) = scip_symbol_ident_and_role(ty);
    let declared = version
        .metas
        .get(package_part(ty))
        .map(|m| m.signature.as_str());
    let same_package = go_pkg_of(ty) == go_pkg_of(name);
    signature
        .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.'))
        .map(|word| word.trim_start_matches('.'))
        .any(|word| match word.split_once('.') {
            None => same_package && word == ident,
            // Without the package's own name, any package may be meant.
            Some((qualifier, last)) => {
                let named = declared.and_then(|d| d.strip_prefix("package "));
                last == ident && named.is_none_or(|n| n.trim() == qualifier)
            }
        })
}

/// `func (*File).Close() error` without the `func (*File).`
fn without_receiver(signature: &str) -> &str {
    let method = signature.strip_prefix("func (");
    let after = method.and_then(|m| m.split_once(")."));
    after.map_or(signature, |(_, rest)| rest)
}

fn compare(
    old: &Version<'_>,
    before: &SymbolMeta,
    new: &Version<'_>,
    after: &SymbolMeta,
) -> Result<Option<Change>> {
    let access = |m: &SymbolMeta| m.access_modifier.clone();
    if !access(before).is_empty() && !access(after).is_empty() && access(before) != access(after) {
        return Ok(Some(Change::AccessChanged));
    }
    if before.signature.is_empty() || after.signature.is_empty() {
        let same_body = !before.ast_hash.is_empty() && before.ast_hash == after.ast_hash;
        return Ok((!same_body).then_some(Change::SignatureUnknown));
    }
    let go = is_go(&before.join_key);
    let same = || {
        let (before, after) = (shape(before), shape(after));
        // The names of the parameters make no difference.
        let function = |text| Function::read(text).filter(|_| go);
        before == after || function(&before).is_some_and(|f| Some(f) == function(&after))
    };
    if !is_alias(before) && !is_alias(after) && before.kind == after.kind && same() {
        let cut = before.sig_truncated || after.sig_truncated;
        let unclear = cut && (before.ast_hash.is_empty() || before.ast_hash != after.ast_hash);
        return Ok(unclear.then_some(Change::SignatureUnknown));
    }
    if is_alias(before) || is_alias(after) {
        let real = |v: &Version<'_>, m: &SymbolMeta| -> Result<Option<(i32, String)>> {
            let real = v.resolve_type(&m.join_key)?;
            let meta = real.and_then(|name| v.metas.get(&name));
            // The alias and the type it stands for may have different names.
            Ok(meta.map(|m| (m.kind, without_name(&shape(m)))))
        };
        if let (Some(a), Some(b)) = (real(old, before)?, real(new, after)?) {
            if a == b {
                return Ok(None);
            }
        }
    }
    Ok(Some(Change::SignatureChanged))
}

/// Whether the new interface has a member, or embeds a type, that the old one did not.
fn grew(old: &Version<'_>, before: &SymbolMeta, new: &Version<'_>, after: &SymbolMeta) -> bool {
    let tails = |v: &Version<'_>, m: &SymbolMeta| -> BTreeSet<String> {
        let members = v.members.get(&m.join_key).into_iter().flatten();
        members
            .filter_map(|name| split_member(name))
            .map(|(_, tail)| tail.to_string())
            .collect()
    };
    let new_type = |t: &String| !before.embedded_types.contains(t);
    !tails(new, after).is_subset(&tails(old, before)) || after.embedded_types.iter().any(new_type)
}

/// The `at`th field of a symbol or its join key: 1 is the package manager and 2 the package.
fn field(name: &str, at: usize) -> &str {
    name.splitn(4, ' ').nth(at).unwrap_or("")
}

fn is_go(name: &str) -> bool {
    field(name, 1) == "gomod"
}

fn is_alias(meta: &SymbolMeta) -> bool {
    meta.kind == TYPE_ALIAS && is_go(&meta.join_key)
}

/// The last name in `type A = pkg.B`.
fn alias_target(signature: &str) -> Option<String> {
    let (_, target) = signature.split_once('=')?;
    let name = target.trim();
    let name = name.rsplit_once('.').map_or(name, |(_, last)| last);
    Some(name.to_string())
}

/// `Type#` and `member`, for a member of a type.
fn split_member(name: &str) -> Option<(&str, &str)> {
    let at = name.rfind('#')? + 1;
    (at < name.len()).then(|| name.split_at(at))
}

fn oneline(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The part of a signature that code outside the library depends on. The fields and methods in the
/// body of a Go type are compared one by one, and only where a project uses them.
fn shape(meta: &SymbolMeta) -> String {
    let text = oneline(&meta.signature);
    let has_body = is_go(&meta.join_key) && matches!(meta.kind, STRUCT | INTERFACE);
    match text.split_once('{') {
        Some((head, _)) if has_body => head.trim_end().to_string(),
        _ => text,
    }
}

/// `type A string` without the `A`.
fn without_name(shape: &str) -> String {
    let mut words = shape.splitn(3, ' ');
    match (words.next(), words.next(), words.next()) {
        (Some("type"), Some(_), rest) => rest.unwrap_or_default().to_string(),
        _ => shape.to_string(),
    }
}

/// The line of an edge, counted from 0.
fn line_of(edge: &Edge) -> Option<i64> {
    edge.proof["range"][0].as_i64()
}

fn folder_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

fn mentions(file: &SkippedFileRecord, ident: &str) -> bool {
    file.identifiers.iter().any(|i| i == ident)
}

/// Whether a library's file that is not in its map may define a name, or a member of `owner`.
fn may_define(file: &SkippedFileRecord, owner: Option<&str>, ident: &str) -> bool {
    if !mentions(file, ident) {
        return false;
    }
    let Some(defines) = &file.defines else {
        // A method names its type.
        return owner.is_none_or(|owner| mentions(file, owner));
    };
    let defines = |name: &str| defines.iter().any(|d| d == name);
    match owner {
        // The fields of a type are in the file that defines the type.
        Some(owner) => defines(owner) || defines(&format!("{owner}.{ident}")),
        None => defines(ident),
    }
}

fn has_flag(file: &SkippedFileRecord, flag: &str) -> bool {
    file.flags.iter().any(|f| f == flag)
}

/// Whether a project's file that is not in its map may use this name.
fn may_use(file: &SkippedFileRecord, name: &str) -> bool {
    let (ident, member, package) = scip_symbol_ident_and_role(name);
    if is_go(name) && !package && !go_is_exported(&ident) {
        return false;
    }
    let imported = || {
        let library = field(name, 2);
        let inside = format!("{library}/");
        let mut imports = file.imports.iter();
        match is_go(name) {
            true => file.imports.contains(&go_pkg_of(name)),
            false => imports.any(|i| i == library || i.starts_with(&inside)),
        }
    };
    // The list of imports may be incomplete in these files.
    let unsure = || has_flag(file, "parse_error") || has_flag(file, "dynamic_import");
    let named = package || mentions(file, &ident);
    has_flag(file, UNREAD) || (named && (member || imported() || unsure()))
}

/// A name as people write it: `example.org/lib/log.New`, or `index.ts#quote` outside Go.
fn readable(symbol: &str) -> String {
    let descriptor = parse_scip_symbol(symbol).map_or(symbol, |p| p.descriptor);
    let mut path = Vec::new();
    let mut name = String::new();
    let mut part = String::new();
    let mut quoted = false;
    for c in descriptor.chars() {
        match c {
            '`' => quoted = !quoted,
            '/' => path.push(std::mem::take(&mut part)),
            '#' | '.' if !quoted => {
                if !part.is_empty() {
                    if !name.is_empty() {
                        name.push('.');
                    }
                    name.push_str(&std::mem::take(&mut part));
                }
            }
            '(' | ')' if !quoted => {}
            _ => part.push(c),
        }
    }
    let path = path.join("/");
    let separator = if is_go(symbol) { "." } else { "#" };
    match (path.is_empty(), name.is_empty()) {
        (false, false) => format!("{path}{separator}{name}"),
        (false, true) => path,
        _ => name,
    }
}

/// How a library between a project and the changed repository uses a changed name: where it does,
/// and whether that surely breaks it. None if it doesn't, or if its calls still compile.
fn library_use<'a>(
    library: &'a Between,
    difference: &Difference,
    name: &str,
) -> Option<(Option<&'a Place>, bool)> {
    let (ident, member, package) = scip_symbol_ident_and_role(name);
    if !package && !go_is_exported(&ident) {
        return None;
    }
    let path = go_pkg_of(name);
    if !library.reaches.contains(&path) {
        return None;
    }
    // The end of a name says little about a package, so then any such file counts.
    let mut loose = library
        .loose
        .iter()
        .filter(|(n, _)| package || **n == ident);
    let loose = loose.next().map(|(_, at)| (Some(at), false));
    let unread = loose.or((!library.unread.is_empty()).then_some((None, false)));
    if member {
        let place = library.members.get(&ident).map(|at| (Some(at), false));
        return place.or(unread);
    }
    let ident = if package { "" } else { ident.as_str() };
    let uses = library.named.iter();
    let uses: Vec<_> = uses
        .filter(|u| u.package == path && u.name == ident)
        .collect();
    let Some(first) = uses.first() else {
        return unread;
    };
    if difference.calls == Calls::SayNothing {
        let sure = uses.iter().find(|u| u.sure && difference.certain);
        return Some((Some(&sure.unwrap_or(first).at), sure.is_some()));
    }
    let functions = Function::read(&difference.before).zip(Function::read(&difference.after));
    let compiles = |call: &Option<_>| {
        let (old, new) = functions.as_ref()?;
        still_compiles(old, new, call.as_ref()?)
    };
    if let Some(broken) = uses
        .iter()
        .find(|u| u.sure && compiles(&u.call) == Some(false))
    {
        return Some((Some(&broken.at), true));
    }
    let fine = |call| difference.calls == Calls::Decide && compiles(call) == Some(true);
    let open = uses.iter().find(|u| !fine(&u.call));
    open.map(|u| (Some(&u.at), false)).or(unread)
}

/// The Go modules that need care when they sit between a project and the changed repository.
struct Along<'a> {
    /// Those of the changed repository. They get the new version, not the one that was read.
    changed: &'a BTreeSet<PackageKey>,
    /// Those that the project gets a newer version of along with the change. What is known about
    /// the version it uses now makes nothing certain about the new one.
    moving: BTreeSet<PackageKey>,
    /// Those of loaded repositories that the caller may not see.
    hidden: &'a BTreeSet<String>,
}

/// Changed names that reach a project through libraries it uses, and whether each surely breaks it.
struct Through {
    names: Vec<(Value, bool)>,
    /// Whether a library that the caller may not see was left out.
    left_out: bool,
}

fn through_libraries(
    facts: &FactFile,
    comparison: &Comparison<'_>,
    along: &Along<'_>,
) -> Result<Option<Through>> {
    let Some(between) = facts.between()? else {
        return Ok(None);
    };
    let has = |keys: &BTreeSet<PackageKey>, module: &String| {
        keys.iter()
            .any(|(_, manager, name)| manager == "gomod" && name == module)
    };
    let between: Vec<&Between> = between
        .iter()
        .filter(|b| !has(&comparison.old.packages, &b.library))
        .filter(|b| !has(along.changed, &b.library))
        .collect();
    let mut found = Through {
        names: Vec::new(),
        left_out: false,
    };
    let changes = comparison.changed.iter().chain(&comparison.grown);
    for (name, difference) in changes.filter(|(name, _)| is_go(name)) {
        let mut libraries: BTreeMap<(&str, &str), (Option<&Place>, bool)> = BTreeMap::new();
        for library in &between {
            let Some((place, certain)) = library_use(library, difference, name) else {
                continue;
            };
            if along.hidden.contains(&library.library) {
                found.left_out = true;
                continue;
            }
            let certain = certain && !has(&along.moving, &library.library);
            let known = libraries
                .entry((&library.library, &library.version))
                .or_insert((place, certain));
            if certain && !known.1 {
                *known = (place, true);
            }
        }
        if libraries.is_empty() {
            continue;
        }
        let certain = libraries.values().any(|(_, certain)| *certain);
        let mut entry = name_json(difference, certain, &[]);
        let symbol = comparison.old.metas.get(name).map_or(name, |m| &m.symbol);
        entry["name"] = json!(readable(symbol));
        entry["symbol"] = json!(symbol);
        // Its own files say nothing about this.
        entry[ALL_FILES] = Value::Null;
        for key in ["uses", "used_at"] {
            entry.as_object_mut().map(|fields| fields.remove(key));
        }
        let sure_first = |(_, (_, certain)): &(_, (_, bool))| !*certain;
        let mut libraries: Vec<_> = libraries.into_iter().collect();
        libraries.sort_by_key(sure_first);
        entry["through"] = libraries
            .into_iter()
            .take(PLACES)
            .map(|((library, version), (place, certain))| {
                json!({
                    "library": library, "version": version, "certain": certain, "used_at": place,
                })
            })
            .collect();
        found.names.push((entry, certain));
    }
    Ok(Some(found))
}

/// Everything found out about one target of one project.
#[derive(Default)]
struct Finding {
    names: Vec<Value>,
    certain: bool,
    possible: bool,
    gaps: Vec<Gap>,
    truncated: bool,
    /// The project's files that its map leaves out, and whether they may use a changed name.
    outside: BTreeMap<String, bool>,
}

fn check_project(
    w: &Investigation<'_>,
    row: &Value,
    batch: &str,
    comparison: &Comparison<'_>,
    along: &Along<'_>,
    room: &mut usize,
) -> Result<Finding> {
    let facts = w.store.facts(batch)?;
    let project = row["repo"].as_str().unwrap_or("");
    let gap = |code, detail| Finding {
        gaps: vec![Gap::new(code, project, detail)],
        ..Finding::default()
    };
    if comparison.old.defined.is_empty() || !comparison.old.complete {
        return Ok(gap(
            "UNVERIFIED_BINDING",
            "incomplete provider map at pinned commit",
        ));
    }
    if facts
        .package_versions()
        .iter()
        .any(|(pkg, versions)| comparison.old.packages.contains(pkg) && versions.len() > 1)
    {
        return Ok(gap(
            "AMBIGUOUS_VERSION",
            "multiple versions of the pinned package in this target",
        ));
    }
    let ours = |symbol: &str| {
        parse_scip_symbol(symbol).is_some_and(|s| {
            comparison
                .old
                .packages
                .iter()
                .any(|(scheme, manager, package)| {
                    scheme == s.scheme && manager == s.manager && package == s.package_name
                })
        })
    };
    let mut wanted = Vec::new();
    let mut unknown = Vec::new();
    for symbol in facts.symbols().filter(|s| ours(s)) {
        let name = symbol_join_key(symbol);
        if comparison.changed.contains_key(&name) || comparison.grown.contains_key(&name) {
            wanted.push(name);
        } else if !comparison.old.has(&name) && !comparison.borrowed.contains(&name) {
            unknown.push(name);
        }
    }
    let uses = |names: &[String], kind: &str| -> Result<BTreeMap<String, Vec<Edge>>> {
        let mut found: BTreeMap<String, Vec<Edge>> = BTreeMap::new();
        for edge in facts.lookup(names, true, Some(&[kind]))? {
            if edge_allowed(&edge, &w.scope, &w.denied_nodes) {
                let name = symbol_join_key(&edge.dst);
                found.entry(name).or_default().push(edge);
            }
        }
        Ok(found)
    };
    let mut finding = Finding::default();
    match through_libraries(&facts, comparison, along)? {
        Some(found) => {
            if found.left_out {
                let detail = "external dependency outside caller grant scope";
                let gap = Gap::new("UNVERIFIED_BINDING", project, detail);
                finding.gaps.push(gap);
            }
            for (name, certain) in found.names {
                finding.certain |= certain;
                finding.possible = true;
                if *room == 0 {
                    finding.truncated = true;
                } else {
                    *room -= 1;
                    finding.names.push(name);
                }
            }
        }
        None if facts.metadata().indexer == "scip-go" => {
            let detail = "the other libraries it uses were not looked at, and one of them may use \
                          what changed. `linchpin load` does that";
            finding
                .gaps
                .push(Gap::new("UNVERIFIED_BINDING", project, detail));
        }
        None => {}
    }
    let mut add = |difference: &Difference, certain, edges: &[Edge], finding: &mut Finding| {
        if *room == 0 {
            finding.truncated = true;
        } else {
            *room -= 1;
            finding.names.push(name_json(difference, certain, edges));
        }
        finding.certain |= certain;
        finding.possible = true;
    };
    let references = uses(&wanted, "references")?;
    let used = |name: &String| comparison.changed.get(name);
    let other_values = references.keys().filter_map(used).any(|d| d.gives_another);
    let mut outside = Vec::new();
    for file in facts.skipped_files() {
        let node = crate::model::file_id(project, &file.path)?;
        if crate::engine::node_allowed(&node, &w.scope, &w.denied_nodes) {
            let names = comparison.changed.keys().chain(comparison.grown.keys());
            outside.push((
                node,
                file,
                names.filter(|n| may_use(file, n)).collect::<Vec<_>>(),
            ));
        }
    }
    let called = |name: &&String| used(name).is_some_and(|d| d.calls != Calls::SayNothing);
    let calls = references.iter().filter(|(name, _)| called(name));
    let mut paths: BTreeSet<String> = calls
        .flat_map(|(_, edges)| edges)
        .filter_map(|edge| Some(split_file_id(&edge.src)?.1))
        .collect();
    let only_members = |names: &[&String]| {
        !names.is_empty() && names.iter().all(|n| is_go(n) && split_member(n).is_some())
    };
    let readable = outside.iter().filter(|(_, _, names)| only_members(names));
    paths.extend(readable.map(|(_, file, _)| file.path.clone()));
    let commit = row["commit"].as_str().unwrap_or("");
    let texts = read_files(w.store, project, commit, &paths)?;
    let texts: Vec<(String, String)> = texts.into_iter().collect();
    let sources = in_parallel(&texts, cores(), |(path, text)| {
        Some((path.clone(), Source::read(text.clone())?))
    });
    let sources: BTreeMap<String, Source> = sources.into_iter().flatten().collect();
    let mut includes = None;
    for (name, edges) in references {
        let Some(difference) = comparison.changed.get(&name) else {
            continue;
        };
        if difference.calls != Calls::SayNothing {
            let checked = edges
                .into_iter()
                .map(|e| (call_compiles(difference, &name, &e, &sources), e));
            let checked: Vec<(Option<bool>, Edge)> = checked.collect();
            let breaks = checked.iter().any(|(compiles, _)| *compiles == Some(false));
            // With a method, it matters whether `x` in `x.Name()` is still of the same type.
            let certain = breaks && (split_member(&name).is_none() || !other_values);
            let decide = difference.calls == Calls::Decide;
            let open = checked
                .into_iter()
                .filter(|(compiles, _)| !decide || *compiles != Some(true));
            let open: Vec<Edge> = open.map(|(_, edge)| edge).collect();
            if !open.is_empty() {
                add(difference, certain, &open, &mut finding);
            }
            continue;
        }
        let certain = match split_member(&name) {
            // `x.Name` still works if `x` is of another type by now, or of a type of the project
            // that also gets a `Name` elsewhere.
            Some((owner, _)) if difference.certain && !other_values => {
                let includes = match &mut includes {
                    Some(includes) => includes,
                    None => includes.insert(Includes::new(facts.symbol_metas()?.iter())),
                };
                let mut own = includes.including(owner).into_iter();
                own.all(|(_, count)| *count == Some(1))
            }
            Some(_) => false,
            None => difference.certain,
        };
        add(difference, certain, &edges, &mut finding);
    }
    for (name, edges) in uses(&wanted, "implements")? {
        // An existing method can change its signature without adding a
        // requirement. A removed requirement alone does not break implementers.
        let changed = comparison.changed.get(&name).filter(|d| {
            matches!(
                d.change,
                Change::SignatureChanged | Change::SignatureUnknown | Change::AccessChanged
            )
        });
        if let Some(difference) = comparison.grown.get(&name).or(changed) {
            add(difference, false, &edges, &mut finding);
        }
    }
    for edges in uses(&unknown, "references")?.into_values() {
        let Some(edge) = edges.into_iter().next() else {
            continue;
        };
        let detail = "absent at the pinned commit, so it could not be compared";
        finding
            .gaps
            .push(Gap::new("UNINDEXED_SYMBOL", edge.dst, detail));
    }
    let mut variables = None;
    for (node, file, names) in outside {
        let source = sources.get(&file.path).filter(|_| only_members(&names));
        let may = has_flag(file, UNREAD)
            || match source {
                None => !names.is_empty(),
                Some(source) => {
                    let variables = variables.get_or_insert_with(|| variables_in(&facts));
                    let members = source.members(variables);
                    names
                        .iter()
                        .any(|n| members.contains(&*scip_symbol_ident_and_role(n).0))
                }
            };
        finding.outside.insert(node.clone(), may);
        if may {
            let detail = format!("skipped file may use a changed name: {}", file.path);
            finding
                .gaps
                .push(Gap::new("SKIPPED_FILE_MATCH", node, detail));
        }
    }
    Ok(finding)
}

/// Whether the call at this reference still compiles. None if the text of the file doesn't say.
fn call_compiles(
    difference: &Difference,
    name: &str,
    edge: &Edge,
    sources: &BTreeMap<String, Source>,
) -> Option<bool> {
    let old = Function::read(&difference.before)?;
    let new = Function::read(&difference.after)?;
    let source = sources.get(&split_file_id(&edge.src)?.1)?;
    let at = |i: usize| usize::try_from(edge.proof["range"][i].as_i64()?).ok();
    let (ident, _, _) = scip_symbol_ident_and_role(name);
    still_compiles(&old, &new, &source.call(&ident, at(0)?, at(1)?)?)
}

/// The names of all variables in the packages that a map knows.
fn variables_in(facts: &FactFile) -> BTreeSet<String> {
    let names = facts.symbols().map(symbol_join_key);
    let variables = names.filter(|n| n.ends_with('.') && !n.ends_with(").") && !n.contains('#'));
    variables
        .map(|n| scip_symbol_ident_and_role(&n).0)
        .collect()
}

fn name_json(difference: &Difference, certain: bool, edges: &[Edge]) -> Value {
    let symbol = edges.first().map_or("", |e| e.dst.as_str());
    let mut places: BTreeSet<(String, Option<i64>)> = BTreeSet::new();
    let mut types: BTreeSet<String> = BTreeSet::new();
    // An `implements` link says which type, and not where, so then there is no list.
    let files = edges.iter().map(|edge| Some(split_file_id(&edge.src)?.1));
    let files: Option<BTreeSet<String>> = files.collect();
    for edge in edges {
        if edge.kind == "implements" {
            types.insert(readable(&edge.src));
        } else if let Some((_, path)) = split_file_id(&edge.src) {
            places.insert((path, line_of(edge).map(|line| line + 1)));
        }
    }
    let mut out = json!({
        "name": readable(symbol),
        "symbol": symbol,
        "change": difference.change.as_str(),
        "certain": certain,
        "uses": edges.len(),
        ALL_FILES: files,
    });
    if types.is_empty() {
        let first = places.into_iter().take(PLACES);
        out["used_at"] = first
            .map(|(file, line)| json!({"file": file, "line": line}))
            .collect();
    } else {
        out["implemented_by"] = types.into_iter().take(PLACES).collect();
    }
    for (key, text) in [("before", &difference.before), ("after", &difference.after)] {
        if !text.is_empty() {
            out[key] = json!(text);
        }
    }
    out
}

/// Compares every project in `view` that uses `repo` at the version it uses now with the version
/// of `repo` in the view.
pub fn breaks(
    store: &dyn Store,
    view: &str,
    repo: &str,
    limit: usize,
    scope: &AuthorizedScope,
) -> Result<Value> {
    check_bounds(1, limit)?;
    let mut w = Investigation::open(store, view, limit, scope)?;
    let repo = w.names.key(repo);
    let mut result = assess(&mut w, &repo)?.append_to(w.summary());
    result["repo"] = json!(repo);
    Ok(w.names.render(result))
}

/// What the comparison looked at.
#[derive(Default)]
struct Checked {
    compared: usize,
    outside: BTreeMap<String, bool>,
}

impl Checked {
    /// `compiled` projects were in doubt, and Go settled some of them.
    fn to_json(&self, compiled: usize, settled: usize) -> Value {
        let may_use = self.outside.values().filter(|may| **may).count();
        let files = self.outside.len();
        let compiler = match compiled {
            0 => "No compiler was run.".to_string(),
            n => format!("Compiled with Go because that left a doubt: {n}. Settled: {settled}."),
        };
        let note = format!(
            "Projects compared with the new version, each from the version it uses now: {}. \
             Names and signatures were compared. {compiler}{}",
            self.compared,
            outside_note(files, may_use, "the changed names"),
        );
        json!({
            "compared": self.compared,
            "compiled": compiled,
            "files_outside_maps": files,
            "may_use_a_changed_name": may_use,
            "note": note,
        })
    }
}

/// Take out of an entry what only further checks need.
pub(crate) fn hide_files(entry: &mut Value) {
    let names = entry.get_mut("names").and_then(Value::as_array_mut);
    for name in names.into_iter().flatten().filter_map(Value::as_object_mut) {
        name.remove(ALL_FILES);
    }
}

pub(crate) struct Assessment {
    commit: Value,
    checked: Checked,
    lists: BTreeMap<&'static str, Vec<Value>>,
    /// Repositories and targets where something could not be compared.
    unsure: BTreeSet<(String, String)>,
}

/// The repository and target that an entry of an assessment is about.
pub(crate) fn project(entry: &Value) -> (String, String) {
    let text = |key: &str| entry[key].as_str().unwrap_or("").to_string();
    (text("repo"), text("target"))
}

impl Assessment {
    /// Every project, with the list it is in.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (&'static str, &Value)> {
        let lists = self.lists.iter();
        lists.flat_map(|(list, rows)| rows.iter().map(|row| (*list, row)))
    }

    pub(crate) fn is_unsure(&self, entry: &Value) -> bool {
        self.unsure.contains(&project(entry))
    }

    pub(crate) fn checked(&self, compiled: usize, settled: usize) -> Value {
        self.checked.to_json(compiled, settled)
    }

    /// Keep the walk for immediate dependencies. For verified upgrades, a
    /// build warning requires evidence at the consumer's own pin. A project
    /// can have several targets, so a compatible one cannot clear another.
    pub(crate) fn refine(&self, builds: &mut BTreeSet<String>, unchanged: impl Fn(&str) -> bool) {
        let mut compared = BTreeSet::new();
        let mut immediate = BTreeSet::new();
        let mut risks = BTreeSet::new();
        for (&status, rows) in &self.lists {
            for row in rows {
                let Some(repo) = row["repo"].as_str() else {
                    continue;
                };
                // A rollback can reach callers that were already on its target
                // in both views. Only suppress the walk if their inputs stayed
                // identical. A newly advanced pin still needs the ordinary walk.
                if row["uses_commit"].is_string() || (status == "up_to_date" && unchanged(repo)) {
                    compared.insert(repo);
                } else {
                    immediate.insert(repo);
                }
                if matches!(status, "breaks" | "may_break") {
                    risks.insert(repo.to_owned());
                }
            }
        }
        builds.retain(|r| !compared.contains(r.as_str()) || immediate.contains(r.as_str()));
        builds.extend(risks);
    }

    pub(crate) fn append_to(mut self, mut result: Value) -> Value {
        result["commit"] = self.commit;
        result["checked"] = self.checked.to_json(0, 0);
        for key in [
            "breaks",
            "may_break",
            "not_checked",
            "immediate",
            "no_break_found",
            "up_to_date",
        ] {
            let mut rows = self.lists.remove(key).unwrap_or_default();
            rows.iter_mut().for_each(hide_files);
            result[key] = Value::Array(rows);
        }
        result
    }
}

/// Share the head investigation, including its pin cache and any newly discovered gaps, with diff.
/// Return internal repository keys until the outermost answer is rendered.
pub(crate) fn assess(w: &mut Investigation<'_>, repo: &str) -> Result<Assessment> {
    let limit = w.limit;
    let library = w.repos.get(&repo_id(repo)?).cloned().unwrap_or_default();
    let mut found = Assessment {
        commit: library.first().map_or(Value::Null, |r| r["commit"].clone()),
        checked: Checked::default(),
        lists: BTreeMap::new(),
        unsure: BTreeSet::new(),
    };
    if library.is_empty() {
        let detail = "repository missing from view";
        w.gaps.insert(Gap::new("UNINDEXED", repo, detail));
    } else {
        let new = Version::load(w, &library)?;
        let whole = new.complete && !new.defined.is_empty();
        if new.defined.is_empty()
            && new.complete
            && w.kept_rows
                .iter()
                .any(|r| Investigation::find_pin_key_for_provider(r, repo).is_some())
        {
            w.gaps.insert(Gap::new(
                "UNINDEXED_SYMBOL",
                repo,
                "no provider definitions to compare",
            ));
        }
        let mut comparisons = Comparisons {
            hidden: hidden_modules(w)?,
            ..Comparisons::default()
        };
        // The existing directory can skip unrelated, unpinned batches. Explicit
        // pins must always be checked, including packages absent from head.
        let names: Vec<String> = new.defined.keys().cloned().collect();
        let candidates = w.store.candidates(&w.scip_batches, &names, true)?;
        let candidates: BTreeSet<_> = candidates.iter().map(String::as_str).collect();
        let mut room = limit;
        // Do not copy the file checksums and source metadata of every consumer.
        for i in 0..w.kept_rows.len() {
            let row = &w.kept_rows[i];
            if is_evidence_row(row) {
                continue;
            }
            let pinned = Investigation::find_pin_key_for_provider(row, repo).is_some();
            // Modules of one repo use each other as they are now, unless a pin says otherwise.
            if row["repo"].as_str() == Some(repo) && !pinned {
                continue;
            }
            if !row["batch"]
                .as_str()
                .is_some_and(|b| candidates.contains(b))
                && !pinned
            {
                continue;
            }
            let row: Value = [
                "repo", "commit", "target", "batch", "status", "pins", "gaps",
            ]
            .into_iter()
            .map(|k| (k.to_owned(), row[k].clone()))
            .collect();
            check_row(
                w,
                &row,
                repo,
                (&new, whole),
                &mut comparisons,
                &mut room,
                &mut found,
            )?;
        }
    }
    Ok(found)
}

fn hidden_modules(w: &Investigation<'_>) -> Result<BTreeSet<String>> {
    if w.scope.is_unrestricted() {
        return Ok(BTreeSet::new());
    }
    let view = w.store.view(&w.name)?;
    let rows = view["targets"].as_array().into_iter().flatten();
    let hidden = rows.filter(|row| {
        row["repo"]
            .as_str()
            .is_some_and(|r| !w.scope.allows_repo(r))
    });
    Ok(hidden
        .filter_map(|row| row["go_module"].as_str().map(String::from))
        .collect())
}

/// The names of `repo` that two views define in different ways, as join keys.
pub(crate) fn changed_names<'a>(
    before: &Investigation<'a>,
    after: &Investigation<'a>,
    repo: &str,
) -> Result<BTreeSet<String>> {
    let repo = repo_id(repo)?;
    let rows = |w: &Investigation<'_>| w.repos.get(&repo).cloned().unwrap_or_default();
    let new = Version::load(after, &rows(after))?;
    // Whether the new map is whole changes how certain a difference is, not which there are.
    let changes = Comparison::new(Version::load(before, &rows(before))?, &new, true)?;
    let names = changes.changed.into_keys();
    Ok(names.chain(changes.grown.into_keys()).collect())
}

/// Work that is the same for every project.
#[derive(Default)]
struct Comparisons<'a> {
    /// Two versions of a repository, by its key and their commits.
    done: BTreeMap<(String, String, String), Comparison<'a>>,
    /// The packages that a commit of a repository defines, and their versions.
    packages: BTreeMap<(String, String), PackageVersionsMap>,
    /// The Go modules of loaded repositories that the caller may not see.
    hidden: BTreeSet<String>,
}

/// Another library that a project also gets a newer version of when it moves to the new version of
/// the library it was asked about.
struct Moved {
    repo: String,
    from: String,
    to: String,
}

fn exact_commit(pin: Option<(String, String)>) -> Option<(String, String)> {
    let (key, raw) = pin?;
    match crate::model::parse_pin_spec(&key, &raw) {
        Ok(crate::model::PinSpec::ExactCommit { repo, sha }) => Some((repo, sha)),
        _ => None,
    }
}

/// Its three numbers, whether it is a full release, and the rest.
type GoVersion<'a> = ([u64; 3], bool, &'a str);

/// `v1.2.3` as something that sorts in the order of releases. A version made from a commit holds
/// the time of the commit, so it sorts as well.
fn go_version(text: &str) -> Option<GoVersion<'_>> {
    let text = text.strip_prefix('v')?;
    let text = text.split_once('+').map_or(text, |(version, _)| version);
    let (numbers, early) = text.split_once('-').unwrap_or((text, ""));
    let mut parts = numbers.split('.').map(|n| n.parse().ok());
    let numbers = [parts.next()??, parts.next()??, parts.next()??];
    parts
        .next()
        .is_none()
        .then_some((numbers, early.is_empty(), early))
}

/// Whether a build that has both of these sets of versions uses one of the second set. None if
/// there is no telling.
fn moves_up(ours: &BTreeSet<String>, theirs: &BTreeSet<String>) -> Option<bool> {
    fn newest(versions: &BTreeSet<String>) -> Option<GoVersion<'_>> {
        let all: Option<Vec<_>> = versions.iter().map(|v| go_version(v)).collect();
        all?.into_iter().max()
    }
    Some(newest(theirs)? > newest(ours)?)
}

/// A Go build has one version of each module: the newest that anything in it asks for. So moving
/// to a new version of a library also moves the project to what that version uses, if it is newer.
fn also_moved<'a>(
    w: &mut Investigation<'a>,
    row: &Value,
    batch: &str,
    library: &str,
    new: &Version<'a>,
    comparisons: &mut Comparisons<'a>,
) -> Result<Vec<Moved>> {
    let facts = w.store.facts(batch)?;
    let ours = facts.package_versions();
    let mut moved = BTreeMap::new();
    let used = |module: &Module, wanted: &dyn Fn(&PackageKey) -> bool| {
        let mut packages = module.packages.keys();
        packages.any(|p| p.1 == "gomod" && wanted(p))
    };
    // A project that uses the library only through others doesn't say which module it gets.
    let own = |p: &PackageKey| ours.contains_key(p);
    let through_others = !new.modules.iter().any(|module| used(module, &own));
    for module in &new.modules {
        if !used(module, &|p| through_others || own(p)) {
            continue;
        }
        let facts = w.store.facts(&module.batch)?;
        let theirs = facts.package_versions();
        for (key, raw) in module.pins.as_object().into_iter().flatten() {
            let pin = raw.as_str().map(|raw| (key.clone(), raw.to_string()));
            let Some((repo, to)) = exact_commit(pin).filter(|(repo, _)| repo != library) else {
                continue;
            };
            let pin = Investigation::find_pin_key_for_provider(row, &repo);
            let Some((_, from)) = exact_commit(pin).filter(|(_, from)| *from != to) else {
                continue;
            };
            let key = (repo.clone(), to.clone());
            if !comparisons.packages.contains_key(&key) {
                let rows = w.resolve_historical_targets(&repo, &to)?;
                let modules = Version::load(w, &rows)?.modules;
                let packages = modules.into_iter().flat_map(|m| m.packages).collect();
                comparisons.packages.insert(key.clone(), packages);
            }
            // Without its map, there is no telling what the project uses.
            let packages = &comparisons.packages[&key];
            let moves = packages.is_empty()
                || packages.iter().any(|(package, own)| {
                    let theirs = theirs.get(package).unwrap_or(own);
                    ours.get(package)
                        .is_some_and(|ours| moves_up(ours, theirs) != Some(false))
                });
            if moves {
                moved.insert((repo.clone(), to.clone()), Moved { repo, from, to });
            }
        }
    }
    Ok(moved.into_values().collect())
}

/// Checks a project against the new version of a library that moves along.
fn check_moved<'a>(
    w: &mut Investigation<'a>,
    row: &Value,
    batch: &str,
    (library, changed): (&str, &BTreeSet<PackageKey>),
    moved: &Moved,
    comparisons: &mut Comparisons<'a>,
    room: &mut usize,
) -> Result<Finding> {
    let project = row["repo"].as_str().unwrap_or("");
    let key = (moved.repo.clone(), moved.from.clone(), moved.to.clone());
    if !comparisons.done.contains_key(&key) {
        let rows = w.resolve_historical_targets(&moved.repo, &moved.to)?;
        let new = Version::load(w, &rows)?;
        if new.defined.is_empty() || !new.complete {
            let detail = format!(
                "{project} moves to commit {} of this library along with {library}, and that \
                 commit is not loaded in full",
                moved.to
            );
            return Ok(Finding {
                gaps: vec![Gap::new("UNINDEXED", &moved.repo, detail)],
                ..Finding::default()
            });
        }
        let rows = w.resolve_historical_targets(&moved.repo, &moved.from)?;
        let old = Version::load(w, &rows)?;
        let comparison = Comparison::new(old, &new, true)?;
        comparisons.done.insert(key.clone(), comparison);
    }
    let along = Along {
        changed,
        moving: BTreeSet::new(),
        hidden: &comparisons.hidden,
    };
    check_project(w, row, batch, &comparisons.done[&key], &along, room)
}

impl Finding {
    fn add(&mut self, more: Finding) {
        self.names.extend(more.names);
        self.gaps.extend(more.gaps);
        self.certain |= more.certain;
        self.possible |= more.possible;
        self.truncated |= more.truncated;
        for (file, may) in more.outside {
            *self.outside.entry(file).or_default() |= may;
        }
    }
}

fn check_row<'a>(
    w: &mut Investigation<'a>,
    row: &Value,
    library: &str,
    (new, whole): (&Version<'a>, bool),
    comparisons: &mut Comparisons<'a>,
    room: &mut usize,
    found: &mut Assessment,
) -> Result<()> {
    let project = row["repo"].as_str().unwrap_or("");
    let batch = row["batch"].as_str();
    let batch = batch.filter(|_| row["status"].as_str() == Some("indexed"));
    let pin = Investigation::find_pin_key_for_provider(row, library);
    let mut entry = json!({"repo": project, "target": row["target"]});
    if pin.is_none() {
        // Without a map, nothing says that this project uses the library. The view already
        // reports the missing map.
        let Some(id) = batch else {
            return Ok(());
        };
        let used = w.store.facts(id)?;
        if !used
            .package_versions()
            .keys()
            .any(|package| new.packages.contains(package))
        {
            return Ok(());
        }
    }
    let (key, raw) = match &pin {
        Some((key, raw)) => (key.as_str(), Some(raw.as_str())),
        None => (library, None),
    };
    let list = match w.check_pin_binding(project, key, raw)? {
        PinBindingStatus::Unverified { .. } => "not_checked",
        PinBindingStatus::Immediate if batch.is_none() || !whole => "not_checked",
        PinBindingStatus::Immediate => {
            match raw.and_then(|s| crate::model::parse_pin_spec(key, s).ok()) {
                Some(crate::model::PinSpec::ExactCommit { .. }) => "up_to_date",
                _ => "immediate",
            }
        }
        PinBindingStatus::VerifiedAtPinnedCommit { pinned_sha, .. } => {
            entry["uses_commit"] = json!(pinned_sha);
            if let Some(id) = batch {
                let key = (library.to_string(), pinned_sha.clone(), String::new());
                if !comparisons.done.contains_key(&key) {
                    let rows = w.resolve_historical_targets(library, &pinned_sha)?;
                    let old = Version::load(w, &rows)?;
                    let comparison = Comparison::new(old, new, whole)?;
                    comparisons.done.insert(key.clone(), comparison);
                }
                let old_complete = comparisons.done[&key].old.complete;
                let all_moved = also_moved(w, row, id, library, new, comparisons)?;
                let moving = all_moved
                    .iter()
                    .filter_map(|m| comparisons.packages.get(&(m.repo.clone(), m.to.clone())))
                    .flat_map(|packages| packages.keys().cloned())
                    .collect();
                let along = Along {
                    changed: &new.packages,
                    moving,
                    hidden: &comparisons.hidden,
                };
                let comparison = &comparisons.done[&key];
                let mut finding = check_project(w, row, id, comparison, &along, room)?;
                let mut also = Vec::new();
                for moved in all_moved {
                    if !w.scope.allows_repo(&moved.repo) {
                        let detail = "external dependency outside caller grant scope";
                        let gap = Gap::new("UNVERIFIED_BINDING", project, detail);
                        finding.gaps.push(gap);
                        continue;
                    }
                    let library = (library, &new.packages);
                    finding.add(check_moved(w, row, id, library, &moved, comparisons, room)?);
                    also.push(json!({
                        "repo": moved.repo, "uses_commit": moved.from, "moves_to": moved.to,
                    }));
                }
                if !also.is_empty() {
                    entry["also_moves"] = json!(also);
                }
                let complete =
                    EpistemicCoverage::from_state(finding.gaps.is_empty(), finding.truncated);
                let sure = complete.is_complete() && whole && old_complete && row_complete(row);
                if !sure {
                    found.unsure.insert(self::project(row));
                }
                w.gaps.extend(finding.gaps);
                found.checked.compared += 1;
                found.checked.outside.extend(finding.outside);
                w.truncated |= finding.truncated;
                let list = if finding.certain {
                    "breaks"
                } else if finding.possible {
                    "may_break"
                } else if sure {
                    "no_break_found"
                } else {
                    "not_checked"
                };
                if !finding.names.is_empty() {
                    entry["names"] = json!(finding.names);
                }
                list
            } else {
                "not_checked"
            }
        }
    };
    found.lists.entry(list).or_default().push(entry);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_safe_pin_only_clears_walk_results_for_the_targets_it_covers() {
        let assessment = Assessment {
            checked: Checked::default(),
            commit: json!("head"),
            unsure: BTreeSet::new(),
            lists: BTreeMap::from([
                (
                    "no_break_found",
                    vec![
                        json!({"repo":"safe", "target":"linux", "uses_commit":"old"}),
                        json!({"repo":"mixed", "target":"linux", "uses_commit":"old"}),
                    ],
                ),
                ("immediate", vec![json!({"repo":"mixed", "target":"macos"})]),
            ]),
        };
        let mut builds = BTreeSet::from(["safe".into(), "mixed".into(), "transitive".into()]);
        assessment.refine(&mut builds, |_| true);
        assert_eq!(
            builds,
            BTreeSet::from(["mixed".into(), "transitive".into()])
        );
    }
}

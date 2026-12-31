//! Linchpin 0.11.0 CLI: single JSON document on stdout.
//! Exit 0 success, 1 failure/I/O, 2 usage, 3 incomplete evidence (unindexed target/pinned commit, unpinned range, missing impl link, skipped file match) or presubmit fallback.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use clap::{Parser, Subcommand};
use linchpin::activity::{run_activity, ActivityRequest, GitHub};
use linchpin::api::{create_router, AppState};
use linchpin::auth::{AuthorizedScope, GrantPolicy, MetricsRegistry, WeightedFairQueue};
use linchpin::checks::{load_plan, read_results, run_selected};
use linchpin::draft::{breaks, BreaksOptions};
use linchpin::engine::{diff, open_store, open_store_readonly, query, scoped_view, QueryRequest};
use linchpin::ingestion::ingest;
use linchpin::load::{load, LoadOptions};
use linchpin::mcp::run_stdio_mcp;
use linchpin::model::{env_get, LinchpinError, Operation, Result};
use linchpin::oracle::{run_oracle, OracleOptions};
use linchpin::presubmit::{run_presubmit, PresubmitRequest};
use linchpin::primitives::{
    bisect, capsule, overlay, wave, CapsuleOptions, OverlayOptions, WaveOptions,
};
use linchpin::ratchet;
use linchpin::release::{
    replay, verify_argo_rollout, verify_pr, ArgoRolloutOptions, ReplayOptions, VerifyPrOptions,
};
use linchpin::search::{run_refs, search, RefsRequest, SearchMode, SearchRequest};
use serde_json::{json, Value};
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;

const LOAD_HELP: &str = "\
Examples:
  linchpin load github.com/acme/pricing github.com/acme/shop
  linchpin load ./pricing ./shop#release-2
  linchpin load --from repos.txt

Private repositories work if `git clone`, `go build` and `npm install` work for you. Run it again to
pick up new commits. It loads committed code only. Go and TypeScript code gets a map, so that `refs`
can tell who uses what. Of all other code only the text is loaded, for `search --mode text`.";

const BREAKS_HELP: &str = "\
Example:
  cd pricing             # edit some code, no need to commit it
  linchpin breaks        # which of the repositories in `main` stop compiling?

Load the repositories first with `linchpin load`. Go code only so far. It compares names and
signatures, and compiles the projects where that leaves a doubt. Your folder and the database stay
as they are.";

#[derive(Parser)]
#[command(
    name = "linchpin",
    version,
    about = "Code context for coding agents: find code, its users, packages and services across repositories"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum PointerAction {
    /// Atomically set or CAS-advance a view pointer
    Set {
        alias: String,
        target_view: String,
        #[arg(long)]
        expect: Option<String>,
    },
    /// Show the current view pointer target
    Get { alias: String },
    /// Atomically roll back a pointer to a prior immutable view
    Rollback {
        alias: String,
        #[arg(long)]
        to: Option<String>,
    },
}

#[derive(Subcommand)]
enum Commands {
    /// Find definitions by name, or lines of any file by text or regular expression
    Search {
        text: String,
        #[arg(long)]
        view: String,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long, value_enum, default_value_t)]
        mode: SearchMode,
        /// Look only in files whose path contains this. For the modes text and regex
        #[arg(long)]
        path: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        require_complete: bool,
    },
    /// Read from GitHub what happened around code: changes, pull requests, issues and builds
    #[command(
        after_help = "Set GITHUB_TOKEN to read private repositories. Everything is read live, and `gaps` names what could not be read."
    )]
    Activity {
        #[arg(long)]
        view: String,
        #[arg(long)]
        repo: String,
        /// Only changes to this file or folder
        #[arg(long)]
        file: Option<String>,
        /// Also find open issues that mention this, such as the name of a function
        #[arg(long)]
        about: Option<String>,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Resolve an exact 1-based source position and show pin-verified references
    Refs {
        #[arg(long)]
        view: String,
        #[arg(long)]
        repo: String,
        #[arg(long)]
        file: String,
        #[arg(long)]
        line: usize,
        #[arg(long)]
        column: usize,
        #[arg(long)]
        encoding: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long)]
        require_complete: bool,
    },
    /// Traverse a pinned cross-repository graph from a canonical ID
    Query {
        op: String,
        node: String,
        #[arg(long)]
        view: String,
        #[arg(long)]
        to: Option<String>,
        #[arg(long = "kind")]
        kinds: Vec<String>,
        #[arg(long, default_value_t = 6)]
        depth: usize,
        #[arg(long, default_value_t = 500)]
        limit: usize,
        #[arg(long)]
        require_complete: bool,
    },
    /// Compute cross-repository PR impact across two pinned views
    Diff {
        base: String,
        head: String,
        repo: String,
        #[arg(long)]
        brief: bool,
        #[arg(long, default_value_t = 6)]
        depth: usize,
        #[arg(long, default_value_t = 500)]
        limit: usize,
        #[arg(long)]
        require_complete: bool,
    },
    /// Publish an immutable view from a trusted JSON manifest
    Ingest {
        manifest: PathBuf,
        #[arg(long)]
        base: Option<String>,
    },
    /// Fetch repositories, map their Go and TypeScript code, and load them for questions and search
    #[command(after_help = LOAD_HELP)]
    Load {
        /// Such as github.com/acme/api, a Git address, or ./folder. Add #name for a branch or tag
        repos: Vec<String>,
        /// Read more repositories from a file, one per line. Lines that start with # are skipped
        #[arg(long)]
        from: Option<PathBuf>,
        /// The name to ask questions with, as in `query --view main`
        #[arg(long, default_value = "main")]
        name: String,
        /// Where to keep fetched files and maps [default: next to the database]
        #[arg(long)]
        work_dir: Option<PathBuf>,
        /// How many repositories to work on at once. A large one can need 2 GB of memory
        #[arg(long, default_value_t = 2)]
        jobs: usize,
        /// Seconds before one fetch or one map is given up
        #[arg(long, default_value_t = 1800)]
        timeout: u64,
        /// Where scip-go is, if it isn't in the usual places
        #[arg(long)]
        scip_go: Option<PathBuf>,
        /// Where scip-typescript is, if the shell doesn't find it
        #[arg(long)]
        scip_typescript: Option<PathBuf>,
    },
    /// See which other repositories stop compiling because of a change you haven't merged yet
    #[command(after_help = BREAKS_HELP)]
    Breaks {
        /// A folder of the repository, with the change in it
        #[arg(default_value = ".")]
        folder: PathBuf,
        /// The name the other repositories were loaded under
        #[arg(long, default_value = "main")]
        view: String,
        /// Which loaded repository this is, if its go.mod doesn't settle it
        #[arg(long)]
        repo: Option<String>,
        /// How many names to list at most
        #[arg(long, default_value_t = 500)]
        limit: usize,
        /// Seconds before making the map is given up
        #[arg(long, default_value_t = 600)]
        timeout: u64,
        /// Where scip-go is, if it isn't in the usual places
        #[arg(long)]
        scip_go: Option<PathBuf>,
        /// Don't compile the repositories where names and signatures leave a doubt
        #[arg(long)]
        no_compile: bool,
        /// Exit with 3 if something couldn't be checked
        #[arg(long)]
        require_complete: bool,
    },
    /// Show an immutable view manifest (or resolve a view pointer)
    View { name: String },
    /// Manage atomic view pointers (CAS and O(1) rollback)
    Pointer {
        #[command(subcommand)]
        action: PointerAction,
    },
    /// Run named checks from a protected TOML plan
    Check {
        #[arg(required = true)]
        names: Vec<String>,
        #[arg(long, default_value = "quality.toml")]
        plan: PathBuf,
        #[arg(long)]
        dry_run: bool,
    },
    /// Read stored results for a local check run
    Results {
        run_id: String,
        #[arg(long = "check")]
        names: Vec<String>,
    },
    /// Preview or execute two-axis presubmit selection
    Presubmit {
        base: String,
        head: String,
        repo: String,
        #[arg(long, default_value = "presubmit.toml")]
        policy: PathBuf,
        #[arg(long, default_value = "quality.toml")]
        plan: PathBuf,
        #[arg(long)]
        run: bool,
    },
    /// Enforce monotonic multiset violation ratchets
    Ratchet {
        tool: String,
        report: PathBuf,
        trusted_base: PathBuf,
        #[arg(long)]
        proposed: Option<PathBuf>,
    },
    /// Assemble a deterministic, token-budgeted cross-repo context capsule
    Capsule {
        #[arg(long)]
        view: String,
        #[arg(long)]
        focus: String,
        #[arg(long, default_value_t = 2)]
        radius_hops: usize,
        #[arg(long, default_value_t = 3500)]
        max_tokens: usize,
        #[arg(long)]
        workspace_root: Option<PathBuf>,
        #[arg(long, default_value = "presubmit.toml")]
        policy: PathBuf,
        #[arg(long)]
        require_complete: bool,
    },
    /// Evaluate dirty uncommitted files against an immutable base view
    Overlay {
        #[arg(long)]
        base_view: String,
        #[arg(long)]
        workspace_root: PathBuf,
        #[arg(long = "dirty", required = true)]
        dirty_paths: Vec<String>,
        #[arg(long)]
        repo: Option<String>,
    },
    /// Synthesize a compatibility-ordered multi-repo PR migration wave plan
    Wave {
        #[arg(long)]
        view: String,
        #[arg(long)]
        symbol: String,
        #[arg(long, default_value = "change_signature")]
        intent: String,
        #[arg(long, default_value_t = 100)]
        max_lines: usize,
        #[arg(long, default_value_t = 2)]
        design_doc_threshold: usize,
    },
    /// Trace a runtime service or fault span to changed repo pins and rollback target
    Bisect {
        base_view: String,
        head_view: String,
        service: String,
        #[arg(long)]
        fault_span: Option<String>,
        #[arg(long, default_value_t = 6)]
        depth: usize,
    },
    /// Run changed-line mutation oracle (B4) in an isolated temp copy
    Oracle {
        #[arg(long)]
        work_dir: PathBuf,
        #[arg(long)]
        target: String,
        #[arg(long)]
        base_file: Option<PathBuf>,
        #[arg(long, default_value_t = 16)]
        max_mutants: usize,
        #[arg(long, default_value_t = 30)]
        timeout: u64,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Produce a signed 3-axis VerdictEnvelope (B3) for a PR
    VerifyPr {
        base: String,
        head: String,
        repo: String,
        #[arg(long, default_value = "presubmit.toml")]
        policy: PathBuf,
        #[arg(long, default_value = "quality.toml")]
        plan: PathBuf,
        #[arg(long)]
        run: bool,
        #[arg(long)]
        receipts_dir: Option<PathBuf>,
        #[arg(long)]
        allow_unsigned_local: bool,
    },
    /// Deterministically replay a signed VerdictEnvelope receipt
    Replay {
        receipt_id: String,
        #[arg(long)]
        receipts_dir: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        plan: Option<PathBuf>,
        #[arg(long)]
        no_run: bool,
        #[arg(long)]
        allow_unsigned_local: bool,
    },
    /// Validate a single-source Argo CD Application rollout and optional B8 envelope
    VerifyRollout {
        #[arg(long)]
        project: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        revision: String,
        #[arg(long)]
        image: String,
        #[arg(long)]
        envelope: Option<PathBuf>,
        #[arg(long)]
        app_file: Option<PathBuf>,
        #[arg(long)]
        allow_unsigned_local: bool,
        #[arg(long)]
        allow_unverified_mutation: bool,
    },
    /// Serve the stateless read-only HTTP API
    Serve {
        #[arg(long, default_value_t = 8765)]
        port: u16,
    },
    /// Start the persistent warm stdio MCP server (11 read-only tools)
    Mcp {
        #[arg(long)]
        workspace_root: Option<PathBuf>,
    },
}

fn brief_diff(result: &Value) -> Value {
    let take20 = |key: &str| {
        let arr = result[key].as_array().cloned().unwrap_or_default();
        let count = arr.len();
        (arr.into_iter().take(20).collect::<Vec<_>>(), count)
    };
    let (changed, changed_count) = take20("changed");
    let (impacted, impacted_count) = take20("impacted_repos");
    let (build_imp, build_count) = take20("build_impact");
    let (behav_imp, behav_count) = take20("behavioral_impact");
    let (imm_imp, imm_count) = take20("immediate_impact");
    let (upg_imp, upg_count) = take20("upgrade_impact");
    let (upg_pins, _) = take20("upgrade_pins");
    let mut compatibility = json!({"commit":result["compatibility"]["commit"]});
    for key in [
        "breaks",
        "may_break",
        "not_checked",
        "no_break_found",
        "immediate",
        "up_to_date",
    ] {
        if let Some(rows) = result["compatibility"][key].as_array() {
            compatibility[key] =
                json!(rows.iter().take(20).map(|r| &r["repo"]).collect::<Vec<_>>());
            compatibility[format!("{key}_count")] = json!(rows.len());
        }
    }
    compatibility["checked"] = result["compatibility"]["checked"].clone();
    let side_brief = |side: &str| {
        let gaps = result[side]["gaps"].as_array().cloned().unwrap_or_default();
        let gc = gaps.len();
        json!({
            "view": result[side]["view"],
            "coverage": result[side]["coverage"],
            "gaps": gaps.into_iter().take(10).collect::<Vec<_>>(),
            "gap_count": gc,
        })
    };
    json!({
        "repo": result["repo"],
        "coverage": result["coverage"],
        "scope_restricted": result["scope_restricted"],
        "truncated": result["truncated"],
        "changed": changed,
        "changed_count": changed_count,
        "compatibility":compatibility,
        "build_impact": build_imp,
        "build_impact_count": build_count,
        "behavioral_impact": behav_imp,
        "behavioral_impact_count": behav_count,
        "immediate_impact": imm_imp,
        "immediate_impact_count": imm_count,
        "upgrade_impact": upg_imp,
        "upgrade_impact_count": upg_count,
        "upgrade_pins": upg_pins,
        "impacted_repos": impacted,
        "impacted_repos_count": impacted_count,
        "base": side_brief("base"),
        "head": side_brief("head"),
    })
}

#[derive(Clone, Copy)]
enum ExitKind {
    Default,
    Check,
    Presubmit,
    Oracle,
    VerifyPr,
    Replay,
}

fn resolve_cli_scope() -> Result<AuthorizedScope> {
    let Some(policy_path) = env_get("AUTH_POLICY") else {
        return Ok(AuthorizedScope::unrestricted_local());
    };
    let policy = GrantPolicy::from_file(std::path::Path::new(&policy_path))?;
    let user = env_get("USER").filter(|s| !s.trim().is_empty());
    let workload = env_get("WORKLOAD").filter(|s| !s.trim().is_empty());
    let (Some(u), Some(w)) = (user, workload) else {
        return Err(LinchpinError::Forbidden(
            "LINCHPIN_USER and LINCHPIN_WORKLOAD required when LINCHPIN_AUTH_POLICY is set"
                .to_string(),
        ));
    };
    let lane = env_get("LANE").unwrap_or_else(|| "human".to_string());
    if !policy.lanes().contains_key(&lane) {
        return Err(LinchpinError::Usage(format!(
            "invalid traffic lane: {lane:?}"
        )));
    }
    Ok(policy.authorize(&u, &w, &lane).scope())
}

fn require_unrestricted(scope: &AuthorizedScope) -> Result<()> {
    if !scope.is_unrestricted() {
        return Err(LinchpinError::Forbidden(
            "ingest and pointer operations require unrestricted local access".to_string(),
        ));
    }
    Ok(())
}

async fn run_query_cmd(cmd: Commands, scope: &AuthorizedScope) -> Result<(Value, bool, ExitKind)> {
    let mut strict = false;
    let value = match cmd {
        Commands::Search {
            text,
            view,
            repo,
            mode,
            path,
            limit,
            require_complete,
        } => {
            strict = require_complete;
            let store = open_store()?;
            let request = SearchRequest {
                view: &view,
                text: &text,
                mode,
                repo: repo.as_deref(),
                path: path.as_deref(),
                limit,
            };
            search(store.as_ref(), &request, scope)?
        }
        Commands::Activity {
            view,
            repo,
            file,
            about,
            limit,
        } => {
            let store = open_store()?;
            let request = ActivityRequest {
                view: &view,
                repo: &repo,
                file: file.as_deref(),
                about: about.as_deref(),
                limit,
            };
            run_activity(store.as_ref(), &GitHub::from_env()?, &request, scope).await?
        }
        Commands::Refs {
            view,
            repo,
            file,
            line,
            column,
            encoding,
            limit,
            cursor,
            require_complete,
        } => {
            strict = require_complete;
            let store = open_store()?;
            run_refs(
                store.as_ref(),
                &RefsRequest {
                    view: &view,
                    repo: &repo,
                    file: &file,
                    line,
                    column,
                    encoding: encoding.as_deref(),
                    limit,
                    cursor: cursor.as_deref(),
                },
                scope,
            )?
        }
        Commands::Query {
            op,
            node,
            view,
            to,
            kinds,
            depth,
            limit,
            require_complete,
        } => {
            strict = require_complete;
            let store = open_store()?;
            let krefs: Vec<&str> = kinds.iter().map(String::as_str).collect();
            query(
                store.as_ref(),
                &QueryRequest {
                    view: &view,
                    op: Operation::from_str(&op)?,
                    node: &node,
                    to: to.as_deref(),
                    depth,
                    limit,
                    kinds: (!krefs.is_empty()).then_some(krefs.as_slice()),
                },
                scope,
            )?
        }
        Commands::Diff {
            base,
            head,
            repo,
            brief,
            depth,
            limit,
            require_complete,
        } => {
            strict = require_complete;
            let res = diff(
                open_store()?.as_ref(),
                &base,
                &head,
                &repo,
                depth,
                limit,
                scope,
            )?;
            if brief {
                brief_diff(&res)
            } else {
                res
            }
        }
        Commands::Ingest { manifest, base } => {
            require_unrestricted(scope)?;
            ingest(open_store()?.as_ref(), &manifest, base.as_deref())?
        }
        Commands::Load {
            mut repos,
            from,
            name,
            work_dir,
            jobs,
            timeout,
            scip_go,
            scip_typescript,
        } => {
            require_unrestricted(scope)?;
            if let Some(list) = from {
                let text = std::fs::read_to_string(&list)?;
                let lines = text.lines().map(str::trim);
                let wanted = lines.filter(|l| !l.is_empty() && !l.starts_with('#'));
                repos.extend(wanted.map(String::from));
            }
            let options = LoadOptions {
                name,
                repos,
                work_dir: work_dir.unwrap_or_else(default_work_dir),
                jobs,
                timeout_secs: timeout,
                scip_go,
                scip_typescript,
            };
            load(open_store()?.as_ref(), &options)?
        }
        Commands::Breaks {
            folder,
            view,
            repo,
            limit,
            timeout,
            scip_go,
            no_compile,
            require_complete,
        } => {
            strict = require_complete;
            let options = BreaksOptions {
                view,
                folder,
                repo,
                limit,
                timeout_secs: timeout,
                scip_go,
                compile: !no_compile,
            };
            breaks(open_store_readonly()?.as_ref(), &options, scope)?
        }
        Commands::View { name } => scoped_view(open_store()?.as_ref(), &name, scope)?,
        Commands::Pointer { action } => {
            require_unrestricted(scope)?;
            let store = open_store()?;
            let info = match action {
                PointerAction::Set {
                    alias,
                    target_view,
                    expect,
                } => store.set_pointer(&alias, &target_view, expect.as_deref())?,
                PointerAction::Get { alias } => store.get_pointer(&alias)?,
                PointerAction::Rollback { alias, to } => {
                    store.rollback_pointer(&alias, to.as_deref())?
                }
            };
            serde_json::to_value(info)?
        }
        _ => {
            return Err(LinchpinError::Usage(
                "unexpected command routed to query dispatcher".to_string(),
            ));
        }
    };
    Ok((value, strict, ExitKind::Default))
}

fn run_primitive_cmd(cmd: Commands, scope: &AuthorizedScope) -> Result<(Value, bool, ExitKind)> {
    let mut strict = false;
    let value = match cmd {
        Commands::Capsule {
            view,
            focus,
            radius_hops,
            max_tokens,
            workspace_root,
            policy,
            require_complete,
        } => {
            strict = require_complete;
            capsule(
                open_store()?.as_ref(),
                &CapsuleOptions {
                    view: &view,
                    focus: &focus,
                    radius_hops,
                    max_tokens,
                    include: None,
                    workspace_root: workspace_root.as_deref(),
                    presubmit_policy: Some(&policy),
                },
                scope,
            )?
        }
        Commands::Overlay {
            base_view,
            workspace_root,
            dirty_paths,
            repo,
        } => overlay(
            open_store()?.as_ref(),
            &OverlayOptions {
                base_view: &base_view,
                workspace_root: &workspace_root,
                dirty_paths: &dirty_paths,
                repo: repo.as_deref(),
                check_contracts: true,
            },
            scope,
        )?,
        Commands::Wave {
            view,
            symbol,
            intent,
            max_lines,
            design_doc_threshold,
        } => wave(
            open_store()?.as_ref(),
            &WaveOptions {
                view: &view,
                target_symbol: &symbol,
                intent: &intent,
                max_lines_per_pr: max_lines,
                design_doc_threshold,
            },
            scope,
        )?,
        Commands::Bisect {
            base_view,
            head_view,
            service,
            fault_span,
            depth,
        } => bisect(
            open_store()?.as_ref(),
            &base_view,
            &head_view,
            &service,
            fault_span.as_deref(),
            depth,
            scope,
        )?,
        _ => {
            return Err(LinchpinError::Usage(
                "unexpected command routed to primitive dispatcher".to_string(),
            ));
        }
    };
    Ok((value, strict, ExitKind::Default))
}

fn run_delivery_cmd(cmd: Commands, scope: &AuthorizedScope) -> Result<(Value, bool, ExitKind)> {
    let mut kind = ExitKind::Default;
    let value = match cmd {
        Commands::Check {
            names,
            plan,
            dry_run,
        } => {
            kind = ExitKind::Check;
            let (sha, specs) = load_plan(&plan, &names)?;
            serde_json::to_value(run_selected(&names, &sha, &specs, dry_run)?)?
        }
        Commands::Results { run_id, names } => read_results(&run_id, &names)?,
        Commands::Presubmit {
            base,
            head,
            repo,
            policy,
            plan,
            run,
        } => {
            kind = ExitKind::Presubmit;
            run_presubmit(
                open_store()?.as_ref(),
                &PresubmitRequest {
                    base: &base,
                    head: &head,
                    repo: &repo,
                    policy_path: &policy,
                    plan_path: &plan,
                    execute: run,
                },
                scope,
            )?
        }
        Commands::Ratchet {
            tool,
            report,
            trusted_base,
            proposed,
        } => {
            let doc: Value = serde_json::from_slice(&std::fs::read(report)?)?;
            serde_json::to_value(ratchet::check(
                &tool,
                &doc,
                &trusted_base,
                proposed.as_deref(),
            )?)?
        }
        Commands::Oracle {
            work_dir,
            target,
            base_file,
            max_mutants,
            timeout,
            cmd,
        } => {
            kind = ExitKind::Oracle;
            run_oracle(&OracleOptions {
                work_dir: &work_dir,
                target_rel: &target,
                cmd: &cmd,
                base_file: base_file.as_deref(),
                explicit_lines: None,
                max_mutants,
                timeout_secs: timeout,
            })?
        }
        Commands::VerifyPr {
            base,
            head,
            repo,
            policy,
            plan,
            run,
            receipts_dir,
            allow_unsigned_local,
        } => {
            kind = ExitKind::VerifyPr;
            verify_pr(
                open_store()?.as_ref(),
                &VerifyPrOptions {
                    base: &base,
                    head: &head,
                    repo: &repo,
                    policy_path: &policy,
                    plan_path: &plan,
                    execute: run,
                    oracle_result: None,
                    fresh_reviewers: None,
                    receipts_dir: receipts_dir.as_deref(),
                    secret: None,
                    allow_unsigned: allow_unsigned_local,
                },
                scope,
            )?
        }
        Commands::Replay {
            receipt_id,
            receipts_dir,
            policy,
            plan,
            no_run,
            allow_unsigned_local,
        } => {
            kind = ExitKind::Replay;
            replay(
                open_store()?.as_ref(),
                &ReplayOptions {
                    receipt_id: &receipt_id,
                    receipts_dir: receipts_dir.as_deref(),
                    workspace_root: None,
                    policy_override: policy.as_deref(),
                    plan_override: plan.as_deref(),
                    execute: !no_run,
                    allow_unsigned: allow_unsigned_local,
                    secret: None,
                },
                scope,
            )?
        }
        Commands::VerifyRollout {
            project,
            name,
            revision,
            image,
            envelope,
            app_file,
            allow_unsigned_local,
            allow_unverified_mutation,
        } => {
            let app_raw = match app_file {
                Some(path) => std::fs::read_to_string(path)?,
                None => {
                    let mut buf = String::new();
                    std::io::stdin().read_to_string(&mut buf)?;
                    buf
                }
            };
            let app: Value = serde_json::from_str(&app_raw)
                .map_err(|e| LinchpinError::Usage(format!("invalid Argo Application JSON: {e}")))?;
            let env_doc = match envelope {
                Some(path) => Some(
                    serde_json::from_str::<Value>(&std::fs::read_to_string(path)?).map_err(
                        |e| LinchpinError::Usage(format!("invalid VerdictEnvelope JSON: {e}")),
                    )?,
                ),
                None => None,
            };
            serde_json::to_value(verify_argo_rollout(
                &app,
                &ArgoRolloutOptions {
                    project: &project,
                    name: &name,
                    revision: &revision,
                    image: &image,
                    envelope: env_doc.as_ref(),
                    allow_unverified_mutation,
                    allow_unsigned: allow_unsigned_local,
                    secret: None,
                },
            )?)?
        }
        _ => {
            return Err(LinchpinError::Usage(
                "unexpected command routed to delivery dispatcher".to_string(),
            ));
        }
    };
    Ok((value, false, kind))
}

async fn run_command(cmd: Commands) -> Result<(Value, u8)> {
    let scope = resolve_cli_scope()?;
    let (value, strict, kind) = match &cmd {
        Commands::Search { .. }
        | Commands::Activity { .. }
        | Commands::Refs { .. }
        | Commands::Query { .. }
        | Commands::Diff { .. }
        | Commands::Ingest { .. }
        | Commands::Load { .. }
        | Commands::Breaks { .. }
        | Commands::View { .. }
        | Commands::Pointer { .. } => run_query_cmd(cmd, &scope).await?,
        Commands::Capsule { .. }
        | Commands::Overlay { .. }
        | Commands::Wave { .. }
        | Commands::Bisect { .. } => run_primitive_cmd(cmd, &scope)?,
        Commands::Check { .. }
        | Commands::Results { .. }
        | Commands::Presubmit { .. }
        | Commands::Ratchet { .. }
        | Commands::Oracle { .. }
        | Commands::VerifyPr { .. }
        | Commands::Replay { .. }
        | Commands::VerifyRollout { .. } => run_delivery_cmd(cmd, &scope)?,
        Commands::Serve { .. } | Commands::Mcp { .. } => {
            return Err(LinchpinError::Usage(
                "serve and mcp commands are dispatched directly".to_string(),
            ));
        }
    };
    let code = exit_status(&value, strict, kind);
    Ok((value, code))
}

/// The folder that `load` works in: next to the database, like its fact files.
fn default_work_dir() -> PathBuf {
    let db = env_get("DB").unwrap_or_else(|| "linchpin.sqlite".to_string());
    PathBuf::from(format!("{}.work", db.trim_start_matches("file:")))
}

fn exit_status(val: &Value, strict: bool, kind: ExitKind) -> u8 {
    match kind {
        ExitKind::Oracle => u8::from(val.get("status").and_then(Value::as_str) != Some("pass")),
        ExitKind::VerifyPr => {
            if val
                .pointer("/axes/execution/status")
                .and_then(Value::as_str)
                == Some("FAIL")
            {
                1
            } else if val
                .pointer("/axes/epistemic_coverage/status")
                .and_then(Value::as_str)
                != Some("COMPLETE")
            {
                3
            } else {
                0
            }
        }
        ExitKind::Replay => {
            let rep_run = val.pointer("/replayed/run_status").and_then(Value::as_str);
            if val.get("isomorphic").and_then(Value::as_bool) != Some(true)
                || !matches!(rep_run, Some("pass" | "dry_run"))
            {
                1
            } else if val
                .pointer("/replayed/fallback_reasons")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                3
            } else {
                0
            }
        }
        ExitKind::Presubmit => {
            if val.pointer("/run/status").and_then(Value::as_str) == Some("fail") {
                1
            } else if val
                .get("fallback_reasons")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                3
            } else {
                0
            }
        }
        ExitKind::Default | ExitKind::Check => {
            let incomplete =
                strict && val.get("coverage").and_then(Value::as_str) != Some("indexed_scope");
            let unindexed = val
                .get("unindexed")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
            if incomplete || unindexed {
                3
            } else if matches!(kind, ExitKind::Check)
                && val.get("status").and_then(Value::as_str) == Some("fail")
            {
                1
            } else {
                0
            }
        }
    }
}

async fn run_serve(port: u16) -> Result<()> {
    let store: Arc<dyn linchpin::store::Store> = Arc::from(open_store()?);
    let policy = env_get("AUTH_POLICY")
        .map(|p| GrantPolicy::from_file(std::path::Path::new(&p)).map(Arc::new))
        .transpose()?;
    let fair_queue = match &policy {
        Some(p) => Arc::new(WeightedFairQueue::new(
            p.lanes(),
            std::time::Duration::from_secs(1),
        )?),
        None => Arc::new(WeightedFairQueue::default_fleet()),
    };
    let app = create_router(AppState {
        store,
        policy,
        fair_queue: Some(fair_queue),
        metrics: Arc::new(MetricsRegistry::default()),
    });
    let addr = format!("127.0.0.1:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| LinchpinError::Io(format!("bind {addr}: {e}")))?;
    axum::serve(listener, app)
        .await
        .map_err(|e| LinchpinError::Io(format!("serve error: {e}")))
}

async fn run_mcp(workspace_root: Option<PathBuf>) -> Result<()> {
    let scope = resolve_cli_scope()?;
    let store = open_store_readonly()?;
    let ws_root = workspace_root.or_else(|| env_get("WORKSPACE_ROOT").map(PathBuf::from));
    run_stdio_mcp(store.as_ref(), &scope, ws_root.as_deref()).await
}

#[tokio::main]
async fn main() -> ExitCode {
    let res = match Cli::parse().cmd {
        Commands::Serve { port } => run_serve(port).await.map(|()| None),
        Commands::Mcp { workspace_root } => run_mcp(workspace_root).await.map(|()| None),
        other => run_command(other).await.map(Some),
    };
    match res {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some((val, code))) => {
            println!("{}", serde_json::to_string(&val).unwrap_or_default());
            ExitCode::from(code)
        }
        Err(err) => {
            eprintln!("linchpin: {err}");
            ExitCode::from(err.exit_code() as u8)
        }
    }
}

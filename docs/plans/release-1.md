# Build instructions

Paste these prompts into a coding agent that runs [pstack](https://github.com/cursor/plugins/tree/main/pstack), Lauren Tan’s skill set. Each prompt gives the goal, the check for done and the known facts. The pstack playbooks supply the steps.

## Set up once

1. Install pstack, then run `/setup-pstack` and start a new chat.
   - Cursor: `/add-plugin pstack`
   - Claude Code: `/plugin marketplace add cursor/plugins`, then `/plugin install pstack@cursor-plugins`. Its commands start with `/pstack:`, such as `/pstack:poteto-mode`.
   - Antigravity: pstack has no official package for it. Antigravity turns each folder in [`.agents/skills`](https://antigravity.google/docs/skills/) into a slash command, so copy the folders from `pstack/skills` there. We have not tested this.
2. Save `DESIGN.md` as `docs/DESIGN.md` and this file as `docs/plans/release-1.md` in the linchpin repo.
3. Add these lines to `AGENTS.md` *(approved under **C-11** — added in the PR that adds `verify-linchpin`)*:

```markdown
- The worst bug in linchpin is a wrong answer marked complete. When evidence is missing, return a gap.
- Too many gaps make linchpin useless. Keep partial answers under 20% in verify-linchpin.
- Test storage, query and impact changes with the verify-linchpin skill. The fixtures in examples/ are too small to show scale bugs.
- Report a measurement as a median and range over at least five runs, and name what limits it.
- One pull request makes one change. The pull request that moves the last caller also deletes the old path.
```

## Prompts

### 1. Build the proof first

```text
/create-verification-skill

Build a skill called verify-linchpin that proves linchpin works on real code.

It indexes TypeORM at a68efbacdf and Prometheus at e358251872, then loads both with the release binary. For 200 random symbols in each repo, it compares linchpin's references and implementers with what tsserver and gopls report. It prints every difference, the number of wrong answers marked complete, and the share of partial answers. It then prints database size, time and peak memory.

Exit non-zero if any answer marked complete is missing a location, or if more than 20% of the answers are partial. Without the second limit, a linchpin that marks everything partial would pass.

Use a fixed random seed, and always include TSDBAdminStats.Delete in Prometheus. Cache the indexes and the Go build cache, because the first Prometheus index takes about 8 minutes on two cores. Talk to gopls over LSP with GOWORK=off.

Run it on the current main branch and show me the output. It should fail. On Prometheus, about 1 answer in 10 should be wrong and marked complete, and TSDBAdminStats.Delete must be one of them. On TypeORM, every answer should be partial. If you see something else, check the skill first.
```

### 2. Make the answers correct

```text
/poteto-mode

Linchpin must never mark an incomplete answer complete. Today it does. Land PR 0, then PRs 1 to 8 from docs/plans/release-1.md, in order, on the current single-crate codebase (no crate split).

Done means verify-linchpin passes on both repos, and a fresh clone passes every test (plus `cd examples && linchpin ingest demo.json`).

Prove PR 3 with the compiler. Change the signature of TSDBAdminStats.Delete in Prometheus, fix only the places linchpin lists, and build every package. The build must pass.

Don't assume the index holds every implementation link. scip-go 0.2.10 drops links between packages. docs/DESIGN.md gives the cause and the rule for PR 4.

Reproduce each finding before you fix it. Never weaken a test or a gate to get a pass. AGENTS.md is binding (the three ignored index.scip files under examples/ are already tracked as of v0.4.1 commit a1cd8bc; do not modify fixture bytes).

PR 7 carries all six pinned-commit conditions (Decision A2) and changes what exit 3 means for strict queries. Show me the output before and after, and wait for my answer on that one. Decide everything else yourself and log it.

Show me the real command output for each live check.
```

### 3. Replace the storage

```text
/poteto-mode

Note (updated 2026-12-26 per EGM resolve): PR 9 (crate split) is SKIPPED and deferred to Release 2; PR 13 (delta updates/tombstones/compaction) is DEFERRED. Release 1 writes one complete, immutable `.lpf` v1 file per target for each new version (TypeORM stays under 10 MB per version), skips unchanged targets (PR 14), and deletes unreferenced files after a grace period. Both single-machine (SQLite + local disk) and team-install (Postgres + S3/GCS object storage) backends ship in Release 1 with async `Catalog`/`BlobStore` traits and a synchronous query engine.

Break the `src/store.rs` <-> `src/ingestion.rs` (`ArtifactStore`) cycle first, then land PRs 10 to 12.

Done means every symbol in both repos returns the same rows before and after, the facts table and the Roaring postings are gone, SQLite+local and Postgres+object-store return identical outputs, and the limits in the plan hold over five runs.

AGENTS.md forbids unsafe code, so fact-file readers must never memory-map a file.

PR 10 changes stored IDs. There is no migration, because linchpin has no users yet: older databases are refused and ingested again (decided 2026-12-27).

Move every caller and delete the old store in the same wave. Don't leave two.
```

### 4. Prove the property that matters most

*(Deferred alongside PR 13 — Release 1 uses complete immutable `.lpf` files with no deltas/tombstones/compaction. Retain for Release 2 if deltas are introduced.)*

```text
/create-formal-verification-skill

Prove that a base fact file plus its updates always answers the same as a full rebuild, even when a publish crashes, retries, or races with another publish.
```

### 5. Cover every repo

```text
/poteto-mode

A company with thousands of repos should be able to search all of them on the first day. Land PRs 14 to 22 (single-crate `src/` module paths).

Done means one unattended run over 200 public repos, sampled with a fixed seed from the Kubernetes and Cloud Foundry organizations, ends like this:
- every repo with source code has text search, an outline and history
- every repo without a precise index shows up as a gap, never as an empty result
- killing the run at any point and starting it again gives the same result
- with webhooks off, a new push appears within one poll (batched GraphQL on GitHub only; `git ls-remote` on all other hosts)

Use separate worktrees for the pairs the plan marks as independent. Clone branches and tags only. Stay under four connections per host, and slow down on HTTP 429.

When repos fail, fix the cause that blocks the most of them, then rerun.
```

### 6. Try agents on failed builds

```text
/poteto-mode

Some repos will not index without help. Prototype the build repair job from docs/DESIGN.md with the Antigravity SDK.

First index a random sample of public repos with no help until ten have failed. Include C and C++ repos. Give those ten to the agent.

Done means a table with one row per repo: failure class, attempts, the recipe, the share of source files indexed, and whether two clean runs gave identical facts. A recipe counts only if a clean container then builds the index with no model.

The agent gets read-only tools (scoped `LINCHPIN_AUTH_POLICY` to that single repo) and never sees a registry token. Nothing it writes may be marked exact.

This is a throwaway prototype. If it unlocks fewer than three of the ten, say so and recommend that we drop it. Stop after the table.
```

### 7. Index thousands of repos

Use this after release 1 ships.

```text
/poteto-mode

Linchpin should build precise indexes for thousands of repos with nobody watching. Write docs/plans/release-2.md in the same form as release-1.md, show it to me, and wait for my answer before you build.

Done means one unattended run over 200 public repos, sampled with a fixed seed, ends like this:
- every repo has a precise index or exactly one failure class
- running the same job twice gives the same file
- killing a worker at any point loses no job and publishes nothing half-written
- the coverage page names the one fix that would unlock the most repos

What we know from 36 public repos: 29 indexed with no help, 2 timed out, and detection picked the wrong language for 5. The first Prometheus index took 8 minutes. Later commits took a median of 15 seconds, so keep the build cache.

Index libraries first. A build from a fork or any unmerged PR branch must never write to a cache that a trusted build reads.
```

### 8. Attack it

```text
/interrogate

Try to make linchpin return a complete answer that is wrong. Use real repos, not the fixtures. Look at interfaces, re-exports, generated code, build tags, renamed packages, two versions of one library, and a repo the caller may not read.

Keep only findings you can reproduce. For each one, give me the command, linchpin's answer, and the compiler's answer. Don't fix anything yet.
```

### 9. Run overnight

```text
/poteto-mode

I'm going to bed. Continue docs/plans/release-1.md from the next open PR, in a fresh worktree off main.

Done means every check for that PR passes and verify-linchpin is green. Then take the next PR whose needs are met.

Commit without asking. Don't merge, and don't start PR 7 or PR 10. Keep a decision log. If three different attempts at one problem fail, write up what you know, go back to green, and move to an independent PR.
```

### Steering in one line

| When the agent | Say |
| --- | --- |
| Claims success because the build passed | Apply prove it works. Run verify-linchpin and show me the output. |
| Adds a special case | Apply fix root causes. Where does the state first go wrong? |
| Fails twice on the same idea | Attack the premise. What do both fixes assume? |
| Keeps the old path beside the new one | Migrate the callers, then delete it in the same PR. |
| Reports a number with no context | Explain the number. What limits it, and over how many runs? |
| Asks something a run could settle | Prototype it and show me. |

## Pull request plan for release 1

Each PR makes one change. It is done when its unit test, live check and limit all pass. Write the unit test first and watch it fail on main.

### Milestone mapping

| Milestone | Scope | PRs |
| --- | --- | --- |
| **1a** | Cross-version SCIP symbol fix + correctness fixes on the current single-crate codebase (no crate split) | PR 0, PRs 1–8 |
| **1b** | Break `src/store.rs` ↔ `src/ingestion.rs` (`ArtifactStore`) cycle (no 7-crate split), host-aware repo identity, complete immutable `.lpf` v1 fact files, async `Catalog` (SQLite + Postgres) & async `BlobStore` (local disk + S3/GCS) with synchronous query engine | PR 9 (**SKIPPED** → R2), PRs 10–12 (PR 13 **DEFERRED** → R2) |
| **1c** | Inherit unchanged targets, head tracking & freshness, bare Git mirrors + full history, Zoekt text search tied to snapshots, unindexed-repo clearance, `linchpin import` + separate-job post-merge-only Sigstore / offline team key provenance + CI impact check | PRs 14, 15, 16, 19, 20, 21 |
| **1d** | GitHub adapter (batched GraphQL head poll + Check runs + permissions), GitLab adapter (`git ls-remote` + external commit status/MR comment), Web UI + `docker compose up` | PRs 17, 18, 22 |

### Order and files

All paths use the single `linchpin` crate under `src/` (PR 9 crate split is deferred to Release 2).

| PR | Change | Needs | Files |
| --- | --- | --- | --- |
| 0 | Match SCIP symbols on `(scheme, manager, package_name, descriptor)` ignoring embedded version string; resolve commit authority strictly from the build pin and verify symbol exists in library index at that pinned commit | None | `src/scip.rs`, `src/model.rs`, `src/store.rs`, `src/engine.rs`, `src/search.rs`, `src/primitives.rs` |
| 1 | Make a fresh clone and relative-manifest ingest work. *(Note: the 3 unmodified `examples/*/index.scip` fixtures were already committed in `v0.4.1` `a1cd8bc`, green in CI; remaining work is repairing `examples/build_scip.sh` if needed and fixing `Path::parent()` returning `Some("")` in `src/ingestion.rs:400`, `src/runtime.rs:315`, and `src/store.rs:616` via a shared `parent_or_dot` helper.)* | 0 | `src/ingestion.rs`, `src/runtime.rs`, `src/store.rs`, `src/model.rs`, `examples/build_scip.sh` |
| 2 | Accept valid SCIP that linchpin rejects: backtick-escaped UTF-8 line breaks in symbols (align `\x7f` handling across `scip.rs` and `model.rs`, preserve B5 token scrubbing), and multiple symbols at one position | 1 | `src/scip.rs`, `src/model.rs`, `src/search.rs`, `src/primitives.rs` (`resolve_cursor_focus`) |
| 3 | Decode `Document.symbols` / `SymbolInformation` / `Relationship` / `Signature` and store `implements` edges (`impl -> implements -> iface`), following them in refs, impact, and capsules; add `SIGNATURES` and `schema/edge.schema.json` entry | 2 | `src/scip.rs`, `src/model.rs`, `schema/edge.schema.json`, `src/engine.rs`, `src/search.rs`, `src/primitives.rs` |
| 4 | Report a gap where an implementation link may be missing (transitive Go promoted method sets; no false gap for indexed embeds like `sync.Mutex`) | 3 | `src/store.rs`, `src/engine.rs`, `src/search.rs` |
| 5 | List the source files an index skipped (`skipped_files`), and check them by name, import, and visibility (Go indexed embedded type needs no gap; TS keeps gap for imports covering default imports/object literals) | 3 | `src/ingestion.rs`, `src/engine.rs`, `src/search.rs` |
| 6 | Report impact by symbol using signatures, enclosing type/interface member-set diffs (incl. added required methods), and comment-stripped AST hashes (preserving compiler directives like `//go:build`, `//go:embed`, `/// <reference>`) | 3 | `src/scip.rs`, `src/syntax.rs`, `src/engine.rs` |
| 7 | Judge PR coverage at the exact commits consumers pin (**Decision A2 — six conditions**; waits for review): (1) every strict query, reachability-scoped; (2) exact-commit consumer + library index required else exit `3`; (3) exit `0` = checked, separate `immediate_impact` vs `upgrade_impact` (`upgrade_impact` never blocks merge; `immediate_impact` runs consumer checks); (4) 3-pin + unrelated-pin test matrix; (5) strictly after PRs 3, 4, and 5; (6) update B2, `AGENTS.md`, `README.md`, and demo tests in same PR | 3, 4, 5, 6 | `src/engine.rs` (`open`, `valid`, `diff`), `src/presubmit.rs` (`select`), `src/primitives.rs` (`capsule`, `overlay`, `wave`, `bisect`), `src/main.rs` (`brief_diff`, exit doc), `src/release.rs`, `docs/contracts-b1-b8.md`, `docs/designs/linchpin-0.3.0-architecture.md`, `AGENTS.md`, `README.md`, demo tests |
| 8 | Return references in pages using deterministic numeric `[i32; 4]` keyset cursor `(symbol, file, range, batch)` (bound to `view_id` + `subject_auth_epoch` once 1b lands); remove 200-item wall and 1a `SCAN_BUDGET = 10_000` single-file cap | 3 | `src/search.rs`, `src/auth.rs`, `src/main.rs`, `src/api.rs`, `src/mcp.rs` |
| 9 | **SKIPPED — deferred to Release 2.** Keep a single crate; break the `src/store.rs` ↔ `src/ingestion.rs` (`ArtifactStore`) cycle (and extract `oracle::changed_lines` helper from `primitives.rs`) before PR 11 | — | *(Deferred; R2 prerequisites listed in `docs/DESIGN.md`)* |
| 10 | Name repos by host and full path (`//` file separator, `host_repo_id` string, alias scrubbing in `gap_allowed`, update `schema/*.schema.json` & test fixtures). Waits for review | 1–8 | `src/model.rs`, `src/auth.rs`, `src/ingestion.rs`, `src/engine.rs`, `src/primitives.rs`, `schema/*.schema.json` |
| 11 | Write complete, immutable `.lpf` v1 fact files (zero deltas/tombstones/compaction, per-section SHA-256 + `footer_sha256`, no `mmap`) beside the current store | 1–8 *(after `ArtifactStore` cycle fix)* | `src/facts.rs` |
| 12 | Introduce async `Catalog` (SQLite + Postgres) and async `BlobStore` (local disk + S3/GCS) with synchronous query engine (`MissingBlobs` trampoline + `spawn_blocking`, `REPEATABLE READ` snapshot, two-phase `fact_blobs` GC); read from `.lpf`, migrate all callers, then delete `facts` table and `RoaringPostings` / `roaring` dep | 10, 11 | `src/catalog/`, `src/blobs/`, `src/facts.rs`, `src/store.rs`, `src/ingestion.rs`, `src/engine.rs`, `src/search.rs`, `src/api.rs`, `src/mcp.rs`, `src/main.rs`, `Cargo.toml` |
| 13 | **DEFERRED (Release 2+).** Release 1 writes complete immutable `.lpf` per target per version (no deltas, tombstones, or compaction), skips unchanged targets (PR 14), and deletes unreferenced files after the grace period. Limit replaced by `TypeORM stays under 10 MB per version` in PR 11/12 | — | *(Deferred)* |
| 14 | Inherit unchanged targets (`Manifest v2`, `inputs` hash, `indexed_commit`, refuse inheriting non-`exact`, scan tree for new targets) | 12 | `src/ingestion.rs`, `src/catalog/` |
| 15 | Track branch heads and report freshness (`heads` table, `--require-fresh` scoped to queried repos) | 12 | `src/catalog/`, `src/engine.rs`, `src/main.rs` |
| 16 | Mirror bare Git repos (branches and tags only; `refs/linchpin/pinned/` keep-refs) and index symbol history (Tree-sitter definitions labeled `approximate`) | 15 | `src/mirror.rs`, `src/history.rs`, `src/syntax.rs` |
| 17 | Sync GitHub repos, heads (**batched GraphQL polling** with `git ls-remote` fallback on change/webhook), permissions (`subject_auth`), and Check runs (audience-scoped redaction) | 16 | `src/hosts/github.rs`, `src/hosts/mod.rs`, `src/auth.rs` |
| 18 | Sync GitLab (**`git ls-remote` polling** + external commit status / MR comment, 20-level subgroups) | 17 | `src/hosts/gitlab.rs` |
| 19 | Tie Zoekt text search to snapshots (AST-wrapped chunked `repo:` ACL filter, strip global `FileCount`/`Crashes`/`FilesSkipped`, post-ACL truncation) | 16 | `src/zoekt.rs`, `src/search.rs` |
| 20 | Clear unindexed repos via iterative re-export search (no `NO_LOCKFILE` gap; exact Git mirror trees, never Zoekt/Sourcegraph; gap only if a re-exporter cannot be checked; `cleared_via` receipt field, B5-scoped `cleared_repos`) | 5, 19 | `src/engine.rs`, `src/search.rs`, `src/release.rs`, `src/mirror.rs` |
| 21 | Add `linchpin import` (multi-SCIP merge, `Manifest v2`), separate-job **post-merge-only** Sigstore / per-repo offline team key provenance (PR indexes drive PR checks only; receipt marked unverified, never approves release or becomes base view), and CI impact check | 7, 14 | `src/main.rs`, `src/import.rs`, `src/provenance.rs`, `src/release.rs` |
| 22 | Add the web UI: search, file view, freshness (plus minimal sequential mirror+Zoekt sync for `docker compose up`) | 19 | `src/web/`, `src/api.rs` |

PR 12 ships as five pull requests, in this order: a fast fact file reader, queries from fact files (removes the `facts` table), ingest limits, Postgres and object storage, garbage collection.

PR 0 and PRs 1 to 8 share files, so land them one at a time. These pairs touch different files, so two agents can build them at once: 10 and 11, 14 and 15, 17 and 19, 21 and 22.

### Checks

| PR | Live check | Limit |
| --- | --- | --- |
| 0 | Index `examples/go/pricing` with `scip-go` and no `--module-version`, pin `shop` to that commit; strict `refs` on `Quote` returns `shop` (not `0` results) | None |
| 1 | Clone into an empty folder and run `cargo nextest run --all-targets --no-fail-fast`: all `369` tests pass (`a1cd8bc` baseline). `(cd examples && linchpin ingest demo.json)` exits `0` | None |
| 2 | TypeORM (`a68efbacdf`) ingests with 0 gaps. Strict `refs` on `Brackets` exits 0 with 33 results. Strict `refs` on the embedded field at `tsdb/db.go:1529` in Prometheus (`e358251872`) includes the field’s 6 references | TypeORM ingest stays under 7 s |
| 3 | Strict `refs` on `TSDBAdminStats.Delete` lists 1 caller and 5 implementers. After you change the method and fix only those places, every package builds | `refs` on Prometheus stays under 0.3 s |
| 4 | No Prometheus answer in verify-linchpin is wrong and marked complete. Strict `refs` on `SDConfig.NewDiscoverer` in `discovery/nomad` exits 3 and names `discovery.Config` | At most 15% of the Prometheus answers are partial, and each takes under 0.3 s |
| 5 | Prometheus lists 38 skipped Go files. Strict `refs` on `MaxHeadChunkFileSize` exits 3 and names the Windows-only file. `TSDBAdminStats.Delete` still exits 0 | At most 20% of the Prometheus answers are partial |
| 6 | A trailing comment in `pricing/index.ts` impacts nobody. A new required parameter or added required interface method impacts `demo/shop` / implementers | `diff` slows by less than 10% |
| 7 | Pin matrix: base commit exits `0`; older indexed commit (`demo/shop` with `demo/pricing` indexed at pinned commit) exits `0` and lists `demo/shop` in `upgrade_impact` (never blocking merge); older unindexed commit exits `3`; unrelated stale pin not reached by query exits `0` | None |
| 8 | The pages for TypeORM `DataSource` add up to 2,176 results, and the last page exits 0 | One page stays under 0.5 s |
| 9 | **SKIPPED** (deferred to Release 2) | — |
| 10 | `acme/api` on two hosts stay separate. A grant on `acme/api` returns nothing from `acme/api/secret`. Renamed denied repo alias does not leak in gaps | None |
| 11 | Every symbol in both repos returns the same rows from its `.lpf` v1 file and from SQLite. Two `scip-go` runs on one commit give the same SHA-256 filename | TypeORM `.lpf` stays under 10 MB per version |
| 12 | verify-linchpin passes with the old store gone. SQLite+local and Postgres+S3/GCS return identical query outputs; multiprocess CAS race has 1 winner; crash-before-commit leaves no live dangling refs; 24h GC grace protects in-flight uploads | TypeORM ingest stays under 2 s and 300 MB of memory. `refs` stays under 50 ms. TypeORM `.lpf` stays under 10 MB per version |
| 13 | **DEFERRED** (no deltas, tombstones, or compaction in Release 1) | Replaced by PR 11/12 `< 10 MB per version` |
| 14 | Changing one target of ten runs one indexer. A wrong input hash returns `INPUTS_MISMATCH`. Inheriting from a non-`exact` target fails | An unchanged repo ingests in under 1 s |
| 15 | A new commit reports `behind`, a rewritten branch `diverged`, and a head not seen for 10 minutes `unknown` | None |
| 16 | For 50 random Prometheus functions, the first commit matches the oldest one from `git log -S` (labeled `approximate` where Tree-sitter-only) | Prometheus history builds in under 5 minutes |
| 17 | With webhooks off, a push appears within one batched GraphQL poll. Removing a user on GitHub removes their results and invalidates cursors | 100 repos become searchable within 15 minutes |
| 18 | The GitHub tests pass unchanged on GitLab (`git ls-remote` polling), and a project four groups deep loads | None |
| 19 | Every text hit carries the snapshot’s commit, or returns `STALE_TEXT`; global counts never leak unauthorized repos | A plain search over 100 repos takes under 1 s at the 95th percentile |
| 20 | A strict answer lists each cleared repo within caller scope (iterative re-export search, no `NO_LOCKFILE` gap). Adding the package to one of them turns the answer partial | Checking 100 repos takes under 10 s |
| 21 | On a real test PR, the check names the consumer that breaks and marks the PR receipt unverified (cannot approve release or become base view). Post-merge protected-branch separate-job Sigstore signature yields `exact`. `linchpin import` merges two SCIP files for one target | The check takes under 2 minutes once the index exists |
| 22 | A browser recording shows a search, a file view and a stale result | The first result appears within 1 s |

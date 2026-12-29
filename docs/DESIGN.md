# Linchpin design: open-source code search and change verification

26 December 2026 · Vamsi Ramakrishnan · Baseline: `v0.4.1` (`449a3a4`) · Plan: [docs/plans/release-1.md](plans/release-1.md)

## Goal and scope `[R1–R5]`

Linchpin will be an Apache-2.0 product that does two jobs: it searches and navigates code across repositories, and it verifies whether a change is safe to merge and release.

Search and navigation must be good enough to replace a basic Sourcegraph install. Verification is the reason to switch. It names the consumers a change breaks, tests them, and signs the result.

**In scope**

- Text search, file view, definitions, references and implementations across GitHub, GitLab (`R1`) and Bitbucket (`R5`)
- Unattended indexing for organizations with thousands of repos (`R2`)
- Symbol history from the first commit (`R1`)
- PR impact, ordered multi-repo changes, consumer trials and release proof (`R1–R4`)
- One interface each for people (web, `R1`), agents (MCP, existing) and CI (CLI, existing)
- SQLite + local disk (single-machine) and Postgres + S3/GCS object storage (team install), both in Release 1 (`1b`)
- Sourcegraph as an optional source (`R3`)

**Out of scope**

- A new code-indexing format. Linchpin uses SCIP.
- A hosted chat model. Users bring their own agent or model key.

Single sign-on, permission sync and audit logs stay in the open-source version (permission sync ships in `R1` `1d`; SSO and audit logs follow in `R2+`).

## Glossary & core contracts

### Terms

- **`view` / `snapshot`:** An immutable named manifest fixing one primary commit per repo and the exact target fact-file SHA-256s/batches used to answer queries.
- **`pointer`:** A mutable named alias (`prod`, `main`) swapped atomically via compare-and-swap (CAS) to point at an immutable `view`, with append-only `pointer_history`.
- **`batch`:** Content-addressed ID for everything ingested for a target: edges, gaps, signatures and unread files (`freeze_target` in `src/ingestion.rs`).
- **`manifest`:** JSON input file describing a view's targets, commits, checksums, pins, and evidence sources.
- **`capsule`:** Token-budgeted subgraph around a focus symbol or file position (`src/primitives.rs`).
- **`overlay`:** Uncommitted working-tree diff projected onto a base view (`src/primitives.rs`).
- **`wave`:** Dependency-ordered migration batches using Kosaraju SCC layering (`src/primitives.rs`).
- **`bisect`:** Suspect-repo identification comparing `base_view` and `head_view` (`src/primitives.rs`).
- **`oracle`:** Changed-line mutation testing harness (`src/oracle.rs`).
- **`replay`:** Deterministic local re-execution and single-axis verification of a saved receipt (`src/release.rs`).
- **`observed_rpc`:** Runtime edge ingested from OpenTelemetry traces (`src/runtime.rs:715`).
- **`multi-gitter`:** External batch-PR tool used in Release 4 to open PRs per `wave`.
- **`linchpin skill`:** Bundled agent instruction + MCP config package for coding assistants.
- **3 receipt axes (`VerdictEnvelope`, `src/release.rs`):** Execution (`PASS`/`DRY_RUN`/`FAIL`), Epistemic (`COMPLETE`/`PARTIAL_FALLBACK`), and Behavioral (`VERIFIED`/`NOT_RUN`/`MUTATION_FAILED`).

### Core contracts referenced below (from [docs/contracts-b1-b8.md](contracts-b1-b8.md))

| Contract | Rule | Key enforcement / exit |
| --- | --- | --- |
| **B1** | Canonical IDs, RFC 8785 JSON (`serde_jcs`), directed edge signatures, valid UTF-16 offsets | Invalid ID/path/edge rejected (exit `2`) |
| **B2** | Epistemic honesty: gaps never collapse to empty/complete | Strict queries exit `3` (CLI) / HTTP `409` on incomplete coverage |
| **B3** | Signed 3-axis receipts with deterministic local replay (HMAC fail-closed unless `--allow-unsigned-local`) | Tamper/missing key fails (exit `2` / `1`) |
| **B4** | Mutation oracle discrimination & monotonic ratchets | Weak tests/swapped violations fail |
| **B5** | Pre-routing zero-oracle authorization: denied ≡ absent across edges, nodes, gaps, `gap.detail` token scrubbing, counts, cursors, errors, existence checks, and cleared repos | Unpermitted caller gets exit `1` / HTTP `403`; hidden nodes never leak |
| **B6** | Bounded confinement (`ConfinedDir`, `safe_join`), process-group timeouts, streaming redaction, zero `unsafe` | `#![forbid(unsafe_code)]`; escapes rejected (exit `2`) |
| **B7** | Immutable snapshots with atomic CAS pointers & rollback | Stale CAS fails; history preserved |
| **B8** | Cryptographic rollout digest continuity (Argo CD single-source gate) | Rejects missing/partial/unapproved receipts (exit `2`) |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (or complete under `--require-complete`, and `current` under `--require-fresh`) |
| `1` | Execution failure, failed check/oracle, non-isomorphic replay, authorization denial, or I/O/storage error |
| `2` | Invalid usage, schema/ID/signature violation, missing HMAC key, path escape, invalid manifest, or B8 rollout rejection |
| `3` | Incomplete evidence (`partial`, `UNINDEXED`, `PIN_MISMATCH`, unverified consumer pin, `SKIPPED_FILE_MATCH`, `UNCHECKABLE_REEXPORTER`), presubmit fallback, or non-`current` under `--require-fresh` |

*(Locked per **C-2** and **C-4**: strict queries with `scope_restricted: true` exit `0` when `coverage == "indexed_scope"`; release approval rejects `scope_restricted: true`. A failed `immediate_impact` consumer check exits `1`; a check that cannot run exits `3`.)*

### Gap codes (existing + Release 1 additions)

| Code | Trigger | Blocks `COMPLETE` / exit `3`? |
| --- | --- | --- |
| `UNINDEXED` | Target/repo missing, empty, or non-`indexed` status | Yes |
| `UNVERSIONED_SYMBOL` / `INVALID_SYMBOL` | Malformed or disallowed placeholder symbol version (`src/scip.rs:152-187`) | Yes |
| `SCIP_DIAGNOSTIC` / `INVALID_RANGE` | Compiler error diagnostic or negative/reversed span | Yes |
| `PIN_MISMATCH` / `UNVERIFIED_BINDING` | Consumer pin missing/mismatched or unverified provider commit | Yes (reachability-scoped after PR 7) |
| `POSITION_BUDGET` / `POSITION_ENCODING` | Occurrence budget exceeded or unknown/conflicting encoding | Yes |
| `NO_INDEXED_OCCURRENCE` / `AMBIGUOUS_OCCURRENCE` | 0 or >1 symbols at cursor (PR 2 resolves multi-symbol positions instead of erroring) | Yes |
| `INPUTS_CHANGED` | Existing `diff` gap when build inputs change with no source edit (`src/engine.rs:1002`) | Yes |
| `INPUTS_MISMATCH` *(PR 14, new)* | Inherited target `inputs` hash claim in manifest differs from base view (distinct from `INPUTS_CHANGED`; target quarantined/unindexed) | Yes |
| `AMBIGUOUS_VERSION` *(PR 0, new)* | Consumer uses multiple versions of a package and provider version string does not disambiguate | Yes |
| `MISSING_IMPLEMENTATION_LINK` *(PR 4, new)* | Type method set matches an interface with no SCIP `implements` link (and not ruled out by transitive indexed embeds) | Yes |
| `SKIPPED_FILE_MATCH` *(PR 5, new)* | Skipped source file mentions symbol, imports defining pkg in TS, or fails Go clearance | Yes |
| `UNINDEXED_MENTION` *(PR 20, new)* | Unindexed repo mentions library/alias/re-exporter | Yes |
| `UNCHECKABLE_REEXPORTER` *(PR 20, new)* | Re-exporting package cannot be inspected (unmirrored, unreadable, syntax error, dynamic import, or depth cap reached) | Yes |
| `INCOMPLETE_TEXT` | Text of a repository was not loaded, a file is over 10 MiB, or the search ran out of time | Yes |
| `HISTORY_TRUNCATED` *(PR 16, new)* | Shallow/imported repo stops before original history; never claim symbol originated there | Info / non-blocking for `refs`/`diff` |
| `INTERNAL_LOCK_POISONED` | Poisoned lock guard on `ArtifactStore` (`src/store.rs`) | Yes |
| `file_mismatch` / `unaccounted_files` / `invalid_provenance` *(job failure classes)* | Ingest/CI check rejects index before publishing | Target stays `UNINDEXED` (exit `3`) |

## What exists today `[v0.4.1]`

The verification core exists on `v0.4.1` (`449a3a4`, `369/369` tests green on GitHub Actions CI run `52026922513`, `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`, `cargo deny` clean with `ignore = []`). Fleet indexing, repo sync, head tracking, binary fact files, Postgres/object storage, and a web UI do not yet exist.

Linchpin already has immutable snapshots with atomic CAS pointers, a SCIP symbol graph, dependency pins, impact queries, `wave`, `oracle`, signed 3-axis receipts, an Argo CD release check, a pooled WAL SQLite store (`r2d2_sqlite`, `Pool::builder().max_size(8)` at `src/store.rs:208`, `open_memory` `max_size(1)` at `src/store.rs:223`), an HTTP API, and an MCP server with 9 read-only tools (`view`, `query`, `diff`, `search`, `refs`, `linchpin_capsule`, `linchpin_overlay`, `linchpin_wave`, `linchpin_bisect`).

Earlier audits ran commit `c8839ac` on **TypeORM** (`a68efbacdf`, TypeScript, 3,294 files) and **Prometheus** (`e358251872`, Go, 735 indexed / 773 total Go files). *(Note: `c8839ac` reported `11 of 29` integration-test-level failures; after splitting monolithic tests and adding contract/mutation/system suites, `v0.4.1` runs `369` tests.)* The `examples/` pricing/shop fixture (`examples/demo.json`, `examples/head.json`, `examples/go/manifest.json`) is too small to expose scale or indexer bugs.

### Wrong or unusable answers

We compared strict `refs` with `gopls` on 598 random Prometheus (`e358251872`) symbols. Linchpin missed references for 79 of them and marked 61 of those answers complete. It never listed a reference that `gopls` did not.

| Finding | Evidence | Fix (PR in `release-1.md`) |
| --- | --- | --- |
| **Strict `refs` misses consumers when library and consumer SCIP indexes carry different version strings, even with a correct pin** | Index `examples/go/pricing` with `scip-go` and no `--module-version` (emitting a non-placeholder version differing from `v1.0.0`, since placeholders like `head`/`(devel)`/`. ` currently trigger `UNVERSIONED_SYMBOL` at `src/scip.rs:172-185`), and pin `shop` to that commit. `refs` on `Quote` returns `0` results and exit `0` | Match symbols on `(scheme, manager, package_name, descriptor)` ignoring embedded version string; resolve commit authority strictly from the build pin and verify symbol exists in library index at that pinned commit (**PR 0**) |
| A complete answer can miss implementers, because linchpin does not read SCIP implementation links | Strict `refs` on Prometheus `TSDBAdminStats.Delete` returned 1 caller, 0 gaps, and exit `0`. Changing the method broke 5 implementing symbols (including `cmd/prometheus/main.go`) | Decode `Document.symbols`/`SymbolInformation`/`Relationship` and follow `implements` links, plus gap rule for missing links (**PR 3, PR 4**) |
| A complete answer can miss files the indexer skipped | Prometheus indexes 735 of 773 Go files with no gap. Strict `refs` on `MaxHeadChunkFileSize` exits `0` but misses its use in a Windows-only file | Record `skipped_files` and check them by name, import, and visibility (**PR 5**) |
| Linchpin rejects symbols containing line breaks, although SCIP allows any UTF-8 | 23 TypeORM symbols cause 167 gaps, so every strict query on TypeORM exits `3`. Both `src/scip.rs:153,156` (`.replace("  ", "\0").splitn(5, ' ')`, missing `\x7f` check) and `src/model.rs:323` (`symbol_id` rejects `< 32 \|\| '\x7f'`) fail; `src/primitives.rs:36-45,117,404,477` splits descriptors on `/` | Replace with a real SCIP symbol-grammar parser supporting backtick-escaped UTF-8 and bijective safe encoding (decoded before B5 scrubbing) (**PR 2**) |
| PR impact on a shared library is always partial | Consumers pin the commit before the PR; both `Investigation::open()` (`src/engine.rs:361-381`) and `Investigation::valid()` (`src/engine.rs:587-609`) eagerly reject every mismatched pin | Evaluate pins only when a query reaches that library; verify consumers against exact pinned library index; separate `immediate_impact` from `upgrade_impact` (**PR 7 — Decision A2**) |
| PR impact compares whole files | A trailing comment in `pricing/index.ts` listed `demo/shop` as impacted | Compare per-symbol signatures, enclosing type/interface member sets, and directive-preserving comment-stripped Tree-sitter AST hashes (**PR 6**) |
| `refs` returns at most 200 results | TypeORM `DataSource` has 2,176 references (`src/search.rs:400,487`, `src/mcp.rs:82,98` cap `limit` at `200`; `/v1/query` uses integer `offset` in `src/auth.rs:246-252`, `/v1/refs` has no pagination; `src/search.rs:242` sorts ranges lexicographically) | Return results in pages with numeric `[i32; 4]` keyset cursor `(symbol, file, range, batch)` (**PR 8**) |
| A Go embedded field gives a partial answer (two symbols at one position) | 12 of 598 symbols; `resolve_refs` (`src/search.rs:216`) emits `AMBIGUOUS_OCCURRENCE`; `resolve_cursor_focus` (`src/primitives.rs:166-167`) reads only `.get("symbol")` | Return all symbols sharing the cursor position via an explicit `symbols` array (filtered per item through `node_allowed`) (**PR 2 / PR 8**) |
| A file with >10,000 occurrences gives a partial answer | 11 of 598 symbols (`SCAN_BUDGET = 10_000` at `src/search.rs:11,147,154,229`) | **1a (PR 8):** streaming/keyset SQL scan for single file with byte guard. **1b (PR 11/12):** read positions from `.lpf` `OCCURRENCES` section |
| Relative manifest ingest fails inside `examples/` (PR 1 incomplete) | On `v0.4.1`, `(cd examples && linchpin ingest demo.json)` exits `2` (`invalid root ""`). `Path::parent()` returns `Some("")`, not `None`, at **three** sites: `src/ingestion.rs:400`, `src/runtime.rs:315`, and `src/store.rs:615-618` (`ArtifactStore::open`) | Shared `parent_or_dot(path)` helper returning `Path::new(".")` for empty parent (**PR 1**) |
| Live B5 leaks in `verify_pr` & `query_zoekt` | `verify_pr` (`src/release.rs:431`) checks only `scope.allows_repo(opts.repo)`, letting scoped callers mint `COMPLETE` receipts. `query_zoekt` (`src/search.rs:281,301`) sends raw `{"Q": text}` with no ACL filter and sets `truncated` from global `FileCount` before filtering | Reject `scope_restricted: true` on release approval (CI uses unrestricted identity); AST-wrap Zoekt `repo:` ACL filter and strip global stats before post-ACL truncation (**PR 7 / PR 19**) |
| Fresh-clone missing `.scip` fixtures (**fixed in `v0.4.1`**) | On `c8839ac`, `.gitignore` excluded three `examples/*/index.scip` files | Fixed in `a1cd8bc` (`v0.4.1`): tracked unmodified SHA-256-verified fixtures, `369/369` green on CI |

### Limits on scale

| Finding | Evidence |
| --- | --- |
| Every change stores another full copy of the target | One added comment line in TypeORM grew the DB from 320 MB to 654 MB |
| Cold processes rebuild in-memory `RoaringPostings` across all batches | Within one warm `SQLiteStore`, `RoaringPostings::sync` (`src/store.rs:104-147`) queries only `new_ids` not in `loaded_batches`. However, `postings` is ephemeral in-memory and `candidate_ref_batches` (`src/store.rs:564-593`) syncs `SELECT id FROM batches ORDER BY id` across *every* stored batch (not just `selected_batches`), doubling cold TypeORM `refs` from 160 ms to 310 ms after adding an unused version |
| Single-writer SQLite | `r2d2_sqlite` WAL pool (`max_size = 8` at `src/store.rs:208`) serves concurrent readers, while writes remain serialized |
| Repo names need 2 segments and carry no host | `src/ingestion.rs:108-112` rejects `group/sub/pricing` (exit `2`); `pins` (`src/ingestion.rs:126-131`) skips the 2-segment check; `acme/api` on two hosts collides |
| A manifest naming one target marks omitted targets `UNINDEXED` | `src/ingestion.rs:457-472` |
| Nothing compares a view with its branch head | No `heads` table in `src/store.rs:252-275` |
| Manifest declares its own `verified: true` | `src/ingestion.rs:155-156` trusts caller-supplied flag |

## What complete means `[R1: 1a + 1c]`

Linchpin may call an answer complete only after checking every place that could hold a consumer.

| Place | Check |
| --- | --- |
| Files in a precise index | References and `implements` links (cross-version matched by package + descriptor; commit from build pin) |
| Implementation links the indexer left out | Compare promoted method sets of types and interfaces across targets (**PR 4**) |
| Source files the indexer skipped (e.g., Windows-only Go files) | **Symbol-name** search + language-specific rules below (**PR 5**) |
| Repos with no precise index | Iterative **package-name** search over library aliases and every re-exporting package until fixed point (**PR 20**) |

### Language-specific clearance rules

- **Skipped files — Go (`PR 5`):** Check import of the defining package, exported vs unexported visibility, `reflect` / `go:generate` / `import "C"` usage, and embedded types. Under the currently locked rule, an embedded type that **is indexed** does not require a gap in a skipped file; emit `SKIPPED_FILE_MATCH` when the skipped file mentions the symbol name, embeds an unindexed type, or uses uncheckable reflection/codegen. *(Locked per **C-6**: add a Go rule only when backed by a compiler-proven miss, keeping partial answers `< 20%` in `verify-linchpin`.)*
- **Skipped files — TypeScript (`PR 5`):** Keep `SKIPPED_FILE_MATCH` when a skipped file imports the defining package (or a known re-exporter), covering default imports (`import calc from '@acme/pricing'`) and structural object literals (`{ amount: 100 }`). Per **C-6**, when a TS interface gains or loses a member, follow references to its other members (`scip-typescript` records these at object literals).
- **Unindexed repos — iterative re-export search (`PR 20`, no `NO_LOCKFILE` gap):** Never emit a gap solely for lacking a lockfile. Search the **exact snapshot commit tree in the Git mirror** (never Sourcegraph) for the library's canonical alias set (package/module/distribution/import names from `package.json`, `go.mod`, `pyproject.toml`, npm aliases, `go.mod` `replace` targets), then iteratively search for every package that re-exports it (bounded cycle-safe worklist via `petgraph`) until nothing new appears. Emit `UNCHECKABLE_REEXPORTER` if a re-exporter is unmirrored, unreadable, has a syntax error, uses dynamic `import()`/`require()`, exceeds iteration cap, or if a checked file is oversized/binary/submodule.

Empirical motivation:
- Prometheus (`e358251872`) defines 22,020 symbols; 89.5% never appear in its 38 skipped Go files (94.5% with Go import/visibility rules). Building for 7 more platforms would index only 21 of the 38 files.
- Searching 134 Kubernetes and Cloud Foundry repos for 8 shared libraries cleared 58%–99% of repos without builds (89%–99% for mostly-internal libraries).

Because name search misses runtime-constructed names and build-time codegen, receipts record cleared repos (within caller scope) and the method used in a dedicated **`cleared_via`** field (separate from result `evidence`, keeping the rule that `approximate`/`inferred` results never remove a gap).

### Scoped completeness and B5 zero-oracle

Listing an unauthorized repo in `cleared_repos` leaks existence (breaks B5); omitting it silently while reporting `COMPLETE` swallows a possible consumer (breaks B2); emitting a hidden-consumer gap only when one exists is an existence oracle (breaks B5).

- Never include unauthorized repo names or counts in `cleared_repos`, `gaps`, `edges`, `nodes`, or cursors.
- Keep `coverage` as `indexed_scope` / `partial` (plus `discovery_only` for text search). Derive `scope_restricted: bool` **strictly from `!scope.is_unrestricted()`** (the caller's policy alone — **never** by comparing `allowed_repos` against `view_repos`, which would flip when a hidden repo is added), whatever the query finds. Strict queries exit `0` with `coverage: "indexed_scope"` and `scope_restricted: true`.
- **Release approval (`verify-pr`, B8 promotion) rejects any result with `scope_restricted: true`.** CI uses an identity that can read every repo (via a server-side `verify-pr` broker when single-repo CI lacks org credentials).
- Emit `UNVERIFIED_BINDING` for an unauthorized pin **only when the query reaches it**, and **never name the library** in `target` or `detail`.

### Decision A2: Pinned-commit strict semantics (six conditions, PR 7)

Exit `0` under strict mode means linchpin checked every reachable consumer — **not** that the change is safe to merge.

1. **All strict queries, reachability-scoped:** Applies to every strict query (`query`, `refs`, `diff`, `search`, `capsule`), not only `diff`. An old pin counts **only** when the query reaches that library. Replace eager all-view pin checking in `Investigation::open()` (`src/engine.rs:361-381`) **and** `Investigation::valid()` (`src/engine.rs:587-609`) — pruning a target's pin check only when a complete, non-partial index proves no direct/transitive edge reaches the queried library (otherwise fail closed to exit `3`). Also audit `capsule` (`src/primitives.rs:376-382`), `overlay`, `wave`, and `bisect` (`src/primitives.rs:611,912,1002,1136`).
2. **Exact-commit index requirement:** A consumer is verified **only** if linchpin has an index of the consumer **and** an index of the library at the **exact commit the consumer pins**. Otherwise exit `3`. *(1a lookup seam before 1b catalog `target_fact_refs`: resolve pinned library views by `(repo, pinned_commit)` from existing immutable `views` in SQLite without violating `validate_targets`'s 1-commit-per-repo rule inside a view.)*
3. **Separate impact buckets:** Exit `0` means checked, not safe to merge. Responses separate `immediate_impact` (consumers getting the change on merge) from `upgrade_impact` (consumers getting it only when they upgrade their pin), keeping `impacted_repos` compatible across `diff`, `brief_diff` (`src/main.rs:304-333`), and `presubmit::select` (`src/presubmit.rs:104-121`).
4. **Required pin-matrix tests:** Base commit (exit `0`); older indexed commit (exit `0`, consumer listed in `upgrade_impact`); older unindexed commit (exit `3`); unrelated repo's stale pin not reached by query (exit `0`).
5. **Sequencing gate:** Land PR 7 **strictly after PRs 3, 4, and 5** (and PR 6).
6. **Doc & test parity in the same PR:** Update contract B2 ([docs/contracts-b1-b8.md](contracts-b1-b8.md)), `AGENTS.md`, `README.md`, `src/main.rs:2`, `docs/designs/linchpin-0.3.0-architecture.md:39,60`, and existing exit-`3` tests (`tests/conformance_gates.rs:237-258`, `tests/system_tests.rs:239-245`, `tests/primitives_and_mcp.rs:368-380`, `tests/oracle_and_release.rs:980-1003`, `tests/api_and_quality.rs:175-195`).

**Merge policy (`presubmit` & B8):**
- **`upgrade_impact` never blocks a merge.** Record it in `diff` output and the receipt; `presubmit::select` must not push `unmapped:<repo>` for `upgrade_impact` repos.
- **`immediate_impact` runs those consumers' checks and blocks merge only if a check fails (exit `1`) or cannot run (exit `3`).**
- **Dependency classification (locked **C-4**):** `workspace:*`, local `replace` inside the same repo, and branch-following deps → `immediate_impact` (checked at PR commit). External `replace` → pins that target. Version range with no lockfile → gap, exit `3`.

### Missing implementation links (`PR 4`)

Following links alone is insufficient: in Prometheus (`e358251872`), 43 types have a `NewDiscoverer` method, yet `scip-go` 0.2.10 links only the 6 in the interface's own package because it reads the interface from a test-included build while other packages use the non-test build (`gopls` [once had the same bug](https://go.googlesource.com/tools/+/a27fdba2771b0ff59adfc5ea08ce9eac8387fc01)).

| Fix | Wrong answers marked complete | Partial answers the gap rule causes |
| --- | --- | --- |
| None: linchpin today | 61 | 0 |
| Follow links in the index | 20 | 0 |
| Also report `MISSING_IMPLEMENTATION_LINK` where a link may be missing | 0 | 41 (20 real + 21 conservative) |
| Also merge links from a run with `--skip-tests` | 0 | 31 |

The initial rule (calibrated on the first 200 symbols; caught all 13 wrong answers in the **remaining 398**) compares method sets inside one target and across targets using its package:
- Resolve Go embedded-struct promoted method sets transitively so indexed embeds (like `sync.Mutex` or loggers) do not trigger false gaps; emit `MISSING_IMPLEMENTATION_LINK` when an embedded type comes from an unindexed package.
- Any `Error() string` method counts as a possible match because Go's built-in `error` interface is implicitly satisfied across packages.
- Keep the rule even after reporting the bug upstream to `scip-go`. TypeScript comparison against `tsserver` has not been run yet.

## Architecture `[R1: single crate]`

Every request passes one authorization layer, and every answer refers to one snapshot. A snapshot fixes one primary commit per repo, while pinned dependency checks resolve historical target fact files at each consumer's exact pinned commit from the catalog.

```mermaid
%%{init: {"theme": "neutral"}}%%
flowchart TD
  web["Web UI (1d)"] --> query["Authorization & sync query engine"]
  mcp["MCP (stdio)"] --> query
  cli["CLI / CI"] --> query
  query --> search["Built-in text search / Sourcegraph (R3)"]
  query --> catalog["Async Catalog<br/>SQLite or Postgres"]
  query --> verify["Verification (checks, presubmit, receipts)"]
  verify --> catalog
  query --> facts["Async BlobStore + local LRU cache<br/>Complete immutable .lpf v1"]
  verify --> facts
  hosts["Git hosts (GitHub, GitLab)"] --> mirrors["Bare Git mirrors (branches & tags)"]
  mirrors --> search
  mirrors --> poller["Poller / R2 scheduler"]
  poller --> catalog
  poller --> workers["Sandboxed workers<br/>(no DB or bucket creds)"]
  agents["Agent service (Python, R2+)"] --> mcp
  agents --> catalog
  workers --> ingest["Privileged ingest<br/>(checks provenance, builds .lpf)"]
  scip["CI SCIP import<br/>(post-merge separate-job signed)"] --> ingest
  ingest --> facts
  ingest --> catalog
```

### Single crate in Release 1 (`PR 9` skipped → Release 2)

Milestone **1a** and **1b–1d** remain a **single Rust crate (`linchpin`)** under `src/` (no 7-crate workspace split in Release 1). Before PR 11, break the existing cycle between `src/store.rs` and `src/ingestion.rs` by moving `ArtifactStore` out of `src/store.rs`, and extract `oracle::changed_lines` out of `src/oracle.rs` into a shared diff helper so `primitives.rs` does not depend on `oracle.rs`.

Module map for Release 1 (`1b–1d`):
- `src/model.rs` (IDs, `SymbolKey`, edges, gaps, digests, `ConfinedDir`, `parent_or_dot`)
- `src/auth.rs` (`AuthorizedScope`, `GrantPolicy`, cursor signing, `WeightedFairQueue`, metrics)
- `src/facts.rs` (`.lpf` v1 encoder/decoder, local LRU disk cache, per-section SHA-256 verification)
- `src/catalog/{mod,sqlite,postgres}.rs` (async `Catalog` trait)
- `src/blobs/{mod,local,s3}.rs` (async `BlobStore` trait)
- `src/ingestion.rs`, `src/scip.rs`, `src/supply.rs`, `src/runtime.rs`, `src/import.rs`, `src/provenance.rs`
- `src/engine.rs`, `src/search.rs`, `src/primitives.rs`, `src/syntax.rs`, `src/history.rs`, `src/mirror.rs`, `src/text.rs`
- `src/checks.rs`, `src/oracle.rs`, `src/presubmit.rs`, `src/ratchet.rs`, `src/release.rs`
- `src/hosts/{mod,github,gitlab}.rs`, `src/api.rs`, `src/mcp.rs`, `src/web/`, `src/main.rs`

*(Release 2 crate-split prerequisites recorded now: extract `changed_lines` & `AuthorizedScope` into leaf `core`; remove `From<rusqlite::Error>` from `src/model.rs:76`; move `open_store*` from `src/engine.rs:17` to `app`; place `syntax.rs` & `ratchet.rs`; update `fuzz/Cargo.toml:15`, `.github/workflows/ci.yml:103`, and `ci/affected-fuzz-targets.sh:27-48`.)*

### Async boundary, synchronous query engine (`1b`)

- **`Catalog`** (SQLite, Postgres) and **`BlobStore`** (local disk, S3/GCS) are **async** (`tokio` + `rustls`, no OpenSSL).
- The **query engine stays synchronous**: multi-hop graph walks (`walk`, `diff`, `wave`, `capsule`) and iterative re-export closure run inside `tokio::task::spawn_blocking` via a bounded **async trampoline**:
  1. Async handler opens **one `REPEATABLE READ` Postgres snapshot** (or SQLite read tx) pinned to `(view_id, subject_auth_epoch)`.
  2. Sync engine runs on cached `.lpf` handles and loaded catalog rows; whenever it hits an unloaded package/historical target/blob, it yields `EngineStep::NeedData { packages, pinned_targets, blobs }`.
  3. Async handler fetches missing items in parallel (bounded cap) against the same snapshot and resumes the sync engine until `EngineStep::Done(result)`.
- `src/api.rs` and `src/mcp.rs` (moving blocking `io::stdin()` read off the async runtime thread) must never block Tokio workers.

```rust
#[async_trait]
pub trait Catalog: Send + Sync {
    async fn open_snapshot(&self, view_or_alias: &str, subject: &str) -> Result<CatalogSnapshot>;
    async fn resolve_repo_alias(&self, host: &str, path: &str) -> Result<Option<RepoRecord>>;
    async fn subject_auth(&self, subject: &str) -> Result<Option<SubjectAuthRecord>>;
    async fn lookup_targets_by_package(&self, snap: &CatalogSnapshot, pkg: &PackageKey) -> Result<Vec<TargetFactRef>>;
    async fn lookup_pinned_target(&self, snap: &CatalogSnapshot, repo_key: &str, commit: &str, target: &str) -> Result<Option<TargetFactRef>>;
    async fn register_blob_uploading(&self, sha256: &str, size_bytes: u64, footer_sha256: &str, owner: &str) -> Result<BlobLease>;
    async fn mark_blob_staging(&self, sha256: &str, etag: &str) -> Result<()>;
    async fn commit_view(&self, view: &ViewRecord, refs: &[TargetFactRef], pkg_rows: &[PackageRow]) -> Result<()>;
    async fn swap_pointer(&self, alias: &str, view_id: &str, expected_view_id: Option<&str>) -> Result<PointerInfo>; // Conflict on mismatch
    async fn rollback_pointer(&self, alias: &str, target_view_id: Option<&str>) -> Result<PointerInfo>;
    async fn record_head(&self, head: &HeadRecord) -> Result<()>;
    async fn get_heads(&self, repo_keys: &[String]) -> Result<Vec<HeadRecord>>;
    async fn pin_receipt_blobs(&self, receipt_id: &str, sha256s: &[String], expires_at: Option<Timestamp>) -> Result<()>;
}

#[async_trait]
pub trait BlobStore: Send + Sync {
    /// Conditional create-only write (`If-None-Match: *` / `ifGenerationMatch=0`).
    /// Returns existing ETag if identical content already exists; fails on mismatch.
    async fn put_immutable(&self, key: &str, bytes: Bytes, sha256: &str) -> Result<String>;
    async fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Bytes>;
    async fn get_full(&self, key: &str) -> Result<Bytes>;
    /// Conditional delete (`If-Match: <etag>`).
    async fn delete_if_match(&self, key: &str, etag: &str) -> Result<()>;
}
```

### Deployment topology (single-machine vs team install)

- **Single-machine:** One `linchpin` binary (SQLite catalog, local disk `.lpf` blobs, local bare Git mirrors).
- **Team install (`1b–1d`):** Multiple stateless `linchpin` server replicas share Postgres + S3/GCS `.lpf` blobs. Bare Git mirrors run either on a shared read-write-many volume or as a dedicated internal mirror service (or per-server local rebuild from hosts).

### Reuse / Remove plan (`Cargo.toml`, `deny.toml` `ignore = []`)

| Existing crate / module | Action |
| --- | --- |
| `process-wrap` (`src/checks.rs`) | Reuse for `git ls-remote`, clones, `git grep`/`log -S`, and sandboxed indexers |
| `cap-std` (`src/model.rs`) | Reuse for local blob store & mirror confinement |
| `governor` (`src/auth.rs`) | Reuse for per-host 4-conn / HTTP 429 rate limiting |
| `petgraph` (`src/primitives.rs`) | Reuse for transitive Go embeds & iterative re-export closure |
| `reqwest` 0.12 (`rustls-tls`) | Reuse via a **shared** `reqwest::Client` (fix `src/search.rs:274` per-call client creation) |
| `src/syntax.rs` (`tree-sitter`) | Reuse for Go/TS/TSX/Python/Rust AST/signature hashing & history (note: no Java or C/C++ grammars exist yet; align grammar crate versions) |
| `roaring` | Removed in PR 12. A table that maps packages to fact files replaces it |
| `tokio` (`Cargo.toml:48`) | Add `fs`, `io-util`, `sync` features as needed in `1b` |
| New crates (run 1-day `cargo deny` + `#![forbid(unsafe_code)]` spike before `1b`) | Thin `rustls`-only picks: `tokio-postgres` (no macro proc-crates), minimal `object_store` (or SigV4/GCS over `reqwest`), `zstd` (check pure-Rust/advisory status vs `ruzstd`), `ed25519-dalek` (unify offline provenance & future cross-org receipts), `git` CLI via `process-wrap` (not `git2`/`gix`), and `cosign` binary vs pure-Rust Sigstore verifier |

## Storage `[R1: 1b]`

Move immutable code facts out of SQL into **one complete, immutable `.lpf` v1 file per target for each new version** (`blobs/sha256/<hex>.lpf`). **Release 1 has zero deltas, tombstones, or compaction** (PR 13 deferred to Release 2+). Unchanged targets are skipped via inheritance (PR 14); unreferenced blobs are removed after a grace period.

### Measurements (baseline prototype, pre-`zstd` layout)

|  | Current SQLite | SQLite normalized | Fact file (prototype) |
| --- | --- | --- | --- |
| TypeORM (`a68efbacdf`, 304,099 facts) | 319.6 MB | 16.5 MB | 4.8 MB (`< 10 MB` Release 1 limit) |
| Prometheus (`e358251872`, 437,881 facts) | 394.4 MB | 15.7 MB | 6.2 MB |
| Added by 1-line edit in TypeORM | 333.9 MB | Not measured | ~4.8 MB complete file (0 bytes if target skipped; Release 1 limit: **`< 10 MB per version`**) |
| Median symbol lookup | 13–16 µs | 9–11 µs | 1.4–2.2 µs |
| P99 symbol lookup | 105–327 µs | 42–66 µs | 10–32 µs |

Three rounds on two cores, data in memory; all returned identical rows for ~3,000 symbols per repo. Size and update cost — plus object-store shareability and SHA-256 receipt pinning — motivate `.lpf` v1.

### What goes where

| Data | Store |
| --- | --- |
| Repos/aliases, `subject_auth`, pointers, `pointer_history`, `heads` (`1c`), view manifests, `target_fact_refs`, `package_directory`, `fact_blobs`, `receipt_pins`, jobs (`R2`) | Async SQL `Catalog` (SQLite or Postgres) |
| Complete immutable target `.lpf` v1 files (defs, refs, `implements`, signatures, AST hashes, method index, occurrences, `skipped_files`, packages) | Async `BlobStore` (`blobs/sha256/<hex>.lpf`) + bounded local LRU disk cache |
| Compressed source SCIP archives (for future format rebuilds) | Async `BlobStore` (`scip/sha256/<hex>.scip.zst`), tracked in `fact_blobs(kind='scip_source')` — **excluded** from the `< 10 MB` `.lpf` target limit |
| Definitions for every past file version (`1c`) | Async `BlobStore` (`history/blob/<git_blob_id>.lpf`), retained via GC roots |
| Commits, trees, and file contents | Bare Git mirrors (keep-refs `refs/linchpin/pinned/<repo_key>/<sha>`) |
| Text index (`1c`) | Compressed `.text` files next to the `.lpf` files, with a small index in the catalog |

### Byte-level `.lpf` v1 fact-file format (no deltas, no `mmap`)

Implemented in `src/facts.rs` (PR 11). All integers are **little-endian**. Equal facts always give equal bytes, so two `scip-go` runs on one commit give the same file name even though `scip-go` lists symbols in a different order each time.

**Lossless rule:** an edge goes into the compact columns only when they reproduce its proof exactly. Any other edge is stored verbatim in `METADATA`. The encoder returns an error rather than drop a fact.

Encodings used below:

- `str`: `u32` byte length, then UTF-8 bytes. `strs`: `u32` count, then that many `str`.
- `column`: `u32` count, then that many `u32`. `NONE` is `u32::MAX`.
- `lists`: one `column` of end positions (one per symbol), then one `column` of items grouped by symbol.
- `texts`: one `column` of byte lengths. The text itself is in one run at the start of the section, in the same order, so a reader keeps that run instead of copying each string.
- `doc_id` and `sym_id` are positions in the sorted document and symbol tables.

#### Fixed Header (64 bytes, offset `0..64`)

| Offset | Size | Field | Value / Notes |
| --- | --- | --- | --- |
| `0` | 8 | `magic` | `b"LPFACT\x00\x01"` |
| `8` | 2 | `format_version` | `2u16`. Version 2 adds what a skipped Go file defines |
| `10` | 2 | `flags` | `0u16` (reserved; no delta flag in v1) |
| `12` | 4 | `position_encoding` | `0`=unknown or mixed, `1`=UTF-8, `2`=UTF-16, `3`=UTF-32. `DOCUMENTS` holds the value for each file |
| `16` | 4 | `section_count` | `7u32` |
| `20` | 44 | `reserved` | zero-filled |

#### Sections (7 sections, offsets referenced by footer directory)

Every section is compressed with `zstd` (codec `1`, level 9). The reader **enforces hard caps before allocating**: `compressed_len <= 64 MiB`, `uncompressed_len <= 256 MiB`, `section_count <= 32`.

1. **`METADATA` (`kind = 1`):** `repo_key`, `target`, `indexed_commit`, `indexer`, `indexer_version` (`str` each), optional `inputs_sha256`, then the edges stored verbatim: `(src, kind, dst, proof)` as `str` each, sorted.
2. **`DOCUMENTS` (`kind = 2`):** sorted by `relative_path`: `(relative_path, language, position_encoding: u32, included: u8, file_sha256 [optional 32B])`.
3. **`SYMBOL_INDEX` (`kind = 3`):** the run of text for this section, then the following, then the byte length of that text as `u32`. Raw versioned symbols as `texts`, sorted by `(versionless join key, symbol)`, so a lookup of either form is one binary search. Then symbol metadata, one row per symbol that has any: `sym_id`, `kind`, `sig_truncated` and `def_doc_id` as `column`s; `signature`, `doc_sig`, `enclosing_type`, `method_name`, `ast_hash` and `access_modifier` as one `texts` each; `embedded_types` as a `column` of end positions (one per row) and one `texts`.
4. **`POSTINGS` (`kind = 4`):** `lists` of occurrence positions by symbol; the `implements` relations as `column`s `(implementer, interface, source, is_reference)`, where `source` is `0` = SCIP relationship or `1` = `ts-extends`; `lists` of relation positions by interface, for finding implementers.
5. **`OCCURRENCES` (`kind = 5`):** sorted by `(doc_id, span, sym_id, roles)`, as `column`s `(doc_id, start_line, start_col, end_line, end_col, sym_id, roles)`. Eliminates `SCAN_BUDGET = 10_000` for cursor lookups without loading other files.
6. **`METHOD_INDEX` (`kind = 6`):** one `column` of the metadata rows that have a method name, sorted by `(method_name, row)`.
7. **`PACKAGES_AND_SKIPPED` (`kind = 7`):** referenced packages `(scheme, manager, package_name, observed_versions[])`, then skipped files `(path, language, reason, package_name, imports[], identifiers[], flags[])`.

Left out of the file on purpose:

- **`scip_sha256s`:** `scip-go` output differs between runs, so its digest would change the file name. The catalog has it as `target_versions.scip_src_sha`.
- **`evidence`:** a file must not vouch for itself. The catalog holds it.
- **`commit`:** the file states only what was indexed. The catalog says which commits it serves.
- **Gaps:** they stay on the catalog row until PR 12.
- **`@supply` and `@runtime` evidence:** it comes from no indexed commit. PR 12 decides where it lives.
- **Blob IDs, signature and member-set hashes, diagnostic severity, build flags, import paths and re-exports:** nothing extracts them yet. A later format version adds them with the feature that needs them.

The decoder also checks that every index (`POSTINGS`, `METHOD_INDEX`) agrees with the facts it covers. Digests prove a file is what its writer produced, not that the writer was right.

`FactFile::verify` runs once, before a file enters a store. It adds the section digests to what `decode` checks. `decode` skips them, because the digest of the whole file already covers every section.

Measured on v0.5.0 facts, 11 runs each, median (range). Build and encode use one core. Decode is limited by inflating and checking `SYMBOL_INDEX`, and uses two cores:

| | TypeORM (310,233 edges) | Prometheus (443,757 edges) |
| --- | --- | --- |
| File size | 2.86 MB | 4.13 MB |
| Build in memory | 1,025 ms (1,010–1,134) | 1,018 ms (995–1,119) |
| Encode | 206 ms (203–215) | 273 ms (268–327) |
| Decode the whole file | 23 ms (19–31) | 24 ms (23–31) |
#### Fixed Footer & Byte-Range Integrity (fixes `F8`)

- **Directory (`section_count * 64` bytes):** per section: `kind: u32`, `codec: u32`, `offset: u64`, `compressed_len: u64`, `uncompressed_len: u64`, `sha256_uncompressed: [32B]`.
- **Trailer (48 bytes + 8-byte end magic = 56 bytes):** `directory_offset: u64`, `directory_len: u64`, `footer_sha256: [32B]` (SHA-256 of directory bytes), `end_magic: b"LPFEND\x01\x00"`.
- **Verification on every read:**
  - Full download: stream to temp file, verify full-file SHA-256 == blob key, verify `footer_sha256` == `fact_blobs.footer_sha256`, atomic `rename()` into bounded LRU disk cache (default 10 GiB).
  - Byte-range read (cold object-store pod): `Range: bytes=-504` fetches trailer + 7×64B directory in one GET; verify `footer_sha256 == fact_blobs.footer_sha256` (from catalog); then range-GET only needed section(s), decompress within `uncompressed_len` cap, and verify `sha256_uncompressed` matches directory entry. Any mismatch discards bytes, retries once, then fails closed with an I/O error / gap.

### SQL Catalog DDL (SQLite & Postgres, `1b`)

*(Postgres uses `TIMESTAMPTZ`, `BIGSERIAL`, `BYTEA`/`TEXT`; SQLite uses ISO-8601 RFC 3339 `TEXT` and `INTEGER PRIMARY KEY AUTOINCREMENT`.)*

```sql
-- Repos, under an opaque key that never changes, and every name each one has had
CREATE TABLE repos (
  repo_key     TEXT PRIMARY KEY,   -- rk_ + 32 hex digits
  host         TEXT NOT NULL,
  host_repo_id TEXT,               -- NULL when the manifest gives none
  path         TEXT NOT NULL,      -- the current path
  UNIQUE (host, host_repo_id)
);

CREATE TABLE repo_aliases (
  host     TEXT NOT NULL,
  path     TEXT NOT NULL,
  repo_key TEXT NOT NULL REFERENCES repos(repo_key),
  active   BOOLEAN NOT NULL,       -- false once another repo takes the name
  PRIMARY KEY (host, path, repo_key)
);
CREATE UNIQUE INDEX one_holder ON repo_aliases (host, path) WHERE active;

-- Content-addressed blobs & two-phase GC state machine
CREATE TABLE fact_blobs (
  sha256        TEXT PRIMARY KEY,
  kind          TEXT NOT NULL CHECK (kind IN ('lpf', 'scip_source', 'history_lpf')),
  state         TEXT NOT NULL CHECK (state IN ('uploading', 'staging', 'committed', 'deleting')),
  size_bytes    BIGINT NOT NULL,
  footer_sha256 TEXT,          -- required when kind IN ('lpf','history_lpf')
  etag          TEXT,
  lease_owner   TEXT,
  expires_at    TIMESTAMPTZ,   -- lease expiry for 'uploading'/'staging'
  created_at    TIMESTAMPTZ NOT NULL
);

CREATE TABLE views (
  view_id     TEXT PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  manifest    TEXT NOT NULL,   -- canonical JSON (v1 or v2)
  created_at  TIMESTAMPTZ NOT NULL
);

CREATE TABLE view_pointers (
  alias      TEXT PRIMARY KEY,
  view_id    TEXT NOT NULL REFERENCES views(view_id),
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE pointer_history (
  seq        BIGSERIAL PRIMARY KEY, -- SQLite: INTEGER PRIMARY KEY AUTOINCREMENT
  alias      TEXT NOT NULL,
  old_view   TEXT,
  new_view   TEXT NOT NULL REFERENCES views(view_id),
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE target_fact_refs (
  view_id        TEXT NOT NULL REFERENCES views(view_id),
  repo_key       TEXT NOT NULL REFERENCES repos(repo_key),
  target         TEXT NOT NULL,
  snapshot_sha   TEXT NOT NULL,
  indexed_commit TEXT NOT NULL,
  inputs_sha256  TEXT,
  lpf_sha256     TEXT NOT NULL REFERENCES fact_blobs(sha256),
  scip_src_sha   TEXT REFERENCES fact_blobs(sha256),
  evidence       TEXT NOT NULL CHECK (evidence IN ('exact', 'approximate')),
  PRIMARY KEY (view_id, repo_key, target)
);
CREATE INDEX idx_tfr_pinned ON target_fact_refs (repo_key, indexed_commit, target);

CREATE TABLE package_directory (
  view_id      TEXT NOT NULL REFERENCES views(view_id),
  scheme       TEXT NOT NULL,
  manager      TEXT NOT NULL,
  package_name TEXT NOT NULL,
  repo_key     TEXT NOT NULL,
  target       TEXT NOT NULL,
  lpf_sha256   TEXT NOT NULL REFERENCES fact_blobs(sha256),
  PRIMARY KEY (view_id, scheme, manager, package_name, repo_key, target)
);

CREATE TABLE receipt_pins (
  receipt_id TEXT NOT NULL,
  sha256     TEXT NOT NULL REFERENCES fact_blobs(sha256),
  expires_at TIMESTAMPTZ,
  PRIMARY KEY (receipt_id, sha256)
);

-- Per-subject authorization & cursor epoch (prevents cross-pod stale cursors & global DoS)
CREATE TABLE subject_auth (
  subject            TEXT PRIMARY KEY,
  auth_epoch         TEXT NOT NULL,
  last_synced_at     TIMESTAMPTZ NOT NULL,
  readable_repo_keys TEXT NOT NULL   -- sorted JSON array of repo_key
);

-- Milestone 1c head tracking
CREATE TABLE heads (
  repo_key    TEXT NOT NULL REFERENCES repos(repo_key),
  ref         TEXT NOT NULL,
  sha         TEXT NOT NULL,
  observed_at TIMESTAMPTZ NOT NULL,
  source      TEXT NOT NULL CHECK (source IN ('webhook', 'poll', 'ci')),
  PRIMARY KEY (repo_key, ref)
);
```

Schema migrations track version in `schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`. Postgres `swap_pointer` uses `SELECT ... FOR UPDATE` on `view_pointers` (retrying serialization conflicts up to 3 times).

### Distributed atomicity & safe two-phase GC

Across Postgres and S3/GCS (no 2PC):
1. **Privileged `ingest` only** (never workers!):
   - Insert `fact_blobs(sha256, state='uploading', lease_owner, expires_at, created_at)` **before** uploading to S3/GCS (eliminates crash-before-insert orphans).
   - `PUT` with create-only precondition (`If-None-Match: *` / `ifGenerationMatch=0`); on `412 Precondition Failed`, verify existing object's ETag/SHA-256 and refresh lease.
   - Update `fact_blobs SET state='staging', etag=...`.
   - Inside `commit_view` transaction: `SELECT ... FOR UPDATE` all referenced `fact_blobs` rows; abort and re-upload if any is missing or `'deleting'`; insert `views`, `target_fact_refs`, `package_directory`, and flip `state='committed'`.
2. **Two-phase GC (`linchpin gc`, configurable retention & 24h minimum grace window):**
   - Select rows where `created_at < now - grace`, `(state = 'uploading' AND expires_at < now)` OR `(0 refs across views, pointer_history, target_fact_refs, package_directory, receipt_pins, and retained views within retention window)`, using `FOR UPDATE SKIP LOCKED`; set `state = 'deleting'`.
   - `DELETE` object from S3/GCS conditionally (`If-Match: <etag>`).
   - Delete `fact_blobs` row after bucket delete succeeds.
   - Also prune Git keep-refs (`refs/linchpin/pinned/<repo_key>/<sha>`) only when no retained view or receipt references `<sha>`.
   - **Test-only fault hooks:** Injectable `Clock` trait and `PreCommitCrashHook` for Milestone `1b` GC/crash acceptance tests.

### Local store, as built

The first PR 12 steps keep one SQLite database and put fact files in `<database>.blobs/sha256/<hex>.lpf`. Two tables replace the old fact tables:

- `batches(id, facts_sha256)`: which file holds each batch.
- `directory(key, reverse, batch)`: which batches to open for a node. The key is the package of a symbol, the repo of a file, or the node itself. `reverse` separates edges that arrive at the node from those that leave it, so looking up a definition does not open every consumer.

The rules that keep answers honest:

- Files are written and synced before the row that names them is committed. A crash can leave unused files, never a row that names a missing one.
- A missing or damaged file fails the query. It is never read as an empty one.
- `publish` reads each file back and compares it with the facts before storing it.

Two limits remain. Lookups by method name or embedded type open every file in the view, because the directory lists only packages. Unused files stay until garbage collection exists.

### Lookups across repos & hot packages

1. Extract `(scheme, manager, package_name, descriptor)` from the symbol (retaining observed version as disambiguator when a target resolves >1 version of the same package).
2. Query `package_directory` in the active snapshot (plus `target_fact_refs` by `idx_tfr_pinned` for Decision A2 pinned library commits).
3. Lookup in matching `.lpf` files via LRU cache or verified byte-range reads.

*(At 100 packages/target, 5,000 targets = 500,000 rows. A prototype lookup across 1,000 files / 5.5 GB took 67 ms in-memory and 0.6 s from disk on 1 thread. Hot-package per-package inverted indexes are **deferred** out of Release 1 behind a measured P95 > 0.5 s trigger at 5,000 targets.)*

### Options rejected

| Option | Reason |
| --- | --- |
| All facts in Postgres | One DB holds every version of every index and rewrites rows on each push |
| Graph database | Queries follow a few hops inside one snapshot; adds another required server |
| RocksDB ([Glean](https://engineering.fb.com/2024/12/19/developer-tools/glean-open-source-code-indexing/)) | Built for mutable data; pays compaction + C++ build cost for immutable facts |
| Parquet + DuckDB | Analytical scans; offer later as an export |
| Object storage with no SQL | [Conditional writes](https://aws.amazon.com/blogs/storage/building-multi-writer-applications-on-amazon-s3-using-native-controls) handle pointers, not package/alias/permission/lease queries |
| `.lpf` deltas/tombstones/compaction in R1 | Deferred (PR 13): complete immutable `.lpf` avoids overlay/tombstone bugs while keeping TypeORM `< 10 MB per version` |

## Data model `[R1: 1b]`

### Repo identity (`PR 10`)

Implemented in `src/repos.rs`. A repo is stored under an opaque `repo_key` (**C-1**) and is read and printed as `host/path`, at any depth. Names become keys when a request arrives, and keys become names just before the answer leaves. Fact files store paths relative to the repo, so a rename rewrites nothing.

```text
repo:rk_9f8a...
file:rk_9f8a...//src/quote.ts
```

- **Key:** a hash of `(host, host_repo_id)`, or of `(host, path)` when the manifest gives no ID. Without an ID, a renamed repo is a new repo.
- **File IDs** split at exactly one `//`, checked as written and again once every escape is decoded, and both sides must be valid relative paths. A grant on `acme/api` therefore never matches `acme/api/secret`.
- **Reading a name:** if the first segment is `local` or contains `.` or `:`, it is a host. Otherwise the repo is local, so `demo/shop` means `local/demo/shop`. This rule never looks at what is stored, so a name cannot change meaning when another repo is ingested.
- **Printing a name:** the shortest form that reads back as the same repo: `demo/shop`, `github.com/acme/api`, `local/example.org/pricing`.
- **Rename:** the key stays, and both names work until another repo takes the old one.
- **Takeover:** a repo with a different key that arrives under a used name gets the name. The old alias stays with `active = false`, so it can still be scrubbed. If the old repo has no other name, it is printed as its key.
- **Grants** (`AuthorizedScope::resolve`) cover the repo that has the granted name now. A grant can also name a `repo_key`. A name moves one way only: a manifest that gives a name back to a repo that lost it is refused, because everyone granted the repo that has the name now would see the other one. To ingest an old commit, use the name the repo has today.
- **Gaining an ID:** the first manifest with a `host_repo_id` gives the repo a new key. The database records the change. When a later manifest updates that repo, a view built with `--base` moves its old rows and the pins on it to the new key, whatever the repo is called by then. From then on, a manifest that names the repo without its ID is refused.
- **Scrubbing** covers gaps stored at ingest. One about a denied repo is dropped, and so is one in an evidence row that mentions a denied repo by key or by any name it has had, with or without the host. A longer name that belongs to an allowed repo does not count as a mention. A gap in the caller's own repo stays, and only its detail is withheld, because dropping it would make an incomplete answer look complete. Gaps that a query finds are built from what the caller can already see, so they are not scrubbed: a name in them can match a hidden repo by chance.
- **Pins** are stored by key when the repo is known at ingest. Otherwise they keep the full name and are resolved on each read.
- **Older databases** are refused (`PRAGMA user_version`), because their IDs would silently miss facts. There is no migration: linchpin has no users yet, so ingest the manifests again.

#### Manifest v2 schema (v1 keeps working with `host = "local"`)

PR 10 reads `version`, `host`, `host_repo_id` and pins that start with a host. The other new fields below come with later PRs.

Note: `host_repo_id` **must be a JSON string** (not integer) because `serde_jcs` (RFC 8785) rounds integers outside `±(2^53 - 1)` ([docs/contracts-b1-b8.md](contracts-b1-b8.md)). Existing v1 Go fixtures (`examples/go/manifest.json`, `"repo": "example.org/pricing"`) map to `local/example.org/pricing`.

```json
{
  "version": 2,
  "view": "main-2026-12-27",
  "host": "github.com",
  "targets": [
    {
      "repo": "acme/web",
      "host_repo_id": "123456789",
      "commit": "<40-hex>",
      "target": "web",
      "status": "indexed",
      "scip": ["web/index.scip"],
      "scip_sha256s": ["<64-hex>"],
      "provenance": "web/sigstore.bundle.json",
      "inputs": "<64-hex>",
      "skipped_files": [{"path": "win.go", "reason": "build_tag", "language": "go"}],
      "checksums": {"src/index.ts": "<64-hex>"},
      "pins": {"github.com/acme/pricing": "<40-hex>"}
    },
    {
      "repo": "acme/web",
      "host_repo_id": "123456789",
      "commit": "<40-hex>",
      "target": "cli",
      "inherit": true,
      "inputs": "<64-hex>"
    }
  ]
}
```

*(Locked **C-12**: server mode rejects v1 manifests and self-declared `verified: true` by default with no flag required; only local CLI mode accepts them.)*

### Cross-version symbols, `implements` edges, and AST/signature diffing (`PR 0, 2, 3, 6`)

- **SCIP symbol grammar & `SymbolKey`:** Replace `src/scip.rs:156` (`.replace("  ", "\0").splitn(5, ' ')`) with a real SCIP symbol-grammar parser supporting backtick-escaped UTF-8 (including `\n`/`\r`/`\t`). Align `\x7f` handling across `src/scip.rs:153` and `src/model.rs:323`, and use a bijective control-char-free encoding for logs/metrics/`gap.detail` (decoded before B5 scrubbing). Update `src/store.rs:78-85` (`symbol_hash_u64`), `src/engine.rs:444-526,587-609`, `src/search.rs:200-211,229`, and `src/primitives.rs:36-45,117,404,477`. Retain observed version as disambiguator when a target resolves >1 version of the same package, and bind each dependency alias to its resolved `(host_repo_id, commit)` pin (preventing `go.mod replace` / fork collisions). *(Locked **C-3**: keep the raw versioned symbol in storage and output; add a versionless join key `(scheme, manager, package_name, descriptor)`. When a consumer uses two versions of one package, use the version string to choose; if that does not settle it, emit `AMBIGUOUS_VERSION`.)*
- **`implements` edges (`PR 3`):** Decode `Document.symbols` (tag 3), `Index.external_symbols` (tag 3), `SymbolInformation`, `Relationship` (`is_implementation`), and `Signature` (`vendor/scip/scip.proto`). Add `("implements", "scip", "scip")` to `SIGNATURES` (`src/model.rs:21-37`) and `schema/edge.schema.json`. Direction: `impl_symbol --implements--> iface_symbol`. Expand `implements`/`implemented_by` in `refs`, `diff`, and `capsule`.
- **Multi-SCIP merge (`PR 3` / `PR 21`):** `--scip` / `scip[]` accepts multiple files per target (e.g., Go default + `--skip-tests`); requires matching `indexer`, `indexer_version`, and document checksums, unions occurrences and `implements` links deterministically, and records sorted `scip_sha256s[]`.
- **Signature & AST hashes (`PR 6`):** Store a normalized Tree-sitter declaration-signature hash (`sha256:<hex>`) and a comment-stripped, whitespace-normalized AST hash per definition (in `Edge.proof` during `1a`, `.lpf` `SYMBOL_INDEX` in `1b`), **explicitly preserving semantic/compiler directives** (`//go:build`, `//go:embed`, `//go:linkname`, `/// <reference`, `@ts-expect-error`, `# type: ignore`). Validate `scip-typescript` `signature_documentation` / `documentation[0]` against `tsserver` before relying on it for TS signatures.

| Change in PR | Consumers reported in `diff` |
| --- | --- |
| Symbol removed, signature changed, optional→required narrowing, Go struct field reordering, Go `iota` constant shift, union variant added, or enclosing interface/type gained a required method/field (propagated transitively through embedded interfaces) | Everything referencing or implementing the symbol or enclosing type (even when the new member has `0` refs); implementers count as changed |
| Body only changed (AST hash changed; signature, access modifiers & member set unchanged; signature not truncated) | No build break; callers listed under `behavioral_impact` (non-blocking). Per **C-7**: `documentation[0]` already holds TS inferred return types; if that signature is truncated, treat a body edit as possible impact; compare access modifiers via Tree-sitter because SCIP drops them |
| Comment/whitespace only (AST hash unchanged; directives unchanged) | None |

### Multi-symbol `refs` schema & keyset pagination (`PR 2, PR 8`)

- **Unified multi-symbol shape (locked **C-5**):** `refs` ALWAYS returns `symbols[]` (each entry carrying `{ symbol, definition }`) plus a flat `results[]` where each row includes `"symbol"`. Top-level `"symbol"` and `"definition"` fields are removed. `capsule` includes all symbols at the focus position within one token budget.
- Keyset pagination removes the `200`-item wall across CLI (`--limit`, `--cursor`), HTTP (`/v1/refs`), and MCP (`refs`).
- Sort key: `(symbol, file, range: [i32; 4] numeric compare — fixing lexicographic range.to_string() at src/search.rs:242, target_fact_sha256)` (never mutable `batch`).
- Cursor envelope binds `(view_id, subject, subject_auth_epoch, query_digest, sort_key)` with HMAC signature in server mode. A valid paginated page sets `truncated: false` (so TypeORM's 2,176 `DataSource` refs exit `0` across pages).
- In `1a` (before `.lpf` `OCCURRENCES`), replace `SCAN_BUDGET = 10_000` (`src/search.rs:147,154,229`) with a streaming single-file SQL scan guarded by a byte/memory cap.
- Avoid the 10-gap cap (`src/search.rs:367-373`) dropping skipped files (e.g. Prometheus's 38 files) by supporting gap pagination / `--all-gaps`.

### Inherited targets (`PR 14`)

```json
{"target": "web", "inherit": true, "inputs": "<sha256>"}
```

- `base view` is selected explicitly via `--base <view>` (or the repo's branch pointer).
- Refuse inheriting from any non-`exact` base target.
- Scan the commit tree for newly added project files (`go.mod`, `package.json`, `pyproject.toml`, etc.) and emit `UNINDEXED` if omitted from the manifest.
- If `inputs` mismatches base view's stored `inputs_sha256`, record `INPUTS_MISMATCH` and quarantine/omit stale facts.
- An inherited target takes the new commit as `snapshot_sha` and keeps its original commit in `indexed_commit`. Provenance verification and `exact` bind to `indexed_commit`. Per **C-8**, R1's `inputs` hash drops dependency interface hashes but includes files of dependencies inside the same repo; keep both codes (`INPUTS_CHANGED` = normal change in `diff`; `INPUTS_MISMATCH` = wrong `inputs` claim in an inherited manifest).

### Head tracking (`PR 15`)

| Freshness | Meaning |
| --- | --- |
| `current` | Snapshot commit equals `heads.sha` |
| `behind` | Snapshot commit is an ancestor of `heads.sha` |
| `diverged` | Branch was rewritten (snapshot commit not on branch; **treat unfetched `heads.sha` as `unknown`, never `diverged`**) |
| `unknown` | No head recorded, unfetched commit, or last observation older than fixed configurable 10 minutes (per **C-10**, always return `last_checked_at` / `observed_at`; do not grow window with poll cycle) |

- `heads.source`: `webhook` (webhook-triggered `ls-remote`), `poll` (scheduled poll), `ci` (CI-reported, lower trust than `ls-remote`). Clear deleted refs during poll. Coalesce/rate-limit webhook `ls-remote` bursts per `(repo_key, ref)`.
- `--require-fresh` checks **only repos touched by the query** and exits `3` for anything except `current`.

### Response envelope, `evidence`, and `VerdictEnvelope` evolution

Every query response carries: `coverage` (`indexed_scope` / `partial`, or `discovery_only` for text search — locked **C-2**), `freshness` (worst-of across queried repos; `"unknown"` until `1c`) + `last_checked_at`, `scope_restricted: bool` (`!scope.is_unrestricted()`, always emitted), `cleared_repos` (B5-filtered), `cleared_via` (`"negative_name_search"`), and per-result `evidence`:

| Evidence | Source | Can support `COMPLETE` receipt? |
| --- | --- | --- |
| `exact` | SCIP at `indexed_commit`, matching checksums, **post-merge protected-branch** trusted provenance | Yes (with `scope_restricted: false`) |
| `observed` | Recorded trace or consumer trial that ran | Yes (for runtime/trial claims, with `scope_restricted: false`) |
| `approximate` | Text search, Tree-sitter (incl. `history` without SCIP), extraction rule, Sourcegraph API, or SCIP without post-merge trusted provenance (incl. PR builds & agent recipes) | No (may add candidates/gaps only) |
| `inferred` | Model output | No (may add candidates/gaps only) |

*(Separate receipt field `cleared_via` records negative-name-search clearances so `approximate`/`inferred` never remove gaps.)*

**`VerdictEnvelope` compatibility (`src/release.rs:113-181`):** Existing structs enforce `#[serde(deny_unknown_fields)]`. Add `receipt_schema_version` (default `1`) and optional `#[serde(default, skip_serializing_if = "Option::is_none")]` fields for `cleared_repos`, `cleared_via`, `scope_restricted`, `upgrade_impact`, `immediate_impact`, `freshness`, `repo_key`, `provenance_verified` (`false` for PR-built indexes), and `fact_blob_sha256s[]` so v1 receipts still verify and `replay`.

## Indexing thousands of repos `[R2]`

Empirical sample: 250 public repos (70 Kubernetes, 70 Cloud Foundry, 110 OSS-Fuzz); 244 readable (23s listing over 4 connections): 165 (68%) SCIP-supported with project file, 47 (19%) C/C++, 9 (4%) SCIP-supported without project file, 23 (9%) shell/no source. Auto-indexing 36 random Go/TS/JS/Python repos: 29 wrote an index (median 29 CPU-s, mean 95, max 414; 7 omitted >2% of source files silently; avg 6.9 MB SCIP), 2 timed out (5–7 min), 5 picked the wrong language (e.g., Log4j with `package.json`).

- **4 steps:** (1) list repos (size, push, archived/excluded shown as gaps — org policy may waive archived repos), (2) mirror branches & tags, (3) text/outline/history (no build), (4) ranked precise indexes (libraries first, then recent searches/pushes).
- **Job key (deterministic):** hash of `(host_repo_id, commit, target, recipe, indexer, indexer_version, build_flags, lockfile_sha256, os_arch_or_container_digest, trust_tier)`.
- **Build cache:** Partition strictly by **`(host_repo_id, trust_tier)`**. **No unmerged PR branch** (fork or same-repo) may write to a protected-branch cache. Prometheus cold = 8 min; warm = 7–67s (median 15s).
- **Rate limit:** ≤4 connections/host via `governor`, backoff on HTTP 429 ([GitHub limit](https://docs.github.com/en/repositories/creating-and-managing-repositories/repository-limits): 15 Git reads/s/repo).
- **Failure classes:** `no_indexer`, `wrong_language`, `missing_toolchain`, `private_dependency`, `build_failed`, `timeout`, `out_of_memory`, `empty_index`, `file_mismatch`, `unaccounted_files`, `invalid_provenance`.
- **Capacity estimate:** 5,000 targets ≈ 130 CPU-hours (4h on 32 cores) and ≈ 3.5 GB as `.lpf` (if Go workers double-index with `--skip-tests`, add ~2× Go CPU time).

## Full history `[R1: 1c, PR 16]`

|  | Prometheus (`e358251872`) | TypeORM (`a68efbacdf`) |
| --- | --- | --- |
| Commits | 22,341 | 6,616 |
| Source file versions (sampled 150 commits) | ~10.4M | ~11.7M |
| Distinct source file versions | 39,353 | 33,595 |
| Full clone / treeless clone | 300 MB (13.0s) / 25 MB (1.4s) | 45 MB (3.3s) / 10 MB (0.7s) |
| Tree-sitter definitions (all distinct versions) | 244s, 1.4 MB (36,600 Go) | 52s, 0.9 MB (33,528 TS) |

- **Layers:** Commits/trees/blobs (all branches & tags; keep-refs `refs/linchpin/pinned/<repo_key>/<sha>` prevent `git gc` from pruning view/receipt commits); Tree-sitter definitions (every distinct version, labeled **`approximate`**); precise SCIP (branch heads, release tags & raw commit SHAs pinned by consumers, deployed commits — Prometheus v3.0.0: 211s / 516 of 549 files; v2.45.0: 138s; v2.25.0: 97s; v2.10.0: 68s; v2.0.0: 0 of 157, no `go.mod`); Zoekt text index (default + release branches, priority-ranked up to Zoekt's [64-branch cap](https://handbook.gitlab.com/handbook/engineering/architecture/design-documents/telescope/engine-underneath/)). On-demand older text uses `git grep` / `git log -S` via `process-wrap`.
- **Clone rules:** Fetch branches & tags only (never `git clone --mirror` on GitHub — Prometheus has 14,962 PR refs vs 1,563 branches/tags). Optional `git backfill` ([experimental](https://git-scm.com/docs/git-backfill)); fallback to standard partial/full clone if unavailable. Write [commit-graph with changed-path filters](https://git-scm.com/docs/git-commit-graph) (0.15s → 0.04s median of 7 runs on `tsdb/db.go`).
- **Caveats:** Shallow/imported repos emit `HISTORY_TRUNCATED`; renames and Tree-sitter-only entries carry `approximate`; 83/70,128 old file versions failed to parse (skip & record parse error); squash-merge branch commits fetched on demand on GitHub.
- **Commands:** `linchpin history <symbol>`, `linchpin refs <symbol> --at <ref>`, `linchpin pins <repo> --before <sha>`.

## Agents on Antigravity `[R2+]`

Agents draft deterministic recipes, mismatch repros, link rules, consumer tests, and cited descriptions; linchpin runs them without a model. Model output is always `inferred` (accepted deterministic rules are `approximate`; traces/trials are `observed`; never build the reference graph with a model — see [arXiv:2601.08773](https://arxiv.org/abs/2601.08773)).

- **Isolation (fixes `F22`):** Agent jobs read from `Catalog` and invoke `linchpin mcp` (`view`, `search`, `refs`) spawned with a **strict per-repo `LINCHPIN_AUTH_POLICY`** (single failing repo + declared readable deps, zero DB/secret env vars). Agents never run builds directly; `BuildRecipe` runs in a sandboxed worker with outbound traffic routed through an allowlisting registry proxy that blocks arbitrary URLs/paths/queries. Stop after 3 failed attempts.
- **Auth & schema:** Company Google Cloud project (never pool individual accounts per [Antigravity FAQ](https://antigravity.google/docs/faq/)); `structured_output()` returning `None` counts as failure; JSON job envelopes keep the runner swappable. *(Per **C-9**, the untested Antigravity SDK 0.1.24 Python snippet is omitted here; R2 agent integration specifies the runner contract.)*

## Host adapter `[R1: 1d, PR 17–18]`

```rust
#[async_trait]
pub trait HostAdapter: Send + Sync {
    async fn list_repos(&self) -> Result<Vec<RepoRecord>>;
    async fn resolve(&self, path: &str) -> Result<RepoRecord>;
    fn verify_webhook(&self, headers: &HeaderMap, body: &[u8]) -> Result<HeadHint>;
    async fn readable_repos(&self, user: &HostUser) -> Result<BTreeSet<RepoKey>>;
    fn capabilities(&self) -> Capabilities;
}
```

- **Push & poll flow:** Webhook validates signature, queues coalesced `git ls-remote` (reply <10s; [GitHub never redelivers failed webhooks](https://docs.github.com/webhooks/using-webhooks/handling-failed-webhook-deliveries)). Scheduled poll (default cadence 5 min):
  - **GitHub only (`PR 17`):** batched **GraphQL** head queries (100 repos/request); run `git ls-remote` when a head changes or a webhook arrives to confirm ref integrity before fetching.
  - **GitLab (`PR 18`), Bitbucket (`R5`), generic Git:** **`git ls-remote`**.
- **Check surfaces:** GitHub [Check run](https://docs.github.com/en/enterprise-cloud%40latest/rest/checks/runs) (50 annotations/req, paginated/truncated summary); GitLab [external commit status](https://docs.gitlab.com/ci/ci_cd_for_external_repos/external_commit_statuses) + MR comment ([20-level subgroups](https://docs.gitlab.com/user/group/subgroups/)); Bitbucket Cloud [Code Insights](https://support.atlassian.com/bitbucket-cloud/docs/code-insights/) (1,000 total / 100 per req). *(Per **C-9**, `HostAdapter::publish` is deferred to Release 3; when added it must take `audience: &AuthorizedScope` so unauthorized consumers never appear on PR surfaces.)*

## Sourcegraph and SCIP import `[R1: 1c, PR 19 & 21; Sourcegraph R3]`

### `linchpin import` (`PR 21`)

```bash
linchpin import index.scip [index-no-tests.scip ...] \
  --repo github.com/acme/web --host github.com --host-repo-id 123456789 \
  --commit "$COMMIT_SHA" --target web [--base <view>] \
  [--provenance sigstore.bundle.json | --offline-sig sig.json] [--out manifest.v2.json]
```

Hashes matching files (rejects dirty working tree or HEAD mismatch), computes `inputs_sha256` and sorted `scip_sha256s[]`, extracts lockfile pins, merges multiple SCIP files deterministically, and emits a Manifest v2 JSON. **Only post-merge protected-branch provenance verified via separate-job Sigstore (or scoped offline team key) marks the target `exact`.** PR builds remain `approximate` / unverified.

### Text search (built in, `Sourcegraph` in `R3`)

- **Built in (`src/text.rs`, closes `F4`):** Replaces the Zoekt companion server that this design first chose. A second server had to be installed, kept in step with every loaded commit, and trusted to hide repositories. Text now belongs to a commit in the catalog, so a search reads exactly the commits of its view, and only those that the caller may see. Files are packed in path order into compressed pieces of about 1 MiB. Each piece has a 32 KiB index of its three-letter groups, and only pieces that can match are opened. A piece ends at a file whose path decides it, so commits share most pieces. Results never count as evidence: coverage is `discovery_only` at best.
- **Measured** on 69,045 files (1.7 GB on disk, 1,849 pieces, 189 MB stored) with 4 cores, seven runs each. Text that is nowhere took 39 to 208 ms for twelve different words, and 46 ms for the middle one. A word made of common letter groups takes longest, because more pieces may hold it and have to be opened. A regular expression that no index can narrow took 824 ms (809 to 881). Reading the index of every piece is the limit for text, and unpacking all pieces is the limit for regular expressions.
- **Sourcegraph (`R3`, optional; CI runs without it):** Always `approximate`, never used for negative clearance, caller's own token, never cross-user cached, timeout/error returns gap. *(Per **C-9**, a `TextSearch` trait is deferred to Release 3.)*

## Security

- **Zero-oracle & per-subject revocation (`B5`):** Sync readable repos into `subject_auth(subject, auth_epoch, last_synced_at, readable_repo_keys)` in Postgres (default max sync age: 5 min, configurable; deny if stale). Rotate `subject`'s `auth_epoch` on revocation so stale cursors fail immediately across all server pods without disrupting other users. Never leak denied repo names or aliases in `edges`, `nodes`, `gaps`, `cleared_repos`, counts, cursors, or errors. `scope_restricted` is strictly `!scope.is_unrestricted()`.
- **Worker & sandbox isolation (`B6`):** Sandboxed workers (container/microVM boundary) hold **no** host credentials, **no** DB access, **no** fact-bucket access, and only job-scoped registry tokens behind an allowlisting egress proxy. Only privileged `ingest` writes `.lpf` blobs and commits to `Catalog`. Build caches are partitioned by `(host_repo_id, trust_tier)`; **no unmerged PR branch** writes to a protected-branch cache.
- **Index provenance signing (locked `F2`):**
  - **Only post-merge runs on a protected branch count as `exact`.**
  - **Signing runs in a separate job** from the build (never inside the job executing PR code).
  - **A PR's index may drive the PR check, but the receipt must say it is unverified, and it can never approve a release or become the base of another view.**
  - Verify Fulcio OIDC cert extensions (`iss`, `repository_id == host_repo_id`, commit-pinned/ruleset-locked `job_workflow_ref`, forbidding `workflow_run`/`pull_request_target`) and bind `(repo_key, host_repo_id, indexed_commit, target, indexer, indexer_version, build_flags, scip_sha256s[], inputs_sha256, skipped_files_sha256, job_workflow_ref, ref)`.
  - Offline installs use a team-managed Ed25519/ECDSA key **scoped per `(host, repo_key)`** with explicit expiry and revocation list.
  - Agent-recipe outputs without protected-branch provenance are always `approximate`.
- **Bucket isolation:** Only the server reads the fact-file bucket.
- **Receipt signing (locked **C-12**):** Migrate receipts to Ed25519 in Milestone `1c` and remove HMAC in the same PR. Server mode rejects v1 manifests and self-declared `verified: true` by default (only local CLI mode accepts them).

## Releases & milestone order

Executed strictly in order (**1a → 1b → 1c → 1d**); full PR 0–22 tables, files, live checks, and limits live in [docs/plans/release-1.md](plans/release-1.md):

| Milestone | Ships | Key PRs (`docs/plans/release-1.md`) |
| --- | --- | --- |
| **1a** | Cross-version SCIP symbol fix + correctness fixes on current single-crate codebase (no crate split) | **PR 0**, **PRs 1–8** (PR 1 finishes relative-manifest `parent()` fix; PR 7 carries Decision A2 after PRs 3–5) |
| **1b** | Break `ArtifactStore` cycle (no 7-crate split — **PR 9 skipped**), host-aware identity (`//` + `host_repo_id`), complete immutable `.lpf` v1 (no deltas/tombstones — **PR 13 deferred**), async `Catalog` (SQLite + Postgres) & async `BlobStore` (local + S3/GCS) with sync query engine | **PRs 10–12** |
| **1c** | Target inheritance, heads/freshness, Git mirrors + history, built-in text search, iterative re-export clearance, `linchpin import` + post-merge separate-job provenance | **PRs 14, 15, 16, 19, 20, 21** |
| **1d** | GitHub (GraphQL poll + Check runs), GitLab (`git ls-remote` + commit status/MR comment), Web UI + minimal sequential mirror sync for `docker compose up` | **PRs 17, 18, 22** |

Later releases: **R2** (7-crate split, scheduler, workers, recipes, agent build repair, coverage page), **R3** (server PR checks, link rules, Sourcegraph, breaking-change benchmark), **R4** (`wave` + `multi-gitter` + consumer trials), **R5** (Bitbucket, Java/Rust/.NET/C++, alerts, trends, Sourcegraph migration).

### Key Release 1 acceptance tests (mapped to milestone)

| Milestone | Test |
| --- | --- |
| **1a** | Fresh clone passes `369/369` tests (`v0.4.1`) and `(cd examples && linchpin ingest demo.json)` exits `0` (**PR 1**) |
| **1a** | Cross-version Go: index `examples/go/pricing` with `scip-go` without `--module-version`, pin `shop` → strict `refs` on `Quote` finds `shop` (**PR 0**) |
| **1a** | Outside check: 200 random symbols per repo (`TypeORM a68efbacdf`, `Prometheus e358251872`), 0 wrong `COMPLETE` vs `gopls`/`tsserver`, ≤20% partial |
| **1a** | `TSDBAdminStats.Delete` lists 1 caller + 5 implementers; adding a required interface method reports existing implementers (**PR 3, 4, 6**) |
| **1a** | `MaxHeadChunkFileSize` exits `3` naming Windows-only file; indexed Go embeds emit no false gap; TS imports emit gap (**PR 5**) |
| **1a** | `DataSource` (TypeORM) returns all 2,176 refs across pages, exit `0`; embedded field `tsdb/db.go:1529` returns both symbols (**PR 2, 8**) |
| **1a** | Decision A2 pin matrix: base (`0`), older indexed (`0` + `upgrade_impact`), older unindexed (`3`), unrelated stale pin (`0`) (**PR 7**) |
| **1b** | `acme/api` on two hosts stay separate; grant on `acme/api` returns nothing from `acme/api/secret`; renamed denied repo alias scrubbed (**PR 10**) |
| **1b** | Complete `.lpf` v1 matches SQLite for every symbol; deterministic SHA-256 across 2 `scip-go` runs; TypeORM `.lpf` **`< 10 MB per version`** (**PR 11, 12**) |
| **1b** | Postgres 16 + S3-compatible fake/MinIO parity vs SQLite + local (ignoring timestamps/`execution`): multiprocess CAS race (1 winner, N-1 `Conflict`), crash-before-commit leaves 0 dangling refs, injectable-clock 24h GC grace protects in-flight uploads (**PR 12**) |
| **1c** | Partial update: changing 1 of 10 targets runs 1 indexer; wrong `inputs` emits `INPUTS_MISMATCH`; inheriting non-`exact` fails (**PR 14**) |
| **1c** | Unfetched/new commit, force push (`diverged`), stale head (`unknown`), `--require-fresh` scoped to queried repos (**PR 15**) |
| **1c** | Post-merge protected-branch separate-job Sigstore → `exact`; PR / fork / PR-editable workflow → unverified / `approximate`, never approves release or becomes base view (**PR 21**) |
| **1c** | Iterative re-export search clears unindexed repos (no `NO_LOCKFILE`); adding package turns partial; B5 hides unauthorized repos in `cleared_repos`/`gaps` and blocks scoped `COMPLETE` receipts (**PR 20**) |
| **1c** | Full suite passes with no Sourcegraph configured (**PR 19**) |
| **1d** | Missed webhook recovered by GraphQL (GitHub) / `git ls-remote` (GitLab); revoked user loses access & cursors fail within sync TTL; 4-level GitLab group loads; 100 repos searchable within 15 min of `docker compose up` (proposed target; measure first) (**PR 17, 18, 22**) |

## Risks

| Risk | Response |
| --- | --- |
| New features land before wrong answers are fixed | Finish `1a` (PR 0 + PRs 1–8) before `1b–1d`; PR 7 waits on PRs 3, 4, and 5 |
| Private repos fail auto-indexing more often than public sample | Surface failure classes from day one; target largest blocker class first |
| Too many partial answers cause teams to disable checks | Keep partial answers ≤20% in `verify-linchpin`; tune Go/TS before adding languages |
| Input hash misses a real input | Nightly re-index random sample (e.g., 2%) of inherited targets and alert/invalidate receipts on fact drift |
| New indexer version drops refs or links | Compare against `gopls`/`tsserver` on pinned repos before accepting a new version |
| `.lpf` format changes | Retain compressed source SCIP archives (`scip/sha256/<hex>.scip.zst`) for offline rebuilds |
| Agent-written rule adds false links | Require precision target (e.g., ≥95% on 50-item sample), keep `approximate`, drop below target |
| R1 scope (incl. Postgres + object storage) slips | Stage `1a → 1b → 1c → 1d` with green CI gates; PR 9 & PR 13 already deferred |

## Decisions

### Locked

- [x] **Release 1 storage (`F15`):** Ship SQLite + local disk **and** Postgres + S3/GCS object storage in Release 1 (`1b`). Complete immutable `.lpf` v1 per target per version — **no deltas, tombstones, or compaction** (PR 13 deferred). TypeORM `.lpf` limit: **`< 10 MB per version`**. Async `Catalog`/`BlobStore`, sync query engine (`MissingBlobs` trampoline + `spawn_blocking`).
- [x] **Single crate in Release 1 (`F9`):** Skip PR 9 (defer 7-crate split to Release 2). Break `src/store.rs` ↔ `src/ingestion.rs` (`ArtifactStore`) cycle before PR 11.
- [x] **Provenance signing (`F2`):** Only **post-merge runs on a protected branch** count as `exact`, signed in a **separate job** from the build (Sigstore OIDC bound to protected workflow, plus per-repo offline team key). PR indexes may drive PR checks, **but the receipt must say it is unverified and can never approve a release or become the base of another view**.
- [x] **Scoped completeness (`F3`, `C-2`):** Keep `indexed_scope`/`partial`; add `scope_restricted: true` for limited callers regardless of query results; strict exits `0` with the flag set; release approval rejects `scope_restricted: true`; `UNVERIFIED_BINDING` for unauthorized pins emitted only when reached and never names the library.
- [x] **Pinned-commit strict semantics (`Decision A2`, PR 7):** Six conditions across all strict queries after PRs 3–5. `upgrade_impact` never blocks merge; `immediate_impact` runs consumers' checks and blocks only if one fails or cannot run.
- [x] **Head polling:** Batched GraphQL for GitHub only; all other hosts keep `git ls-remote`.
- [x] **Unindexed-repo clearance & Go skipped files:** No `NO_LOCKFILE` gap (iterative re-export search, gap if a re-exporter cannot be checked). Indexed Go embedded types do not require a gap in skipped files; TS keeps the gap rule.
- [x] **Milestone order (`F1`):** `1a` (PR 0 + PRs 1–8) → `1b` (PRs 10–12) → `1c` (PRs 14–16, 19–21) → `1d` (PRs 17–18, 22).

### Resolved EGM decisions (`C-1`–`C-12`)

- [x] **C-1 (`F5`):** Opaque immutable `repo_key` derived from `(host, host_repo_id)` (or from `(host, path)` when the host ID is absent); accept/print `host/path` resolved on ingress; fact files store repo-relative paths; internal `file:<repo_key>//<rel_path>`.
- [x] **C-2 (`F3`):** Keep `indexed_scope`/`partial`; add `scope_restricted: true` for limited callers regardless of query results; strict exits `0` with flag set; release approval rejects `scope_restricted: true`; `UNVERIFIED_BINDING` for unauthorized pins only when reached, never naming the library.
- [x] **C-3 (`F11`):** Keep raw versioned symbols in storage and output; add versionless join key `(scheme, manager, package_name, descriptor)`; disambiguate multi-version consumers by version string, else emit `AMBIGUOUS_VERSION`.
- [x] **C-4 (`F14`):** `workspace:*`, local same-repo `replace`, and branch-following deps → `immediate_impact` at PR commit; external `replace` pins target; version range w/o lockfile → gap, exit `3`; failed consumer check → exit `1`; unrunnable check → exit `3`.
- [x] **C-5 (`F15`):** `refs` always emits `symbols[]` + flat `results[]` with per-row `"symbol"`, removing top-level `"symbol"`/`"definition"`; `capsule` includes all symbols at focus position within one token budget.
- [x] **C-6 (`F19`):** Add Go rules only with compiler-proven misses, keeping `verify-linchpin` partial `< 20%`; TS interface member add/remove follows references to its other members.
- [x] **C-7 (`F20`):** No blanket TS inferred-return rule (`documentation[0]` holds it); body edits with truncated signatures count as possible impact; compare access modifiers via Tree-sitter.
- [x] **C-8 (`F23`, `F37`):** Drop dependency interface hashes from R1 `inputs` hash, keeping same-repo dependency files; keep both `INPUTS_CHANGED` (normal change) and `INPUTS_MISMATCH` (wrong manifest claim).
- [x] **C-9 (`F29`):** Defer `HostAdapter::publish` and `TextSearch` trait to R3; remove untested Antigravity SDK 0.1.24 Python snippet.
- [x] **C-10 (`F32`):** Keep fixed configurable 10-minute `heads` staleness window and return `last_checked_at` / `observed_at`.
- [x] **C-11 (`release-1.md` setup step 3):** Add the 5 guidelines to `AGENTS.md` in the `verify-linchpin` PR.
- [x] **C-12 (`F35`):** Server rejects v1 manifests and self-declared `verified: true` by default (local CLI only); Ed25519 receipts land in `1c`, removing HMAC in the same PR.

### Open external decisions

- [ ] Which organization is the first fleet trial? Proposed: 200 to 500 repos that already have working CI.
- [ ] Which repos may send code to a model, and which Google Cloud project pays? Proposed: each organization opts in, and the default is off.
- [ ] Can customers export indexes already uploaded to Sourcegraph, and do its [API terms](https://sourcegraph.com/docs/code-navigation/how-to) allow this use? *(The linked doc page does not say.)*

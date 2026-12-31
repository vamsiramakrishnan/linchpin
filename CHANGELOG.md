# Changelog

All notable changes to `linchpin` are documented in this file.
CLI exit codes (`0/1/2/3`), HTTP `409` strict-query semantics, and JSON wire/receipt schemas are preserved across `0.3.0` → `0.4.0`.

## [Unreleased]

## [0.11.0] - 2026-12-31

- `load` now makes the maps of TypeScript code itself, as it does for Go. You can ask who uses a function in a repository or workspace without preparing anything. It installs the packages, finds the project files, and also maps files that no project lists, such as tests. You need Node.js and `scip-typescript`. Without them, the code is loaded as text, as before, and `text_only` says why.
- `load` now links TypeScript repositories that use each other's packages, so "who uses this function?" covers all of them. It finds the commit that a package version was released from, loads older releases that are still in use, and leads from the compiled files of a package to its source. Such uses were gaps before.
- A TypeScript file that misses an import used to put every name in its imports in doubt. Now it only does that for names it contains.
- Fixed `load` for a folder that is a shallow clone, such as one made with `git clone --depth 1` or by a build server. Git started thousands of copies of itself and never finished. It also stayed at the old commit after such a clone moved on. 0.10.0 and earlier have this bug.
- Fixed answers that were called complete although a version wasn't known. If a Go project uses two modules from one repository, and `load` finds the commit of only one of them, uses of the other were counted as uses of that same commit. Now the project gets no commit for that repository, and answers about it say `UNVERIFIED_BINDING`.

## [0.10.0] - 2026-12-31

- **Breaking:** databases from 0.9.0 and earlier are refused. Move yours away and load your repositories again.
- Fixed wrong "no break found" answers from `breaks` and `diff`. A project can stop compiling because a library it uses, such as `controller-runtime`, uses the name you changed. Linchpin only looked at the project's own code, so it missed that. In a test with 57 public Go projects and 4 edits, 30 answers were wrong for this reason, and now none are. `load` now also reads the libraries between your repositories. `breaks` shows them under `through`, and its summary says which of them need a change first.
- If you made a Go project's map yourself instead of with `load`, `breaks` and `diff` now list it under `not_checked` where they used to say "no break found". Nobody has looked at the libraries in between. Breaks in the project's own code are still named.
- `load` and `breaks` can now read longer answers from Go. For large projects they gave up with "it printed too much to read".
- `load` now takes repositories in any language. Before, it turned away those without Go code, so you couldn't even search them. Now you can search their text, and answers that don't cover them say so. If none of your repositories has Go code, you don't need Go or `scip-go`. In the output of `load`, `text_only` replaces `not_loaded`.
- Questions over many repositories are faster. With 61 public Go repositories loaded, "who uses this function?" took 1.1 to 1.4 seconds each time an agent asked. Now the first answer takes about 0.6 seconds, and the next ones about 0.1. Linchpin used to unpack every map several times for each question.

## [0.9.0] - 2026-12-30

- `breaks` now compiles the projects it isn't sure about. Before, it listed them under `may_break` and left the compiling to you. A project that compiles with your edit moves to `no_break_found`, and one that doesn't moves to `breaks` with the compiler's messages. What can't be compiled on your computer stays in `may_break` with the reason. Use `--no-compile`, or `"compile": false` for the MCP tool, to skip this.
- Fixed a hidden gap in `load`. Linchpin leaves lines that look like secrets out of what it shows, but it also left them out of what it read from Go. If a package didn't compile and its folder or the error had a word like `token`, `secret` or `password` in it, Linchpin missed that and called the map complete. Run `load` again to find out if this affects you: it makes every map once more.
- Fixed `load` and `breaks` for folders with such a word in their path. They failed with "cannot change to '[REDACTED]'".
- Fixed `load` for Go code that calls C. One such repository made the whole command fail with "invalid identifier component", and nothing was loaded. The files that call C aren't in the map, so they are searched as text, and `gaps` names those that may use what you ask about.

## [0.8.0] - 2026-12-29

- **Breaking:** databases from 0.7.0 and earlier are refused. Move yours away and load your repositories again.
- Added `linchpin breaks`, also as an MCP tool. Edit a Go library, run it in that folder, and it lists the loaded repositories that stop compiling because of your edit, with the file and line. You don't need to commit first. Projects that already had trouble with the loaded version are listed apart. The MCP tool needs `--workspace-root`.
- `diff` uses the same comparison as `breaks`, so it is certain more often:
  - A removed or renamed Go field or method is a certain break for the projects that use it. Before, that was always "may break". It stays "may break" if an included type could still supply the name.
  - If a function's arguments or results changed, `diff` reads how each Go project calls it. A call with too few or too many arguments is a certain break, and a new optional argument no longer warns about projects that only call the function. This needs the text that `load` keeps.
  - If only the name of a Go type changed, projects that use the type without writing its name, as in `log.New().Info()`, no longer get a warning. They still compile.
  - A Go name that is gone from the library counts as gone, even if a file outside the library's map, such as one for Windows, uses the same name. Only a file that may define it leaves doubt.
  - A new name for a parameter, or `any` in place of `interface{}`, no longer counts as a change.
  - Projects that use a type like `prometheus.CounterOpts`, which takes its fields from another type (`type CounterOpts Opts`), can now be checked. They used to be `not_checked`.
- Fixed a missed warning in `diff` for a library that brings along a newer version of another one. In a Go build, a project that moves to the new version gets both, but `diff` compared only the library you named. It could say "no break found" for a project that stops compiling because of the other library. It now compares both and lists the other one under `also_moves`. If the other one isn't loaded at the right commit, the project is `not_checked`.
- Fixed a missed warning in `diff` for a Go struct that includes another type with a tag after it, such as `Base` with `yaml:",inline"`. A change to the included type wasn't passed on.
- Fixed `load` for programs that carry files made by a build, such as the pages of a web app. Without those files Go refuses the package that embeds them and everything that uses it, so the main program was missing from the map. In Alertmanager 22 files were affected. Go now gets empty files in their place. Your copy of the repository isn't changed.
- Code whose tests don't compile no longer counts as partly read. Only the test files do. This is common in older releases, whose tests may not compile with a newer Go.
- `refs` and `diff` now say what they checked, under `checked`: how many repositories, how many files their maps leave out, and whether any of those files may use the name. Before, a complete answer gave no sign that such files had been searched too.
- Loading a map is about a fifth faster on a computer with 4 cores, because source files are read at the same time.

## [0.7.0] - 2026-12-28

- **Breaking:** removed `--zoekt` and the `zoekt` field of `search`, which needed a Zoekt server that you ran yourself. Use `--mode text`. Databases from earlier versions are refused with a message to load again.
- Added `linchpin load`. It fetches Go repositories, makes a map of each module, works out which version of each other they use, and loads everything, older versions included. Run it again to pick up new commits.
- Added text search. `search --mode text` and `--mode regex` find lines in every file of the repositories that `load` fetched, at the commits it loaded. No other server is needed.
- Added `linchpin activity`, also as an MCP tool and `POST /v1/activity`. For a repository or file it shows the latest changes, their pull requests, the issues those closed, open issues about a name, and build results. It reads them from github.com when you ask, and says what it couldn't read.
- Added `partial_files` to manifest targets: files that the map covers only in part, because a dependency was missing or the code didn't compile. Answers mention them when they matter.
- Added `root` to manifest targets: the folder in the repository that the map was made in. Maps name their files from that folder, so a repository with several Go modules or TypeScript projects can now be loaded with the right file names. A target can also pin its own repository, for a module that uses an older release of the one next to it.
- Targets of a version 2 manifest can each name their own `host`.
- `query blast repo:…` now also lists repositories that use a package only through its compiled files, or only through names the library has since removed.
- `diff` now compares a proposed version with the version each consumer really uses, not with the base you name. It reports a break even if the name was already gone before that base, and says which consumers it couldn't check.
- Fixed unread Go files in folders named `build`, `dist` or `target`. They were passed over, so an answer could be called complete without them.
- Fixed old facts being used for a new commit. If a commit changed only a signature or an unread file, and no name moved, Linchpin kept the older version. `diff` could then miss a change, and an answer could be called complete when it wasn't. Load your repositories again under a new view name to get the right facts.
- Fixed "nobody uses this" answers for TypeScript libraries that ship compiled files, as most npm packages do. Their users' maps name `dist/index.d.ts` where the library's own map names `src/index.ts`, and Linchpin called the empty answer complete. `query`, `refs`, `capsule` and `diff` now add an `UNMATCHED_PACKAGE_REFERENCE` gap that names each such use.
- Fixed `query`, `capsule` and `diff` answers that were called complete although a file that wasn't read, such as a Windows-only one, uses the name. Only `refs` mentioned such files. `query` and `capsule` now also report the missing interface links and unlinked object fields that `refs` reports, for the name you ask about but not for the names a deep `query` reaches later.
- Fixed answers that were called complete although a file could not be read, because it is over 2 MB or is not text. Any name that such a file could use now gets a `SKIPPED_FILE_MATCH` gap that names the file. Load your maps again to get this for TypeScript, Python and Rust files that are not text.
- Fixed `npm ls --all --json` files that loaded without their packages and without a warning. npm leaves out package names unless `--long` is given, so they are now read from the download address. A package whose name or version is still unknown is an `unresolved_package` gap, and so is a project without a version.
- Queries on large TypeScript repositories are somewhat slower, because more is checked before an answer is called complete: in TypeORM the median went from about 70 to 83 ms.

## [0.6.0] - 2026-12-28

- **Breaking:** repos are now identified by host and full path, at any depth, such as `gitlab.com/group/sub/api`. File IDs use `//` after the repo: `file:demo/shop//checkout.ts`. Databases from 0.5.0 and earlier are refused with a message to ingest again.
- Added version 2 manifests with `host` and `host_repo_id`. A repo with an ID keeps its history when it is renamed. When a repo first gets an ID, a view built with `--base` moves its old rows and pins to the new key. A manifest that leaves the ID out again, or gives a name back to a repo that lost it, is refused. Version 1 manifests still work and describe local repos.
- **Breaking:** a name whose first segment contains a dot is now read as a host. A version 1 repo such as `example.org/pricing` is addressed as `local/example.org/pricing`.
- A grant on `acme/api` does not cover `acme/api/secret`, and gaps never mention a hidden repo by a current or former name.
- **Breaking:** facts are now stored in one immutable `.lpf` file per indexed target, in `<database>.blobs` next to the database. Move or copy the two together. A missing or damaged fact file fails the query. The `facts` table and the Roaring postings are gone, and a TypeORM ingest takes 4 MB on disk instead of 405 MB.
- One-off lookups that return few rows are slower, because each new process opens the fact file first: 14 rows in TypeORM went from 17 ms to 38 ms. Large ones are faster, and a running MCP or HTTP server opens the file once.
- Fixed symbol metadata that changed between `scip-go` runs on one commit. Declarations that share a symbol, such as Go blank identifiers, now merge the same way in any order, so `diff` can no longer report a `signature_changed` caused only by that order.
- Fixed gaps that callers with limited grants never saw, among them skipped TypeScript files. A gap about code the caller may see now always stays. If its detail mentions a hidden repo, the detail is withheld.
- Fixed `decoded_targets`, which listed repos the caller may not see.
- Fact files get the owner, group and permissions of the database, so whoever can read one can read both.
- Fixed an occasional "database has format" error when several processes opened a new database at once.

## [0.5.0] - 2026-12-27

### Correctness & SCIP Coverage (PRs 0–6)
- Added versionless cross-version SCIP symbol matching (`ParsedScipSymbol`, `symbol_join_key`, `symbol_join_keys` table + backfill, Roaring join-key hashing, and C-3 `AMBIGUOUS_VERSION` disambiguation).
- Fixed relative manifest ingestion via `parent_or_dot` so `linchpin ingest demo.json` inside `examples/` exits `0`.
- Accepted valid multiline backtick SCIP symbols and switched `refs` to the C-5 multi-symbol response shape (`symbols[]` + flat `results[]`).
- Decoded SCIP `implements` relationships and followed them transitively across `refs`, `diff`, and `capsule`.
- Added Go transitive promoted method-set detection emitting `MISSING_IMPLEMENTATION_LINK` when `scip-go` drops cross-package implementation links, plus nominal return-type and package-visibility checks.
- Inventoried skipped source files with Tree-sitter (Go/TS/Py/Rs) and emitted `SKIPPED_FILE_MATCH` where Go package/visibility/codegen or TS relative/default/package imports cannot clear the file.
- Upgraded `diff` to symbol-level `build_impact` vs `behavioral_impact` classification using directive-preserving Tree-sitter CST hashes, `sig_truncated`, access modifiers, and C-6 sibling interface member propagation.

### Pin Coverage & Pagination (PRs 7–8)
- Replaced eager view-wide `PIN_MISMATCH` checks with reachability-scoped strict pin verification at exact historical indexed commits (`PinSpec`, `UNPINNED_RANGE`, `immediate_impact` vs `upgrade_impact`/`upgrade_pins`, C-2 `scope_restricted`, and B8 rejection in `verify_promotion`).
- Added deterministic numeric `[i32; 4]` keyset pagination (`--cursor` / `next_cursor`) for `refs` across CLI, HTTP (`/v1/refs` with HMAC-SHA256 `RefsSignedCursorPayload`), and MCP (`cursor`), lifting the `refs` single-file scan cap to `REFS_SCAN_BUDGET = 500_000`.
- Eliminated ~700 KB `serde_json::Value` row deep clones in `check_pin_binding`, `check_pins_reaching`, `valid()`, and `capsule()`, and added the `batch_pkg_versions` `WITHOUT ROWID` index table with backfill and legacy fallback (TypeORM `DataSource` 5-pass solo pagination dropped from `4880.36ms` median to `86.56ms` pre-PR 8b / `99.81ms` post-PR 8b).

### TypeScript Parity & Real-Repo Verification (PR 8b + `verify-linchpin`)
- Expanded `new Class()` constructor references (explicit and implicit/inherited constructors, tagged `"relation": "constructor"`) in `refs` and `capsule` with pin checks and B5 scope filtering.
- Enabled sibling `implements` traversal strictly over `is_reference: true` edges (`scip-typescript` convention, preserving Go's `is_reference: false` isolation) and added single-pass Tree-sitter `interface extends` extraction emitting `"ts-extends"` `implements` edges and member links.
- Added same-batch/same-file TS overload resolution with sibling overload emission (`"relation": "overload"`; cross-file duplicates remain `AMBIGUOUS_DEFINITION`).
- Added `ANONYMOUS_STRUCTURAL_SYMBOL` (Rule 4A) and non-truncating 1-hop/2-hop `UNLINKED_OBJECT_LITERAL` (Rule 4B, preserving digit-ending property names and B5 guards).
- Added `.agents/skills/verify-linchpin` comparing `linchpin refs --require-complete` against `gopls` and `tsserver`: `verify-linchpin --repo all --max-partial-pct 20.0` exits `0` on both Prometheus (`wrong_complete=0`, `partial=29/200 = 14.5%`, `34.13ms` median) and TypeORM (`wrong_complete=0` down from `46`, `partial=32/200 = 16.0%`, `63.63ms` median), with `DataSource` returning all `2,213` unique refs (`2,176` direct + `37` constructor) across 12 pages.
- Preserved CLI exit codes `0/1/2/3`, HTTP `409` strict semantics, `#![forbid(unsafe_code)]`, and unmodified `examples/` fixtures (`404/404` tests pass).

## [0.4.1] - 2026-12-26

### Fixes & CI
- Tracked the three unmodified immutable `examples/*/index.scip` fixture artifacts (`examples/pricing/index.scip`, `examples/pricing-next/index.scip`, `examples/shop/index.scip`, previously ignored by per-subdir `.gitignore` rules) so fresh-clone GitHub Actions `CI` runs pass all 369 tests.
- Wired tracked `fuzz/seeds/<target>` directories (alongside writable `/tmp/fuzz-corpus/<target>` directories) into `.github/workflows/ci.yml` (`pr-fuzz`) and `.github/workflows/nightly.yml` (`long-fuzz`) so CI fuzzers start from curated seeds.

## [0.4.0] - 2026-12-26

### Security & Correctness
- Replaced hand-rolled YAML, JCS, confinement, graph, rate-limit, metrics, pooling, AST, and process-group code with 14 hardened crates under `#![forbid(unsafe_code)]` (0 `unsafe` blocks, 0 `libc`).
- Closed B5 zero-oracle authorization leaks across view gaps, `exists()`, raw/percent-encoded/delimiter `gap.detail`, `files`, evidence status, truncation oracles, `verify-pr`/`replay` candidate digests, CLI `ingest`/`pointer`, CLI/MCP env validation, duplicate HTTP identity headers, and pointer-alias view parity.
- Closed B2 epistemic honesty gaps: HTTP strict `require_complete: true` returns `409` across all read endpoints; batchless targets keep metadata/gaps; non-indexed targets with empty `gaps` synthesize `UNINDEXED`.
- Rejected non-canonical uppercase ASCII hex signatures in both pagination cursors (`src/auth.rs`) and release receipts (`src/release.rs`).
- Added streaming O(1)-memory `BoundedRedactor` in `src/checks.rs` (peak RSS on 64 MiB stdout+stderr flood reduced from `168.7 MiB` to `11.0 MiB`).
- Denied `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::panic` in non-test `src/` (`clippy.toml` test exemptions, `model::try_canonical`, 14 documented `#[expect]` sites).
- Hardened poisoned `RwLock`/`Mutex` guards to fail closed (`GrantPolicy`, `ArtifactStore`) or rebuild from SQLite (`SQLiteStore::postings`).

### Verification & Hardening
- Mapped invariants B1–B8 to enforcing code and failing tests in `docs/contracts-b1-b8.md`; split monolithic integration tests into single-contract suites and added 67 property/contract tests (`369` tests total, `0` skipped, `10/10` flake-free runs).
- Achieved `83.99%` region / `86.20%` function / `87.16%` line coverage (`cargo llvm-cov`).
- Phase 3 mutation testing across 10 core modules raised catch rate from `735/994` (`73.9%`) to `965/994` (`97.1%`) with `0` unexplained survivors (pre-Phase-5/7 measurement).
- Added `fuzz/` crate with 9 ASan/libFuzzer targets seeded from `examples/` (`10,647,215` runs in 60s/target during Phase 4) and `tests/system_tests.rs` (8 release-binary end-to-end tests covering CAS races, `SIGKILL`, locked/read-only/corrupt/`RLIMIT_FSIZE` DBs, grandchild timeout kills, 64 MiB redaction RSS, raw HTTP 413, and receipt tampering).

### Dependencies & Supply Chain
- Removed unused `http` crate; trimmed `tokio` from `["full"]` to `["macros", "rt-multi-thread", "net", "time"]`; moved `tower` to `[dev-dependencies]` (`Cargo.lock` `317 → 316`, release binary `21,511,888 → 21,415,840 B`).
- Upgraded `quick-xml 0.43` (`RUSTSEC-2026-0194`, `RUSTSEC-2026-0195`), `rusqlite 0.43` + `r2d2_sqlite 0.38` (`RUSTSEC-2026-0459`), and replaced unmaintained `chrono` (`RUSTSEC-2026-0543`) with `jiff 1`.
- Added `deny.toml` (`ignore = []`), `docs/serde-yaml-migration-plan.md`, and `docs/complexity-and-deps-audit.md`.

### CI Gates
- Added SHA-pinned, least-privilege (`permissions: {}` + job `contents: read`, `persist-credentials: false`, `--locked`) PR workflow (`.github/workflows/ci.yml`), nightly workflow (`.github/workflows/nightly.yml`), `ci/affected-fuzz-targets.sh`, `.github/CODEOWNERS`, and `docs/ci-gates.md` (all 9/9 PR gates empirically proven to fail on injected defects; `zizmor`: 0 findings).

### Library API (Additive / Typed Boundaries)
- Added typed Rust public structs/enums while preserving identical JSON wire serialization: `store::ExecutionStats`, `release::PromotionVerdict`, `release::RolloutVerdict`, `checks::{PlannedCheck, CheckRunEntry, CheckRunRecord}`, `model::try_canonical`, `GrantPolicy::try_epoch_and_secret`, and `mcp::run_mcp_io`.
- Complexity split for `main.rs::run_command` (`maxCC 73 → 33`), `primitives.rs::wave`, and `primitives.rs::overlay` (`maxCC 35 → 27`), deduplicating diff logic onto `oracle::changed_lines`.

## [0.3.0] - 2026-12-26
- Initial Rust implementation of Linchpin cross-repository symbol, build-pin, and delivery verification with pure-Rust `prost` SCIP decoding, SQLite + Roaring postings, atomic CAS view pointers, scoped HTTP API, warm stdio MCP server, protected check runner, mutation oracle, and signed 3-axis release receipts.

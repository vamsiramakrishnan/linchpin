# Changelog

All notable changes to `linchpin` are documented in this file.
CLI exit codes (`0/1/2/3`), HTTP `409` strict-query semantics, and JSON wire/receipt schemas are preserved across `0.3.0` → `0.4.0`.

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

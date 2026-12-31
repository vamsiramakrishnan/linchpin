# Phase 8: CI Gates, Workflow Hardening, and Defect Proofs

This document describes the pull-request (<10 min) and nightly CI workflows, human-review protections, verified local timings, and empirical defect-proof results demonstrating that every PR gate fails when its invariant breaks.

## 1. PR Workflow (`.github/workflows/ci.yml`)

Triggered on `push` to `main` and `pull_request`. Top-level `permissions: {}`; every job declares `permissions: contents: read`; every action is pinned to a verified 40-char commit SHA with `persist-credentials: false` on `actions/checkout`; all `${{ ... }}` expressions enter `run:` via step-level `env:`; all `cargo` commands pass `--locked`.

| Job | Trigger | Timeout | Checks |
|---|---|---|---|
| `verify` | `push`, `pull_request` | 9 min | `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo nextest run --locked --all-targets --no-fail-fast`, `cargo build --locked --release`, `bash ci/rebuild.sh`, `git diff --exit-code -- examples` |
| `security-static` | `push`, `pull_request` | 5 min | `cargo deny check`, `cargo machete .`, `cargo machete fuzz`, `zizmor .github/workflows` |
<<<<<<< Updated upstream
| `pr-mutants` | `pull_request` | 20 min per shard | `pr-mutants-plan` runs `ci/pr-mutant-shards.sh` to split the mutants in the `src/` diff into shards of about 6. `pr-mutants-shard` runs `cargo mutants --in-diff pr.diff --shard "${SHARD}" --test-tool nextest --baseline skip --timeout 150 -C --locked` on each. The whole test suite takes 50 to 60 seconds there, so the limit for one run has to stay well above that. `pr-mutants` fails unless the plan and every shard passed. |
| `pr-fuzz` | `pull_request` | 9 min per target | `pr-fuzz-plan` runs `ci/affected-fuzz-targets.sh "${BASE_SHA}...HEAD"` and checks `fuzz/Cargo.lock`. `pr-fuzz-target` installs nightly + `cargo-fuzz 0.13.2` and runs each affected target in its own job for 60s (`-max_total_time=60 -timeout=5 -rss_limit_mb=512 -max_len=65536`). `pr-fuzz` fails unless the plan and every target passed. |
=======
| `pr-mutants` | `pull_request` | 9 min per shard | `pr-mutants-plan` runs `ci/pr-mutant-shards.sh` to split the mutants in the `src/` diff into shards of about 6. `pr-mutants-shard` runs `cargo mutants --in-diff pr.diff --shard "${SHARD}" --test-tool nextest --baseline skip --timeout 60 -C --locked` on each. `pr-mutants` fails unless the plan and every shard passed. |
| `pr-fuzz` | `pull_request` | 15 min per target | `pr-fuzz-plan` runs `ci/affected-fuzz-targets.sh "${BASE_SHA}...HEAD"` and checks `fuzz/Cargo.lock`. `pr-fuzz-target` installs nightly + `cargo-fuzz 0.13.2` and runs each affected target in its own job for 60s (`-max_total_time=60 -timeout=5 -rss_limit_mb=512 -max_len=65536`). `pr-fuzz` fails unless the plan and every target passed. Without a saved build, building takes 5 to 8 minutes. |
>>>>>>> Stashed changes

### Pinned GitHub Action SHAs

- `actions/checkout@11d5960a326750d5838078e36cf38b85af677262` (`v4`)
- `actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020` (`v4`)
- `dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1` (`stable`)
- `dtolnay/rust-toolchain@433b34784f5b975f1a98afdfcd8723899f9db394` (`nightly`)
- `Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0` (`v2`)
- `taiki-e/install-action@fa9a24974447b01f323a039fb99616ba813a2037` (`v2`)

Static workflow audit: `zizmor .github/workflows` reported `0` findings across `ci.yml` and `nightly.yml` (`17 suppressed` in default mode; `--persona auditor`: `0` high, `0` medium, `2` low `concurrency-limits`, `15` informational).

## 2. Nightly Workflow (`.github/workflows/nightly.yml`)

Triggered daily (`cron: "0 3 * * *"`) and on `workflow_dispatch`:

- `mutant-shards` + `full-mutants`: `cargo mutants --test-tool nextest --shard "${SHARD}" --timeout 60 -C --locked` over 48 shards, numbered `0/48` to `47/48`. Eight run each night (`timeout-minutes: 110`), rotating by date, so every mutant runs every 6 nights. The full set is about 3,100 mutants at about 67s each, or 57 machine-hours.
- `long-fuzz`: 9-target matrix (`read_scip`, `utf16_to_utf8_offset`, `read_supply`, `read_runtime`, `manifest_ingest`, `verify_cursor`, `receipt_envelopes`, `mcp_jsonrpc`, `extract_exports`), 600s each (`timeout-minutes: 25`).
- `system-tests`: `cargo build --locked --release && cargo test --locked --release --test system_tests -- --nocapture` (`timeout-minutes: 20`).
- `coverage`: `cargo llvm-cov nextest --locked --all-targets --summary-only` (`timeout-minutes: 20`).

## 3. Human Review & Branch Protection

`.github/CODEOWNERS` requires review from `@vamsiramakrishnan` for changes to:
`/tests/`, `/fuzz/`, `/.github/`, `/ci/`, `/quality/`, `/quality.toml`, `/presubmit.toml`, `/clippy.toml`, `/deny.toml`, `/Cargo.toml`, and `/Cargo.lock`.

Recommended post-push GitHub Ruleset on `main` (currently `rulesets: []`):
1. Require a pull request before merging.
2. Require review from Code Owners.
3. Require status checks to pass before merging: `verify`, `security-static`, `pr-mutants`, `pr-fuzz`.
4. Block force pushes and branch deletion.

## 4. Source-to-Fuzz-Target Mapping (`ci/affected-fuzz-targets.sh`)

- `src/scip.rs` → `read_scip`, `utf16_to_utf8_offset`
- `src/supply.rs` → `read_supply`
- `src/runtime.rs` → `read_runtime`
- `src/artifact_store.rs`, `src/ingestion.rs`, `src/model.rs`, `src/store.rs` → `manifest_ingest`
- `src/auth.rs`, `src/api.rs` → `verify_cursor`
- `src/release.rs` → `receipt_envelopes`
- `src/mcp.rs`, `src/engine.rs`, `src/search.rs` → `mcp_jsonrpc`
- `src/syntax.rs`, `src/primitives.rs` → `extract_exports`
- `fuzz/fuzz_targets/<name>.rs` → `<name>`

## 5. Local PR Gate Timing

Measured locally on warm incremental target cache (commit `ac09603`):

| Step | Exit | Elapsed |
|---|---|---|
| `cargo fmt --check` | `0` | `0.31s` |
| `cargo clippy --locked --all-targets -- -D warnings` | `0` | `2.53s` |
| `cargo nextest run --locked --all-targets --no-fail-fast` | `0` | `60.00s` |
| `cargo build --locked --release` | `0` | `22.75s` |
| `bash ci/rebuild.sh` | `0` | `6.61s` |
| `git diff --exit-code -- examples` | `0` | `0.00s` |
| `cargo deny check` | `0` | `1.14s` |
| `cargo machete .` | `0` | `0.09s` |
| `cargo machete fuzz` | `0` | `0.04s` |
| `zizmor .github/workflows` | `0` | `0.22s` |
| **Total sequential local PR gate** | **`0`** | **`95.43s`** |

## 6. Local Defect Proofs (9/9 Caught & Reverted)

Every PR gate was proven by injecting a real defect, observing non-zero failure, and reverting cleanly (`git checkout -- <file>` + temp cleanup):

| # | Gate | Injected Defect | Observed Exit | Key Diagnostic |
|---|---|---|---|---|
| 1 | `cargo fmt --check` | Extra spaces in `src/model.rs::sha256_hex` signature | `1` | `Diff in .../src/model.rs:275: -pub fn sha256_hex(  bytes: &[u8]  )` |
| 2 | `clippy` (`unwrap_used`) | `let _ = Some(1u8).unwrap();` in `src/model.rs::sha256_hex` | `101` | `error: used unwrap() on Some value` (`#![deny(clippy::unwrap_used, ...)]`) |
| 3 | `cargo nextest run` | `model::part()` returned `"CORRUPT"` | `100` | `12 passed, 2 failed` (`part_validation_and_percent_encoding_contract`, `relative_path_validation_contract`) |
| 4 | `cargo deny check` | Wildcard `hex = "*"` in `Cargo.toml` | `2` | `error[wildcard]: found 1 wildcard dependency for crate 'linchpin'` |
| 5 | `zizmor` | Unpinned `actions/checkout@v4` in `.github/workflows/ci.yml` | `14` | `error[unpinned-uses]: unpinned action reference` (`1 high`) |
| 6 | `cargo mutants --in-diff` | Untested `pub fn gate_proof_untested(x: u32) -> u32 { x.saturating_add(1) }` in `src/model.rs` | `2` | `2 mutants tested in 3m: 2 missed` |
| 7 | Affected-target `fuzz` | `if utf16_col == 7 && line_bytes.starts_with(b"GATE") { panic!("gate proof crash"); }` in `src/scip.rs::utf16_to_utf8_offset` | `1` (target `77`) | `affected-fuzz-targets.sh` emitted `read_scip` + `utf16_to_utf8_offset`; libFuzzer synthesized `\007\000GATE` and crashed (`exit status: 77`) |
| 8 | `bash ci/rebuild.sh` | Changed `assert.equal(total(100), 450)` to `999` in `quality/checkout.mjs` | `1` | `ERR_ASSERTION: actual: 450, expected: 999` |
| 9 | `git diff --exit-code -- examples` | Appended trailing newline to `examples/head.json` | `1` | Unified diff reported; immediately reverted and confirmed `EXIT=0` |

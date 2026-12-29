# AGENTS.md

Guidelines for agents working in this repository:

- **Zero `unsafe` Pure Rust**: Crate root sets `#![forbid(unsafe_code)]`. Do not add `unsafe` blocks or reintroduce `libc`; use hardened libraries (`process-wrap`, `cap-std`, `tree-sitter`, `petgraph`, `governor`, `prometheus-client`, `r2d2_sqlite`, `schemars`, `serde_jcs`, `packageurl`, `subtle`, `tower-http`, `url`, `serde_yaml_ng`).
- **HMAC Fail-Closed Receipts (B3 / B8)**: `verify-pr`, `replay`, and `verify-rollout` require `LINCHPIN_HMAC_KEY` unless `--allow-unsigned-local` is passed explicitly.
- **No `protoc`, no shell interpolation**: Keep protobuf decoding pure-Rust via `prost` structs matching `vendor/scip/scip.proto`. Pass command argv arrays directly via `CommandWrap::with_new` without `sh -c`.
- **Fixtures are immutable**: Never modify files under `examples/`. Verify with `git diff --exit-code -- examples`.
- **Epistemic honesty (B2)**: Never swallow gaps (`PIN_MISMATCH`, `UNVERIFIED_BINDING`, `UNPINNED_RANGE`, `UNINDEXED`, `UNVERSIONED_SYMBOL`, `MISSING_IMPLEMENTATION_LINK`, `SKIPPED_FILE_MATCH`, `UNMATCHED_PACKAGE_REFERENCE`). Reachability-scoped strict queries return exit `3` (CLI) / HTTP `409` (API) when a reachable consumer pins an unindexed commit or unpinned range, while verified older indexed commits exit `0` and record `upgrade_impact`.
- **Zero-oracle auth (B5)**: All graph/search/capsule entrypoints must require `&AuthorizedScope` and filter `denied_nodes` before returning edges, nodes, existence booleans, or gaps.
- **Verification before commit**:
  ```bash
  cargo fmt --check
  cargo clippy --all-targets -- -D warnings
  cargo test --all-targets
  cargo build --release
  bash ci/rebuild.sh
  git diff --exit-code -- examples
  ```
- **Warm MCP**: Prefer `linchpin mcp` (11 read-only tools) over cold CLI spawns for iterative queries.
- The worst bug in linchpin is a wrong answer marked complete. When evidence is missing, return a gap.
- Too many gaps make linchpin useless. Keep partial answers under 20% in verify-linchpin.
- Test storage, query and impact changes with the verify-linchpin skill. The fixtures in examples/ are too small to show scale bugs.
- Report a measurement as a median and range over at least five runs, and name what limits it.
- One pull request makes one change. The pull request that moves the last caller also deletes the old path.
- On the site and in the README, say what Linchpin does for the reader. Test a feature on the problem it is built for before writing about the result. How we tested, and tests that show no difference, go in `docs/`. Never claim a result we don't have.

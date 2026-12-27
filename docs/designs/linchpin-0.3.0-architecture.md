# Linchpin 0.3.0 Architecture (Rust)

Linchpin is a cross-repository symbol, build-pin, and delivery verification engine written in pure Rust (`rustc 1.100.0`, **`#![forbid(unsafe_code)]`** crate-wide with **0 `unsafe` blocks** and zero `libc` dependency).

## 1. Four-Component Topology

1. **Ingestion, Parsers & AST (`src/scip.rs`, `src/supply.rs`, `src/runtime.rs`, `src/ingestion.rs`, `src/syntax.rs`)**
   - Pure-Rust `prost` decoders matching `vendor/scip/scip.proto` and Protobuf `FileDescriptorSet` field tags with zero `protoc` build dependency.
   - Strict UTF-16 → UTF-8 offset conversion rejecting mid-surrogate positions and handling CRLF line endings cleanly.
   - Supply-chain adapters: npm tree JSON, SPDX 2.3, CycloneDX 1.5, GUAC, OSV, and Bazel XML using `packageurl::PackageUrl` for PURL validation.
   - Runtime adapters: OpenAPI 3.x YAML (`serde_yaml_ng`), AsyncAPI 2/3 JSON, Protobuf descriptor sets, and OTLP JSON/JSONL trace correlation.
   - Unified `tree-sitter` CST engine (`src/syntax.rs`) for TS/JS/TSX/JSX, Rust, Python, and Go powering export extraction, behavioral guard detection, exact byte-span mutation generation, and AST algebraic equivalence proving.
   - Trusted manifest ingestion validates SHA-256 checksums via `cap-std` (`ConfinedDir`), records `UNINDEXED` tombstones, and preserves immutable view snapshots.

2. **Storage & Query Engine (`src/store.rs`, `src/engine.rs`, `src/search.rs`, `src/model.rs`)**
   - RFC 8785 canonical JSON via `serde_jcs`, kernel-enforced directory confinement via `cap-std` (`ConfinedDir`), and exhaustive `NodeId` enum matching.
   - Bundled C SQLite behind `r2d2_sqlite` connection pooling (WAL mode for read-write, `query_only = ON` + `mode=ro` URI for serving layers) and artifact-store parity.
   - Atomic CAS view pointers (`view_pointers` / `pointer_history`) with O(1) rollback preserving prior immutable snapshots (**B7**).
   - Incremental `RwLock<RoaringPostings>` bitmap intersection with a lock-free read fast path narrowing candidate edge IDs before exact full SCIP descriptor post-checks.
   - Type-state `AuthorizedScope` capability token required by `Investigation::open` (**B5**).

3. **Execution & Fleet Control (`src/checks.rs`, `src/presubmit.rs`, `src/ratchet.rs`, `src/api.rs`, `src/mcp.rs`)**
   - Protected named check runner with environment allowlist, zero-`unsafe` process-group timeout cleanup (`process-wrap` `ProcessGroup::leader` + `ProcessGroupGuard`), `RegexSet` secret redaction, `ConfinedDir` log reads, 256 KiB cap, and 4 KiB redacted log tails.
   - Two-axis presubmit separating execution status from epistemic coverage (`fallback_reasons` preserved on exit `3`).
   - Multiset violation identity ratchet for `dependency-cruiser` and `opengrep`.
   - Scoped `axum` fleet HTTP API (`/healthz`, `/metrics`, `/v1/views/{*name}`, `/v1/query`, `/v1/diff`, `/v1/search`, `/v1/refs`, `/v1/capsule`) with `url::Url` Host validation, `tower-http` `RequestBodyLimitLayer` (2 MiB -> `413`) and `TimeoutLayer` (30s -> `408`), HMAC-SHA256 cursor binding, epoch revocation (`403`), lock-free `governor` GCRA fair-queue throttling (`429` + `Retry-After`, `cap == 0` fail-closed), lock-free `prometheus-client` metrics, and `409 Conflict` on strict gaps.
   - Persistent warm stdio JSON-RPC 2.0 MCP server exposing 9 strictly read-only tools whose `inputSchema` definitions are derived directly from Rust structs via `schemars`.

4. **Higher-Order Verification & Release (`src/primitives.rs`, `src/oracle.rs`, `src/release.rs`)**
   - **Agent primitives**: `capsule`, `overlay` (`tree-sitter` behavioral guards + `ConfinedDir`), `wave` (`petgraph` `DiGraphMap` + `condensation` + `toposort` multi-hop transitive consumer DAG layering and `CYCLE_DETECTED` gaps), and `bisect` (`petgraph::algo::dijkstra` shortest-path hop distances across `head_view` and `base_view`).
   - **CounterexampleOracle (B4)**: changed-line mutation testing in isolated temp copies using `tree-sitter` byte-span mutations (no workspace mutation, no shell invocation). Mirrors `node_modules` preserving relative workspace symlinks verbatim so local `file:../pkg` mutations execute against the mutated copy. Proves algebraically equivalent boundary flips (`<var> <= 0 ? 0 : <pure product containing var>`) on the AST.
   - **VerdictEnvelope & Rollout Gate (B3 / B8)**: strict `#[serde(deny_unknown_fields)]` typed 3-axis HMAC-SHA256/SHA-256 receipt verified via `subtle::ConstantTimeEq` (`execution`: `PASS | DRY_RUN | FAIL`, `epistemic_coverage`: `COMPLETE | PARTIAL_FALLBACK`, `behavioral_strength`: `MUTATION_VERIFIED | MUTATION_FAILED | NOT_RUN`), deterministic `replay` confined via `ConfinedDir`, and typed `ArgoApplication` single-source digest-continuity admission gate.

## 2. Core Invariants (B1–B8)

| ID | Invariant | Enforcement |
|----|-----------|-------------|
| B1 | Typed canonical identifiers & directed edge signatures | `src/model.rs` (`NodeId`, `repo_id`, `file_id`, `symbol_id`, `service_id`, `serde_jcs`, `validate_edge_signature`) |
| B2 | Epistemic honesty: gaps never collapse to empty/complete | `EpistemicCoverage::{IndexedScope, Partial, DiscoveryOnly}`, reachability-scoped pins (`upgrade_impact` for older indexed commits exits `0`; unindexed pinned commit `PIN_MISMATCH` / `UNPINNED_RANGE` / `UNVERIFIED_BINDING` / `UNINDEXED` / `UNVERSIONED_SYMBOL` / `MISSING_IMPLEMENTATION_LINK` / `SKIPPED_FILE_MATCH` / `CYCLE_DETECTED` exit `3` / HTTP `409`), `scope_restricted` |
| B3 | Signed 3-axis receipts with local deterministic replay | `src/release.rs` (`VerdictEnvelope`, `subtle::ConstantTimeEq`, `verify_pr`, `replay`, `DRY_RUN` never satisfies `PASS`) |
| B4 | Discriminating behavioral strength & monotonic ratchets | `src/oracle.rs` + `src/syntax.rs` (`tree-sitter` AST mutation oracle), `src/ratchet.rs` (multiset violation identity) |
| B5 | Pre-routing zero-oracle authorization | `AuthorizedScope` private-field token, `grants(user) ∩ grants(workload)`, exhaustive `NodeId` match blocking `repo`/`file`/`pkg`/`service`/`contract` and existence leaks |
| B6 | Bounded, non-destructive execution | `src/checks.rs` allowlisted env, `process-wrap` group kill, `ConfinedDir` reads, output cap, `RegexSet` redaction, `tower-http` body/timeout caps, `schemars` read-only MCP tools |
| B7 | Immutable snapshots with atomic CAS pointers | `src/store.rs` `r2d2_sqlite` WAL pool, `set_pointer` / `rollback_pointer` |
| B8 | Cryptographic rollout digest continuity | `verify_promotion` / `verify_argo_rollout` (`VerdictEnvelope` + `ArgoApplication`) bind exact `sha256:...` digest, full `pr_head` commit, `PASS` execution, allowlisted mutation axis, and zero unapproved gaps |

## 3. Six Agent Primitives

1. `search` / `refs` — SCIP symbol discovery & exact UTF-16/UTF-8 position lookup.
2. `query` / `diff` — pinned graph traversal & cross-repo PR impact.
3. `capsule` — deterministic, token-budgeted context slice with `capsule_sha256`.
4. `overlay` — dirty working-tree `tree-sitter` signature & behavioral guard delta check against an immutable base view.
5. `wave` — `petgraph` multi-hop compatibility-ordered migration wave plan with `condensation` + `toposort` cycle detection.
6. `bisect` — `petgraph::algo::dijkstra` hop-distance trace from runtime service/fault spans back to changed repo pins and rollback view.

## 4. Conformance Gates (1–4)

- **Gate 1 (`gate1_adversarial_corpus_ten_cases`)**: alias (`quote as price`), Go namespace fixture, decoy exclusion, older indexed pin (`upgrade_impact`, exit `0`) and unindexed pin (`PIN_MISMATCH`, exit `3`), deleted base symbol retained via `diff`, zero-use negative control (`currency()`), `UNINDEXED` tombstone, UTF-16 emoji/CRLF/mid-surrogate rejection, `UNVERSIONED_SYMBOL`, and negative-control mutation (`*` → `+`, `353` vs `450`).
- **Gate 2 (`gate2_oracle_discriminates_strict_from_weak`)**: strict test passes (3/3 non-equivalent killed + 1 equivalent), weakened test fails with concrete counterexample.
- **Gate 3 (`gate3_presubmit_fallback_and_b8_release_gate`)**: unmapped `immediate_impact` repo widens to fallback (exit `3`) while `upgrade_impact` never blocks, B8 blocks mismatched digest, stale SHA, tampered envelope, dry-run receipt, `scope_restricted` receipt, and unapproved partial gaps.
- **Gate 4 (`gate4_zero_oracle_auth_rate_limits_and_atomic_pointers`)**: `user ∩ workload` zero-oracle isolation across `view`/`query`/`refs`/`capsule`, epoch rotation `403`, `governor` fair-queue `429` + `Retry-After`, atomic pointer CAS and O(1) rollback.
- **Mechanism suite (`tests/mechanisms.rs`)**: `tree-sitter` AST noise immunity & multi-language exports/mutations/equivalence, `cap-std` `ConfinedDir`, `petgraph` diamond DAG + cycles + `dijkstra` hops, 16-way concurrent WAL HTTP + `governor` `cap == 0` + `prometheus-client` + `localhost..` `400` + 2 MiB `413`, strict `VerdictEnvelope`, and 9 `schemars` MCP tool schemas.

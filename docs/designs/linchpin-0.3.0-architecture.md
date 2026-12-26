# Linchpin 0.3.0 Architecture (Rust)

Linchpin is a cross-repository symbol, build-pin, and delivery verification engine written in pure Rust (`rustc 1.100.0`, `#![deny(unsafe_code)]` crate-wide with two minimal inner-block POSIX calls — `setpgid(0, 0)` and `killpg(pid, SIGKILL)` — inside `src/checks.rs`).

## 1. Four-Component Topology

1. **Ingestion & Parsers (`src/scip.rs`, `src/supply.rs`, `src/runtime.rs`, `src/ingestion.rs`)**
   - Pure-Rust `prost` decoders matching `vendor/scip/scip.proto` and Protobuf `FileDescriptorSet` field tags with zero `protoc` build dependency.
   - Strict UTF-16 → UTF-8 offset conversion rejecting mid-surrogate positions and handling CRLF line endings cleanly.
   - Supply-chain adapters: npm tree JSON, SPDX 2.3, CycloneDX 1.5, GUAC, OSV, and Bazel XML.
   - Runtime adapters: OpenAPI 3.x YAML, AsyncAPI 2/3 JSON, Protobuf descriptor sets, and OTLP JSON/JSONL trace correlation.
   - Trusted manifest ingestion validates SHA-256 checksums, records `UNINDEXED` tombstones, and preserves immutable view snapshots.

2. **Storage & Query Engine (`src/store.rs`, `src/engine.rs`, `src/search.rs`)**
   - Bundled C SQLite store with read-only URI support (`file:<path>?mode=ro`) for serving layers and artifact-store parity.
   - Atomic CAS view pointers (`view_pointers` / `pointer_history`) with O(1) rollback preserving prior immutable snapshots (**B7**).
   - In-memory `RoaringPostings` bitmap intersection narrows candidate edge IDs before exact full SCIP descriptor post-checks.
   - Type-state `AuthorizedScope` capability token required by `Investigation::open` (**B5**).

3. **Execution & Fleet Control (`src/checks.rs`, `src/presubmit.rs`, `src/ratchet.rs`, `src/api.rs`, `src/mcp.rs`)**
   - Protected named check runner with environment allowlist, POSIX process-group timeout cleanup (`setpgid`/`killpg`), 256 KiB cap, and 4 KiB redacted log tails.
   - Two-axis presubmit separating execution status from epistemic coverage (`fallback_reasons` preserved on exit `3`).
   - Multiset violation identity ratchet for `dependency-cruiser` and `opengrep`.
   - Scoped `axum` fleet HTTP API (`/healthz`, `/metrics`, `/v1/views/{*name}`, `/v1/query`, `/v1/diff`, `/v1/search`, `/v1/refs`, `/v1/capsule`) with Host validation, HMAC-SHA256 cursor binding, epoch revocation (`403`), weighted fair-queue throttling (`429` + `Retry-After`), and `409 Conflict` on strict gaps.
   - Persistent warm stdio JSON-RPC 2.0 MCP server exposing 9 strictly read-only tools.

4. **Higher-Order Verification & Release (`src/primitives.rs`, `src/oracle.rs`, `src/release.rs`)**
   - **Agent primitives**: `capsule`, `overlay` (with `safe_join` traversal guard), `wave`, and `bisect` (walks both `head_view` and `base_view`).
   - **CounterexampleOracle (B4)**: changed-line mutation testing in isolated temp copies (no workspace mutation, no shell invocation). Mirrors `node_modules` preserving relative workspace symlinks verbatim so local `file:../pkg` mutations execute against the mutated copy. Classifies algebraically equivalent boundary flips (`<var> <= 0 ? 0 : ... * <var>`).
   - **VerdictEnvelope & Rollout Gate (B3 / B8)**: 3-axis HMAC-SHA256/SHA-256 signed receipt (`execution`: `PASS | DRY_RUN | FAIL`, `epistemic_coverage`: `COMPLETE | PARTIAL_FALLBACK`, `behavioral_strength`: `MUTATION_VERIFIED | MUTATION_FAILED | NOT_RUN`), deterministic `replay`, and Argo CD single-source digest-continuity admission gate.

## 2. Core Invariants (B1–B8)

| ID | Invariant | Enforcement |
|----|-----------|-------------|
| B1 | Typed canonical identifiers & directed edge signatures | `src/model.rs` (`repo_id`, `file_id`, `symbol_id`, `service_id`, `validate_edge_signature`) |
| B2 | Epistemic honesty: gaps never collapse to empty/complete | `EpistemicCoverage::{IndexedScope, Partial}`, `PIN_MISMATCH`, `UNVERIFIED_BINDING`, `UNINDEXED`, `UNVERSIONED_SYMBOL`, exit `3` / HTTP `409` |
| B3 | Signed 3-axis receipts with local deterministic replay | `src/release.rs` (`verify_pr`, `replay`, `DRY_RUN` never satisfies `PASS`) |
| B4 | Discriminating behavioral strength & monotonic ratchets | `src/oracle.rs` (isolated mutation oracle), `src/ratchet.rs` (multiset violation identity) |
| B5 | Pre-routing zero-oracle authorization | `AuthorizedScope` private-field token, `grants(user) ∩ grants(workload)`, `denied_nodes` blocking `repo`/`file`/`pkg`/`service` and existence leaks |
| B6 | Bounded, non-destructive execution | `src/checks.rs` allowlisted env, process-group kill, output cap, secret redaction, read-only MCP hints |
| B7 | Immutable snapshots with atomic CAS pointers | `src/store.rs` `set_pointer` / `rollback_pointer` |
| B8 | Cryptographic rollout digest continuity | `verify_promotion` / `verify_argo_rollout` bind exact `sha256:...` digest, full `pr_head` commit, `PASS` execution, non-failed mutation axis, and zero unapproved gaps |

## 3. Six Agent Primitives

1. `search` / `refs` — SCIP symbol discovery & exact UTF-16/UTF-8 position lookup.
2. `query` / `diff` — pinned graph traversal & cross-repo PR impact.
3. `capsule` — deterministic, token-budgeted context slice with `capsule_sha256`.
4. `overlay` — dirty working-tree signature & behavioral delta check against an immutable base view.
5. `wave` — compatibility-ordered multi-repo migration plan gated by gap detection.
6. `bisect` — trace runtime service/fault spans back to changed repo pins and rollback view.

## 4. Conformance Gates (1–4)

- **Gate 1 (`gate1_adversarial_corpus_ten_cases`)**: alias (`quote as price`), Go namespace fixture, decoy exclusion, stale pin with unchanged semver `1.0.0`, deleted base symbol retained via `diff`, zero-use negative control (`currency()`), `UNINDEXED` tombstone, UTF-16 emoji/CRLF/mid-surrogate rejection, `UNVERSIONED_SYMBOL`, and negative-control mutation (`*` → `+`, `353` vs `450`).
- **Gate 2 (`gate2_oracle_discriminates_strict_from_weak`)**: strict test passes (3/3 non-equivalent killed + 1 equivalent), weakened test fails with concrete counterexample.
- **Gate 3 (`gate3_presubmit_fallback_and_b8_release_gate`)**: unmapped repo widens to fallback (exit `3`), B8 blocks mismatched digest, stale SHA, tampered envelope, dry-run receipt, and unapproved partial gaps.
- **Gate 4 (`gate4_zero_oracle_auth_rate_limits_and_atomic_pointers`)**: `user ∩ workload` zero-oracle isolation across `view`/`query`/`refs`/`capsule`, epoch rotation `403`, fair-queue `429` + `Retry-After`, atomic pointer CAS and O(1) rollback.

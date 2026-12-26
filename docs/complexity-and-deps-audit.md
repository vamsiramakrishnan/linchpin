# Phase 7: Complexity, Dependency, and Typed-Boundary Audit

Audit scope: `src/primitives.rs`, `src/engine.rs`, `src/main.rs`, `src/store.rs`, direct `Cargo.toml` dependencies, and public `serde_json::Value` boundaries. All structural refactors were guarded by characterization tests in `tests/phase7_characterization.rs` (`93e2edb`) locking exact JSON schemas and CLI exit codes.

## 1. Module Decisions (delete → inline → merge → split → leave)

Metrics measured with `complexity.py` against the Phase 1 baseline (`complexity-phase1.txt`) and the post-Phase-7 tree (`021f94a`).

| Action | File / Symbol | Before | After | Rationale |
|---|---|---|---|---|
| **Delete** | `src/primitives.rs::overlay` duplicate `similar::TextDiff` logic (`f70c3f4`) | Hand-rolled line-diff loop duplicating `oracle::changed_lines` | Delegates to `oracle::changed_lines`; `similar` is now used solely by `src/oracle.rs` | Eliminates duplicate diff behavior across primitives and the mutation oracle. |
| **Delete** | Unused `http` crate (Phase 6 `b6231e1`) | Direct runtime dep in `Cargo.toml` | Removed | Zero direct references; verified by `cargo machete`. |
| **Delete** | `tokio` `"full"` umbrella features (`6da8f5a`) | `features = ["full"]` | `features = ["macros", "rt-multi-thread", "net", "time"]` | Drops unused runtime subsystems (`fs`, `io-util`, `process`, `signal`, `sync`, `parking_lot`, etc.); `Cargo.lock` packages `317 → 316`. |
| **Delete (runtime)** | `tower` moved from `[dependencies]` to `[dev-dependencies]` (`6da8f5a`) | Runtime dependency | Dev-only (`oneshot` test helper) | Never imported in `src/`; release binary bytes `21,511,888 → 21,415,840` (`-96,048 B`, including typed-boundary refactor). |
| **Inline** | `src/primitives.rs` `RuntimeRepos` tuple alias (`f70c3f4`) | Raw nested tuple alias | Named struct `RuntimeRepos` | Improves readability and removes positional field coupling. |
| **Inline** | `src/primitives.rs` `ConsumerGraph` struct (`f70c3f4`) | `Result<(BTreeSet<String>, BTreeSet<(String, String)>)>` | Named struct `ConsumerGraph` | Eliminates `clippy::type_complexity` tuple plumbing. |
| **Merge** | `src/main.rs` unrestricted-scope guards (`f70c3f4`) | Repeated inline checks on `Ingest` / `Pointer` | `require_unrestricted(&scope, ...)` | Single enforcement point for B5/B7 local-mutation restrictions. |
| **Split** | `src/main.rs::run_command` (`f70c3f4`) | 356–370 LOC, `maxCC=73`, `meanCC=17.5` | 31 LOC dispatcher + `run_query_cmd` (127 LOC, CC 33), `run_primitive_cmd` (83 LOC), `run_delivery_cmd` (171 LOC, CC 33); file `maxCC=33`, `meanCC=11.5` | Separates read queries, higher-order primitives, and delivery/release verification without altering exit codes `0/1/2/3`. |
| **Split** | `src/primitives.rs::wave` & `overlay` (`f70c3f4`) | `wave` 201 LOC (CC 35); `overlay` 153 LOC; file `maxCC=35`, `meanCC=11.5` | `wave` 80 LOC + `build_consumer_graph` 58 LOC + `compute_scc_layers` 75 LOC; `overlay` 88 LOC + `analyze_dirty_file` 72 LOC; file `maxCC=27`, `meanCC=9.8` | Isolates graph construction, Kosaraju SCC layering, and per-file dirty analysis. |
| **Leave** | `src/engine.rs` | `maxCC=24`, `meanCC=8.3` (100% Phase 3 mutation kill rate) | `maxCC=24`, `meanCC=8.2` | Already cohesive; splitting B2/B5 invariant guards would add indirection without reducing wrong-verified-answer risk. |
| **Leave** | `src/store.rs` | Max fn 58 LOC, `maxCC=22`, `meanCC=5.7` | Max fn 58 LOC, `maxCC=22`, `meanCC=5.6` | Functions are already small and single-purpose around SQLite transactions and Roaring bitmaps. |

### Per-File Complexity Summary (Phase 1 Baseline vs Post-Phase-7)

| File | Baseline `LOC` / `fns` / `maxCC` / `meanCC` | Post-Phase-7 `LOC` / `fns` / `maxCC` / `meanCC` |
|---|---|---|
| `src/main.rs` | `823` / `6` / `73` / `17.5` | `913` / `11` / `33` / `11.5` |
| `src/primitives.rs` | `1145` / `20` / `35` / `11.5` | `1219` / `24` / `27` / `9.8` |
| `src/engine.rs` | `902` / `24` / `24` / `8.3` | `1057` / `30` / `24` / `8.2` |
| `src/store.rs` | `795` / `37` / `22` / `5.7` | `911` / `40` / `22` / `5.6` |

## 2. Release Binary & Lockfile Delta

- `Cargo.lock` total packages: `317 → 316` (`-1` after Phase 7 dep trim).
- Release binary `target/release/linchpin`:
  - Pre-Phase-7 (`93e2edb` baseline): `21,511,888` bytes
  - Post-`6da8f5a` (`tokio` trim + `tower` moved to dev): `21,456,376` bytes (`-55,512` bytes)
  - Post-`021f94a` (complexity + typed boundaries): `21,415,840` bytes (`-96,048` bytes total vs pre-Phase-7)

## 3. Dependency Audit (`Cargo.toml`: 41 runtime, 3 dev)

### Runtime Dependencies

| Crate | Spec | Primary `src/` Users | Audit Note |
|---|---|---|---|
| `axum` | `"0.8"` | `api.rs`, `main.rs` | HTTP fleet server and middleware stack |
| `base64` | `"0.22"` | `auth.rs` | Cursor payload encoding/decoding |
| `cap-std` | `"4"` | `model.rs` | Capability-based directory confinement (`ConfinedDir`) |
| `clap` | `4` (`derive`) | `main.rs` | CLI argument parsing |
| `governor` | `"0.10"` | `auth.rs` | Per-lane token-bucket rate limiter |
| `hex` | `"0.4"` | `auth.rs`, `model.rs`, `release.rs` | SHA-256 and HMAC hex formatting (canonical lowercase enforced) |
| `hmac` | `"0.12"` | `auth.rs`, `release.rs` | HMAC-SHA256 signing/verification for cursors and receipts |
| `jiff` | `1` (`default-features = false`, `["std"]`) | `release.rs`, `store.rs` | Phase 6 replacement for unmaintained `chrono` (`RUSTSEC-2026-0543`) |
| `packageurl` | `"0.7"` | `supply.rs` | Strict PURL parsing and canonicalization |
| `percent-encoding` | `"2"` | `engine.rs`, `model.rs`, `supply.rs` | Canonical percent-encoding for B1/B5 ID checks |
| `petgraph` | `"0.8"` | `primitives.rs` | Kosaraju SCC and DAG wave layering |
| `process-wrap` | `11` (`std`, `process-group`, `kill-on-drop`) | `checks.rs` | Zero-`unsafe` process-group timeout and cleanup |
| `prometheus-client` | `"0.26"` | `auth.rs` | OpenMetrics/Prometheus `/metrics` encoding |
| `prost` | `"0.13"` | `runtime.rs`, `scip.rs` | Pure-Rust protobuf decoding (no `protoc`) |
| `quick-xml` | `"0.43"` | `supply.rs` | Phase 6 upgrade fixing `RUSTSEC-2026-0194` & `RUSTSEC-2026-0195` |
| `r2d2` | `"0.8"` | `store.rs` | SQLite connection pooling |
| `r2d2_sqlite` | `"0.38"` | `store.rs` | Phase 6 upgrade aligned with `rusqlite 0.43` |
| `regex` | `"1"` | `checks.rs`, `primitives.rs`, `release.rs`, `syntax.rs` | Secret redaction, ID/revision validation, and extraction |
| `reqwest` | `0.12` (`default-features = false`, `json`, `rustls-tls`) | `search.rs` | Optional Zoekt HTTP client with rustls (no OpenSSL) |
| `roaring` | `"0.10"` | `store.rs` | Compressed inverted posting bitmaps |
| `rusqlite` | `0.43` (`bundled`) | `model.rs`, `store.rs` | Phase 6 upgrade fixing `RUSTSEC-2026-0459` / `CVE-2026-119375` |
| `schemars` | `1` (`derive`) | `mcp.rs`, `model.rs` | MCP JSON Schema generation |
| `serde` | `1` (`derive`) | 10 modules | Serialization framework |
| `serde_jcs` | `"1"` | `model.rs` | RFC 8785 canonical JSON for B1 digests |
| `serde_json` | `"1"` | 18 modules | JSON representation and wire serialization |
| `serde_yaml_ng` | `"0.10"` | `runtime.rs` | Strict YAML parsing; future `saphyr` replacement planned in [serde-yaml-migration-plan.md](serde-yaml-migration-plan.md) to eliminate transitive `unsafe-libyaml` |
| `sha2` | `"0.10"` | `auth.rs`, `model.rs`, `release.rs`, `store.rs` | Content and digest hashing |
| `similar` | `"2"` | `oracle.rs` | Changed-line diffing (deduplicated from `primitives.rs` in `f70c3f4`) |
| `subtle` | `"2"` | `release.rs` | Constant-time signature comparison |
| `tempfile` | `"3"` | `oracle.rs`, `release.rs` | Isolated temp directories and atomic receipt writes |
| `thiserror` | `"2"` | `model.rs` | Typed `LinchpinError` enum |
| `tokio` | `1` (`macros`, `rt-multi-thread`, `net`, `time`) | `main.rs` | Phase 7 trimmed from `"full"` |
| `toml` | `"0.8"` | `checks.rs`, `main.rs`, `presubmit.rs`, `primitives.rs`, `release.rs` | Config parsing (`quality.toml`, `presubmit.toml`, auth policy) |
| `tower-http` | `0.6` (`limit`, `timeout`) | `api.rs` | Body-size and request timeout middleware |
| `tree-sitter` | `"0.25"` | `syntax.rs` | AST parsing for exports and mutation oracle |
| `tree-sitter-go` | `"0.25"` | `syntax.rs` | Go grammar |
| `tree-sitter-python` | `"0.25"` | `syntax.rs` | Python grammar |
| `tree-sitter-rust` | `"0.24"` | `syntax.rs` | Rust grammar |
| `tree-sitter-typescript` | `"0.23"` | `syntax.rs` | TypeScript/TSX grammar |
| `url` | `"2"` | `api.rs`, `engine.rs`, `search.rs`, `store.rs` | Strict URI/Host/SQLite URI parsing |
| `uuid` | `1` (`v4`) | `checks.rs` | Run IDs |

### Dev Dependencies

| Crate | Spec | Note |
|---|---|---|
| `http-body-util` | `"0.1"` | HTTP response body assertions in integration tests |
| `proptest` | `"1"` | Property-based contract testing (B1–B8, UTF-16, store model) |
| `tower` | `0.5` (`util`) | Moved from runtime `[dependencies]` in `6da8f5a` (test-only `ServiceExt::oneshot`) |

### Removed / Replaced Crates (Phases 6–7)

- `http`: removed (unused direct dep; Phase 6 `b6231e1`).
- `chrono`: replaced with `jiff` (`RUSTSEC-2026-0543`; Phase 6 `b6231e1`) and denied in `deny.toml`.
- `serde_yaml`: denied in `deny.toml` (`RUSTSEC-2024-0320`).
- `serde_yaml_ng`: retained temporarily with documented pure-Rust `saphyr` migration plan ([serde-yaml-migration-plan.md](serde-yaml-migration-plan.md)).

## 4. Typed Public Boundaries (`021f94a`)

Replaced untyped `serde_json::Value` return types with typed `Serialize` structs at stable Rust library boundaries while preserving identical JSON wire serialization (verified by `tests/phase7_characterization.rs`):

- `store::ExecutionStats` — returned by `Store::execution_stats`.
- `release::PromotionVerdict` — returned by `release::verify_promotion`.
- `release::RolloutVerdict` — returned by `release::verify_argo_rollout`.
- `checks::PlannedCheck`, `checks::CheckRunEntry` (structs), `checks::CheckRunRecord` (`#[serde(untagged)]` enum with `DryRun` and `Executed` variants) — used by `checks::run_selected` and `checks::run_selected_in`.

Boundaries intentionally kept as `serde_json::Value`:
- Open-ended ingested manifests, SCIP/evidence target bags, graph query result rows, and MCP JSON-RPC tool arguments/envelopes, where callers legitimately pass arbitrary nested JSON documents and RFC 8785 canonicalization operates on generic JSON trees.

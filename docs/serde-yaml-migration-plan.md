# Migration Plan: Replacing `serde_yaml_ng` and `unsafe-libyaml`

## 1. Current State

- Stage A replaced the deprecated `serde_yaml` crate (`RUSTSEC-2024-0320`, unmaintained) with `serde_yaml_ng 0.10.0`.
- `deny.toml` explicitly bans `serde_yaml`.
- Usage is isolated to a single function: `parse_strict_yaml` in [src/runtime.rs](../src/runtime.rs#L16-L99), used only for OpenAPI 3.x and AsyncAPI 2.x–3.x contract registries.
- Although `linchpin` itself enforces `#![forbid(unsafe_code)]`, `serde_yaml_ng` still transitively depends on `unsafe-libyaml` (C2Rust-transpiled libyaml containing `unsafe` blocks).

## 2. Invariants to Preserve

Any replacement parser MUST preserve every contract currently enforced by `parse_strict_yaml`:

1. **Byte limit**: reject inputs exceeding `MAX_YAML_BYTES` (`2 * 1024 * 1024` bytes / 2 MiB) before parsing.
2. **Node / expansion cap**: enforce `MAX_YAML_NODES` (`100_000` nodes) across sequences, mappings, and expanded aliases to block billion-laughs YAML bombs.
3. **Duplicate mapping key rejection**: fail with `LinchpinError::Usage` when a mapping contains duplicate keys.
4. **Anchor/alias amplification protection**: count every visited node after alias resolution against `MAX_YAML_NODES` (do not bypass the budget via shared references).
5. **Merge key semantics (`<<`)**: support YAML 1.1 merge keys matching `apply_merge` behavior on OpenAPI/AsyncAPI specs, or explicitly reject unsupported merge constructs with a clear error (never silently drop fields).
6. **Deterministic `serde_json::Value` output**: preserve identical key/value conversion so canonical digests (`model::canonical`) and contract IDs do not drift across parsers.
7. **Zero `unsafe` end-to-end**: no `unsafe` blocks in the YAML parser or its transitive dependencies.

## 3. Candidate Evaluation

| Candidate | Safety | YAML Spec | Merge Keys (`<<`) | Streaming / Limits | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`saphyr`** (DOM -> bounded `serde_json::Value` walker) | Pure Rust, `#![forbid(unsafe_code)]` | YAML 1.2 | Explicit walker support (or reject) | Event/DOM walker lets us enforce node & depth caps directly | **Recommended** |
| `serde-saphyr` | Pure Rust (wraps `saphyr-parser`) | YAML 1.2 | Depends on version/flags | Higher-level serde API; less direct control over `<<` expansion and exact `MAX_YAML_NODES` accounting | Acceptable fallback |
| `yaml-rust2` | Pure Rust | YAML 1.2 | Limited / manual | Predecessor to `saphyr`; slower maintenance | Do not adopt |
| JSON-only (`serde_json`) | Pure Rust | JSON only | N/A | Simplest and safest, but breaks existing YAML OpenAPI/AsyncAPI contract inputs | Too breaking unless spec format drops YAML |

**Recommendation**: adopt `saphyr` with a small (~80-line) bounded DOM-to-`serde_json::Value` converter in `src/runtime.rs`, keeping `MAX_YAML_BYTES`, `MAX_YAML_NODES`, duplicate-key rejection, explicit merge handling, and deterministic numeric/string conversion under direct unit and fuzz coverage.

## 4. Cutover Steps

1. Add `saphyr` (pinned major/minor, verifying `#![forbid(unsafe_code)]` and zero `unsafe-libyaml` dependency via `cargo tree`).
2. Add golden equivalence tests in `tests/mechanisms.rs` covering OpenAPI/AsyncAPI fixtures, duplicate keys, deeply nested maps, YAML anchor/alias bombs, `<<` merge keys, non-finite floats (`NaN`, `.inf`), and >2 MiB inputs.
3. Replace `StrictYamlSeed` and `serde_yaml_ng::Deserializer` inside `parse_strict_yaml` (`src/runtime.rs`) with the bounded `saphyr` walker.
4. Remove `serde_yaml_ng` from `Cargo.toml` and update `Cargo.lock`.
5. Add both `serde_yaml_ng` and `unsafe-libyaml` to `[bans].deny` in `deny.toml`.
6. Update `AGENTS.md` crate list (`serde_yaml_ng` -> `saphyr`).

## 5. Verification Commands

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo nextest run --locked --all-targets --no-fail-fast
cargo tree --invert unsafe-libyaml   # must report no matches
cargo deny check
cargo +nightly fuzz run --fuzz-dir fuzz read_runtime -- -max_total_time=60 -timeout=5 -rss_limit_mb=512 -max_len=65536
bash ci/rebuild.sh
git diff --exit-code -- examples
```

## 6. Rollback Plan

Because the YAML parser is encapsulated inside `parse_strict_yaml` with zero public API surface or schema changes, rolling back requires only reverting the single cutover commit (`git revert <sha>`) to restore `serde_yaml_ng` and remove the new `deny.toml` bans. No database migration or fixture changes are involved.

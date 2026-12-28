# Linchpin 0.6.0 (Rust)

Cross-repository symbol, build-pin, and delivery verification engine with epistemic gap tracking, zero-oracle authorization, isolated mutation testing, and signed 3-axis release receipts.

## Build & Verify

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
bash ci/rebuild.sh
```

The release binary is compiled to `target/release/linchpin` with **`#![forbid(unsafe_code)]`** (0 `unsafe` blocks), zero `protoc` dependency (pure-Rust `prost` decoders), a pooled WAL SQLite catalog (`r2d2_sqlite`) + immutable fact files, `tree-sitter` AST analysis (TS/JS/TSX/Rust/Python/Go), `cap-std` confinement, `petgraph` wave/bisect graphs, `governor` rate limiting, `prometheus-client` metrics, `process-wrap` process groups, `schemars` MCP schemas, `serde_jcs`, `packageurl`, `subtle`, `tower-http`, `url`, and `serde_yaml_ng`.

## Quickstart

The facts live in a folder next to the database, here `/tmp/linchpin.sqlite.blobs`. Move or copy the two together.

```bash
export LINCHPIN_DB=/tmp/linchpin.sqlite

# Ingest immutable fixture views
./target/release/linchpin ingest examples/demo.json
./target/release/linchpin ingest examples/head.json --base demo

# Pin-verified symbol references (exit 0: complete, 5 exact spans)
./target/release/linchpin refs --view demo --repo demo/shop \
  --file checkout.ts --line 4 --column 10 --encoding utf-16 --require-complete

# Cross-repo PR impact across an older indexed pin (exit 0: indexed_scope, demo/shop in upgrade_impact)
./target/release/linchpin diff demo head demo/pricing --brief --require-complete

# Token-budgeted context capsule
./target/release/linchpin capsule --view demo --focus demo/pricing/index.ts#quote

# Atomic view pointer CAS & rollback
./target/release/linchpin pointer set prod demo
./target/release/linchpin pointer set prod head --expect demo
./target/release/linchpin pointer rollback prod

# Protected checks, presubmit, and signed 3-axis receipt / replay (HMAC fail-closed)
export LINCHPIN_HMAC_KEY=dev-secret
./target/release/linchpin check fmt lint unit
./target/release/linchpin presubmit demo head demo/pricing --policy presubmit.toml --plan quality.toml --run
./target/release/linchpin verify-pr demo demo demo/pricing --policy presubmit.toml --plan quality.toml --run
./target/release/linchpin replay <receipt_id> --policy presubmit.toml --plan quality.toml

# Changed-line mutation oracle (B4)
./target/release/linchpin oracle --work-dir <dir> --target pricing/index.ts --base-file examples/pricing/index.ts -- node shop/checkout.mjs

# Argo CD single-source rollout & B8 digest continuity gate (requires LINCHPIN_HMAC_KEY unless --allow-unsigned-local)
./target/release/linchpin verify-rollout --project core --name pricing-prod --revision <40-hex-sha> --image <repo@sha256:...> --envelope <receipt.json> --app-file <argo.json>
```

## Repo names

Repos are named `host/path`, for example `github.com/acme/api` or `gitlab.com/group/sub/api`. A name without a host is local: `demo/shop` is `local/demo/shop`. Version 2 manifests set the host:

```json
{
  "version": 2,
  "view": "main",
  "host": "github.com",
  "targets": [
    {
      "repo": "acme/web",
      "host_repo_id": "123456789",
      "target": "web",
      "commit": "<40-hex>",
      "pins": {"github.com/acme/api": "<40-hex>"}
    }
  ]
}
```

`host_repo_id` is the host's own ID for the repo, as a string. With it, a renamed repo keeps its history. Node IDs look like `repo:github.com/acme/web` and `file:github.com/acme/web//src/index.ts`.

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success (or complete `indexed_scope` when `--require-complete` is set, including verified older indexed pins reported in `upgrade_impact`) |
| `1` | Execution failure, check/oracle failure, non-isomorphic replay, or I/O/storage error |
| `2` | Invalid usage, schema/signature violation, missing HMAC key, path escape, or B8 rollout rejection |
| `3` | Incomplete evidence (`partial`, `unindexed`, unindexed pinned commit `PIN_MISMATCH`, `UNPINNED_RANGE`, `MISSING_IMPLEMENTATION_LINK`, `SKIPPED_FILE_MATCH`) or presubmit fallback |

## Warm Stdio MCP Server

Configure an MCP client to spawn `linchpin mcp` against a read-only SQLite URI (`9` read-only tools: `view`, `query`, `diff`, `search`, `refs`, `linchpin_capsule`, `linchpin_overlay`, `linchpin_wave`, `linchpin_bisect`). Set `--workspace-root` or `LINCHPIN_WORKSPACE_ROOT` to enable `linchpin_overlay`:

```json
{
  "mcpServers": {
    "linchpin": {
      "command": "/path/to/linchpin",
      "args": ["mcp", "--workspace-root", "/path/to/workspace"],
      "env": {
        "LINCHPIN_DB": "file:/path/to/linchpin.sqlite?mode=ro"
      }
    }
  }
}
```

See [docs/designs/linchpin-0.3.0-architecture.md](docs/designs/linchpin-0.3.0-architecture.md) for invariants B1–B8 and Gates 1–4.

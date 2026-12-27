---
name: verify-linchpin
description: Verify Linchpin against real TypeORM (a68efbacdf) and Prometheus (e358251872) codebases by comparing `linchpin refs --require-complete` with `tsserver` and `gopls`. Fails if any complete answer misses a location or if >20% of answers are partial.
---

# verify-linchpin

Proves Linchpin gives honest, accurate answers on real repositories (not just `examples/`).

## What it checks

0. On first use, fetches both repos at their pinned commits and installs pinned tools (`scip-go`, `gopls`, `scip-typescript`) into the cache. Needs `go`, `node`, `npm`, `pnpm` and `git`, plus about 8 GB of disk. npm lifecycle scripts never run. A cached clone at any other commit is an error.
1. Indexes **Prometheus** at `e358251872` with `scip-go` (`GOWORK=off`) and **TypeORM** at `a68efbacdf` with `scip-typescript` (`packages/typeorm`). Caches repos, `GOCACHE`, `GOMODCACHE`, and `index.scip` under `${LINCHPIN_VERIFY_CACHE:-$HOME/.cache/linchpin-verify}`.
2. Ingests each index with `target/release/linchpin` into a temporary SQLite database, measuring DB size, ingest time, and peak RSS.
3. Picks `--samples` (default `200`) random defined global symbols per repo with fixed `--seed 42`, **always including `TSDBAdminStats.Delete` in Prometheus**.
4. Compares `linchpin refs --require-complete` against `gopls` over LSP (`GOWORK=off`) and `tsserver` (`references` + `implementation`).
5. Exits non-zero if:
   - **any** answer marked `indexed_scope` (exit `0`) is missing a location reported by `gopls` or `tsserver` (`wrong_complete > 0`), **OR**
   - **more than 20%** of answers are `partial` (`partial_pct > 20.0`).

## Usage

```bash
python3 .agents/skills/verify-linchpin/scripts/verify_linchpin.py \
  --repo all \
  --seed 42 \
  --samples 200 \
  --bin target/release/linchpin
```

Options:
- `--repo prometheus|typeorm|all` (default: `all`)
- `--seed <int>` (default: `42`)
- `--samples <int>` (default: `200`)
- `--cache-dir <path>` (default: `$HOME/.cache/linchpin-verify`)
- `--bin <path>` (default: `target/release/linchpin`)
- `--extra-symbol <file:line:col>` (optional extra probe; repeatable)
- `--json-out <path>` (optional structured JSON report)
- `--max-partial-pct <float>` (default: `20.0`; pass `15.0` for PR 4 Prometheus gate)

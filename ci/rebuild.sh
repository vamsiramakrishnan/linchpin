#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "$0")/.." && pwd)
if [[ -n "${LINCHPIN_BIN:-}" ]]; then
  bin="$LINCHPIN_BIN"
elif [[ -x "$repo_root/target/release/linchpin" ]]; then
  bin="$repo_root/target/release/linchpin"
elif [[ -x "$repo_root/target/debug/linchpin" ]]; then
  bin="$repo_root/target/debug/linchpin"
else
  bin=$(command -v linchpin)
fi

temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT

export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null

# Resolve tsc and scip-typescript from PATH or install pinned tools into temp dir.
if command -v tsc >/dev/null 2>&1 && command -v scip-typescript >/dev/null 2>&1; then
  tsc_bin=$(command -v tsc)
  scip_bin=$(command -v scip-typescript)
else
  mkdir -p "$temp/tools"
  cp "$repo_root"/examples/tools/package*.json "$temp/tools/"
  (cd "$temp/tools" && npm ci --ignore-scripts --no-audit --no-fund >/dev/null)
  tsc_bin="$temp/tools/node_modules/.bin/tsc"
  scip_bin="$temp/tools/node_modules/.bin/scip-typescript"
fi

work="$temp/work"
mkdir -p "$work"

git clone --quiet "$repo_root/examples/git/pricing.bundle" "$work/pricing"
git -C "$work/pricing" checkout --quiet 962cc0b5de5c143233f63fa3efd04479c61aba5f
git clone --quiet "$repo_root/examples/git/shop.bundle" "$work/shop"
git -C "$work/shop" checkout --quiet ff69c348333c0c5494f68a39480fe596bd5918d6

# Substitute pricing@962cc0b into shop and verify typecheck, assertions, and SCIP indexing.
for sub in pricing shop; do
  (
    cd "$work/$sub"
    npm ci --offline --ignore-scripts --no-audit --no-fund >/dev/null
    "$tsc_bin" --noEmit
    "$scip_bin" index --no-progress-bar
  )
done

cp "$repo_root/quality/checkout.mjs" "$work/shop/checkout.mjs"
(cd "$work/shop" && node checkout.mjs)

# Compute SHA-256 checksums and emit a temporary manifest (never mutating examples/).
pricing_commit=$(git -C "$work/pricing" rev-parse HEAD)
shop_commit=$(git -C "$work/shop" rev-parse HEAD)
pricing_scip_sha=$(sha256sum "$work/pricing/index.scip" | awk '{print $1}')
shop_scip_sha=$(sha256sum "$work/shop/index.scip" | awk '{print $1}')
pricing_idx_sha=$(sha256sum "$work/pricing/index.ts" | awk '{print $1}')
checkout_sha=$(sha256sum "$work/shop/checkout.ts" | awk '{print $1}')
preview_sha=$(sha256sum "$work/shop/preview.ts" | awk '{print $1}')
decoy_sha=$(sha256sum "$work/shop/decoy.ts" | awk '{print $1}')

cat > "$work/rebuilt.json" <<EOF
{
  "view": "rebuilt",
  "targets": [
    {
      "repo": "demo/pricing",
      "target": "ts",
      "commit": "$pricing_commit",
      "indexer": "scip-typescript",
      "status": "indexed",
      "verified": true,
      "scip": "pricing/index.scip",
      "sha256": "$pricing_scip_sha",
      "sources": "pricing",
      "checksums": {
        "index.ts": "$pricing_idx_sha"
      }
    },
    {
      "repo": "demo/shop",
      "target": "ts",
      "commit": "$shop_commit",
      "indexer": "scip-typescript",
      "status": "indexed",
      "verified": true,
      "scip": "shop/index.scip",
      "sha256": "$shop_scip_sha",
      "sources": "shop",
      "checksums": {
        "checkout.ts": "$checkout_sha",
        "decoy.ts": "$decoy_sha",
        "preview.ts": "$preview_sha"
      },
      "pins": {
        "demo/pricing": "$pricing_commit"
      }
    }
  ],
  "runtime": null,
  "supply": null
}
EOF

export LINCHPIN_DB="$temp/rebuilt.sqlite"
"$bin" ingest "$work/rebuilt.json" >/dev/null

refs_json=$("$bin" refs \
  --view rebuilt \
  --repo demo/shop \
  --file checkout.ts \
  --line 4 \
  --column 10 \
  --encoding utf-16 \
  --require-complete)

zero_json=$("$bin" refs \
  --view rebuilt \
  --repo demo/pricing \
  --file index.ts \
  --line 6 \
  --column 17 \
  --encoding utf-16 \
  --require-complete)

python3 - "$refs_json" "$zero_json" <<'PY'
import json, sys

refs = json.loads(sys.argv[1])
zero = json.loads(sys.argv[2])

assert refs["coverage"] == "indexed_scope", refs
rows = refs["results"]
assert len(rows) == 5, f"expected 5 refs, got {len(rows)}: {rows}"
checkout = [r for r in rows if r["file"] == "checkout.ts"]
preview = [r for r in rows if r["file"] == "preview.ts"]
decoy = [r for r in rows if r["file"] == "decoy.ts"]
assert len(checkout) == 4, checkout
assert len(preview) == 1, preview
assert len(decoy) == 0, decoy

assert zero["coverage"] == "indexed_scope", zero
assert len(zero["results"]) == 0, zero
assert len(zero["gaps"]) == 0, zero
print("ci/rebuild.sh: PASS (5 exact refs: 4 checkout.ts, 1 preview.ts, 0 decoy.ts; currency negative control 0 refs)")
PY

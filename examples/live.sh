#!/usr/bin/env bash
# Only Git input. Requires tsc and scip-typescript on PATH.
set -euo pipefail
cd "$(dirname "$0")/.."
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
for repo in pricing shop; do
    git clone -q "$PWD/examples/git/$repo.bundle" "$d/$repo"
    test ! -e "$d/$repo/index.scip"
done
sha=$(cat examples/pricing/COMMIT)
if [[ ${1:-base} == head ]]; then sha=$(cat examples/pricing-next/COMMIT); fi
python -m ci.live \
  --input "$d/pricing" ci/pricing.json "$sha" \
  --input "$d/shop" ci/shop.json "$(cat examples/shop/COMMIT)" \
  reverse 'scip:scip-typescript npm @demo/pricing 1.0.0 `index.ts`/quote().'

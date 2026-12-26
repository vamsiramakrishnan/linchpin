#!/usr/bin/env bash
# Rebuild the sample documents against a disposable, isolated GUAC instance.
set -euo pipefail
: "${GUAC_GQL:?Use a disposable GUAC instance}"
demo=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$tmp/db"
mkdir -p "$tmp/db/osv-scalibr/npm" "$tmp/shop" "$tmp/pricing"
(cd "$demo" && python -m zipfile -c "$tmp/db/osv-scalibr/npm/all.zip" OSV-TEST-1.json)
# Materialize a file: package as a copy. A symlink in the original lock
# generates a spurious additional, versionless Syft component.
cp "$demo/../pricing/package.json" "$tmp/pricing/"
cp "$demo/../shop/package.json" "$tmp/shop/"
export npm_config_install_links=true
(cd "$tmp/shop" && npm install --offline --package-lock-only --ignore-scripts --no-audit --no-fund)
"$demo/../../ci/supply.sh" "$tmp/shop" "$tmp/output"
cp "$tmp/output/"*.json "$demo/"

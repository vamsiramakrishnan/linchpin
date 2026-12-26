#!/usr/bin/env bash
# Generate two independent commits. Only the pricing source is a shop dependency.
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
export GIT_AUTHOR_NAME='Linchpin fixture' GIT_AUTHOR_EMAIL=demo@example.invalid
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
export GIT_AUTHOR_DATE='2026-01-01T00:00:00Z' GIT_COMMITTER_DATE='2026-01-01T00:00:00Z'
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
if [[ $# -gt 0 ]]; then
  # Optional argument keeps the rebuilt worktrees for experiments.
  work=$1
  mkdir -- "$work"
  work=$(cd -- "$work" && pwd)
else
  work=$temp
fi
cp "$here"/tools/package*.json "$temp"/
(cd "$temp" && npm ci --ignore-scripts --no-audit --no-fund)
for repo in pricing shop pricing-next; do
  (
    if [[ $repo == pricing-next ]]; then
      git clone --quiet --no-local "$work/pricing" "$work/pricing-next"
    else
      mkdir "$work/$repo"
      git init -q --object-format=sha1 --initial-branch=main "$work/$repo"
    fi
    cd "$work/$repo"
    cp "$here/$repo"/{*.ts,package.json,package-lock.json,tsconfig.json,.gitignore} .
    git add . && git commit -q -m "Import $repo sample"
    git rev-parse HEAD > "$temp/$repo.commit"
    npm ci --offline --ignore-scripts --no-audit --no-fund
    "$temp/node_modules/.bin/tsc" --noEmit
    "$temp/node_modules/.bin/scip-typescript" index --no-progress-bar
    # Only replace the ephemeral compiler working directory in the fixture.
    PYTHONPATH="$here/..:${PYTHONPATH:-}" python - "$repo" "$temp/$repo.scip" <<'PY'
import sys
from pathlib import Path
from linchpin.scip import Index

index = Index.FromString(Path("index.scip").read_bytes())
index.metadata.project_root = "file:///samples/" + sys.argv[1]
Path(sys.argv[2]).write_bytes(index.SerializeToString(deterministic=True))
PY
  )
done
for repo in pricing shop pricing-next; do
  cp "$temp/$repo.scip" "$here/$repo/index.scip"
  cp "$temp/$repo.commit" "$here/$repo/COMMIT"
  echo "$repo $(cat "$temp/$repo.commit")"
done

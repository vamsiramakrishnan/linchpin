#!/usr/bin/env bash
# The local replace directive makes this exercise work with the network disabled.
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GIT_AUTHOR_NAME='Linchpin fixture' GIT_AUTHOR_EMAIL=demo@example.invalid
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
export GIT_AUTHOR_DATE='2026-01-01T00:00:00Z' GIT_COMMITTER_DATE='2026-01-01T00:00:00Z'
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export GOWORK=off GOTOOLCHAIN=local GOPROXY=off
for repo in pricing shop; do
  (
    git init -q --object-format=sha1 --initial-branch=main "$work/$repo"
    cd "$work/$repo"
    cp "$here/$repo"/{go.mod,*.go} .
    git add .
    git commit -q -m "Import Go $repo sample"
    git rev-parse HEAD > "$work/$repo.commit"
    go build -mod=readonly ./...
    scip-go index --module-version=v1.0.0 --repository-remote="example.org/$repo"
  )
done
PYTHONPATH="$here/../..:${PYTHONPATH:-}" python - "$work" "$here" <<'PY'
import hashlib, json, sys
from pathlib import Path
from linchpin.scip import Index

work, here = map(Path, sys.argv[1:])
rows = []
for name in ("pricing", "shop"):
    src = work / name
    idx = Index.FromString((src / "index.scip").read_bytes())
    idx.metadata.project_root = "file:///samples/go/" + name
    artifact = idx.SerializeToString(deterministic=True)
    (here / name / "index.scip").write_bytes(artifact)
    rows.append({
        "repo": "example.org/" + name,
        "commit": (work / (name + ".commit")).read_text().strip(),
        "target": "go",
        "indexer": "scip-go",
        "status": "indexed",
        "verified": True,
        "scip": name + "/index.scip",
        "sha256": hashlib.sha256(artifact).hexdigest(),
        "sources": name,
        "checksums": {f.name: hashlib.sha256(f.read_bytes()).hexdigest()
                      for f in sorted(src.glob("*.go"))},
        "purl": "pkg:golang/example.org/" + name + "@v1.0.0",
    })
rows[1]["pins"] = {rows[0]["repo"]: rows[0]["commit"]}
(here / "manifest.json").write_text(json.dumps({"view": "go-demo", "targets": rows}, indent=2) + "\n")
PY

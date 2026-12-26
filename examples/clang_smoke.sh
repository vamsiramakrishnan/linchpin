#!/usr/bin/env bash
# Requires g++ and scip-clang 0.4.3. No network access is needed.
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir pricing shop
cat >pricing/price.hpp <<'CPP'
#pragma once
namespace pricing {
    inline int quote(int value) { return value * 2; }
}
CPP
cat >pricing/price.cpp <<'CPP'
#include "price.hpp"
CPP
cat >shop/price.cpp <<'CPP'
#include "../pricing/price.hpp"
int total() { return pricing::quote(3); }
CPP
printf '[{"path":".","package":"pricing@v1.0.0"}]' >pricing/package-map.json
printf '[{"path":".","package":"shop@v1.0.0"},{"path":"../pricing","package":"pricing@v1.0.0"}]' >shop/package-map.json
for repo in pricing shop; do
  (
    cd "$repo"
    g++ -std=c++17 -c price.cpp
    python - <<'PY'
import json, os
from pathlib import Path

entry = {"directory": os.getcwd(), "arguments": ["g++", "-std=c++17", "-c", "price.cpp"], "file": "price.cpp"}
Path("compile_commands.json").write_text(json.dumps([entry]))
PY
    scip-clang --compdb-path compile_commands.json --package-map-path=package-map.json -j 1
  )
done
PYTHONPATH="$here/..:${PYTHONPATH:-}" python - <<'PY'
from pathlib import Path
from linchpin.scip import read_scip

pricing = read_scip(Path("pricing/index.scip"), "cpp/pricing")
shop = read_scip(Path("shop/index.scip"), "cpp/shop")
definitions = [e for e in pricing.edges if e.kind == "defined_in" and e.proof["range"] == [2, 15, 2, 20]]
refs = [e for e in shop.edges if e.kind == "references" and e.proof["range"] == [1, 30, 1, 35]]
if pricing.gaps or shop.gaps or len(definitions) != 1 or len(refs) != 1 or refs[0].dst != definitions[0].src:
    raise SystemExit(f"Expected exactly one cross-project match, got {definitions}, {refs}")
print(definitions[0].src, refs[0].proof["range"])
PY

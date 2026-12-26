#!/usr/bin/env bash
# Requires Python 3.11+ with pip, setuptools and wheel, pyright and scip-python.
# The temporary package is installed offline into a clean environment.
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INDEX=1
cd "$work"
mkdir -p pricing/pricing shop
cat > pricing/pyproject.toml <<'TOML'
[build-system]
requires = ["setuptools"]
build-backend = "setuptools.build_meta"

[project]
name = "demopricing"
version = "1.0.0"

[tool.pyright]
include = ["pricing"]
TOML
cat > pricing/pricing/__init__.py <<'PY'
def quote(unit_cents: int, quantity: int) -> int:
    return unit_cents * quantity
PY
touch pricing/pricing/py.typed
cat > shop/checkout.py <<'PY'
from pricing import quote as cost


def total(unit_cents: int) -> int:
    return cost(unit_cents, 2) + cost(250, 1)
PY

python -m venv venv
target=$(venv/bin/python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')
cp -R pricing wheel-src
python -m pip install --no-build-isolation --no-deps --target="$target" ./wheel-src
for repo in pricing shop; do
  (
    export PATH="$work/venv/bin:$PATH" VIRTUAL_ENV="$work/venv"
    cd "$repo"
    python -m pip check
    pyright .
    scip-python index . --project-name="demo$repo" --project-version=1.0.0
  )
done
PYTHONPATH="$here/..:${PYTHONPATH:-}" python - <<'PY'
from pathlib import Path
from linchpin.model import symbol_id
from linchpin.scip import read_scip

target = symbol_id("scip-python python demopricing 1.0.0 pricing/quote().")
pricing = read_scip(Path("pricing/index.scip"), "python/pricing")
shop = read_scip(Path("shop/index.scip"), "python/shop")
locations = [e.proof["range"] for e in shop.edges if e.dst == target]
definitions = [e for e in pricing.edges if e.src == target]
if pricing.gaps or shop.gaps or len(definitions) != 1 or len(locations) != 3:
    raise SystemExit(f"Expected one definition and three references, got {definitions}, {locations}")
print(target, locations)
PY

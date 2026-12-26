#!/usr/bin/env bash
# Pass the tools/net10.0/any directory of an installed scip-dotnet 0.2.16.
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
tool=$(cd -- "${1:?Supply the directory containing scip-dotnet.dll}" && pwd)
test -f "$tool/scip-dotnet.dll"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 NUGET_PACKAGES="$work/local"
export DOTNET_CLI_HOME="$work/home" DOTNET_GENERATE_ASPNET_CERTIFICATE=false
cp "$here/dotnet/"{Probe.csproj,Program.cs} .
echo '<configuration><packageSources><clear/></packageSources></configuration>' > NuGet.Config
dotnet build --disable-build-servers "-p:ScipToolDir=$tool"
dotnet bin/Debug/net10.0/Probe.dll
PYTHONPATH="$here/..:${PYTHONPATH:-}" python - <<'PY'
from pathlib import Path
from linchpin.scip import read_scip

pricing = read_scip(Path("Pricing.scip"), "dotnet/pricing")
shop = read_scip(Path("Shop.scip"), "dotnet/shop")
definitions = [e for e in pricing.edges if e.kind == "defined_in" and e.proof["range"] == [2, 22, 2, 27]]
refs = [e for e in shop.edges if e.kind == "references" and e.proof["range"] == [2, 48, 2, 53]]
if len(definitions) != 1 or len(refs) != 1 or refs[0].dst != definitions[0].src:
    raise SystemExit(f"Expected one cross-project match, got {pricing.edges}, {shop.edges}")
print(definitions[0].src, refs[0].proof["range"])
PY

#!/usr/bin/env bash
set -euo pipefail

# Maps changed repository paths to affected cargo-fuzz targets (one per line).
# Usage:
#   ci/affected-fuzz-targets.sh --working-tree
#   ci/affected-fuzz-targets.sh <git-diff-range>

if [[ $# -ne 1 ]]; then
  echo "usage: $0 (--working-tree | <git-diff-range>)" >&2
  exit 2
fi

if [[ "$1" == "--working-tree" ]]; then
  changed=$(git diff --name-only HEAD)
else
  changed=$(git diff --name-only "$1")
fi

if [[ -z "$changed" ]]; then
  exit 0
fi

targets=()
while IFS= read -r path; do
  case "$path" in
    src/scip.rs)
      targets+=("read_scip" "utf16_to_utf8_offset")
      ;;
    src/supply.rs)
      targets+=("read_supply")
      ;;
    src/runtime.rs)
      targets+=("read_runtime")
      ;;
    src/artifact_store.rs|src/ingestion.rs|src/model.rs|src/store.rs)
      targets+=("manifest_ingest")
      ;;
    src/auth.rs|src/api.rs)
      targets+=("verify_cursor")
      ;;
    src/release.rs)
      targets+=("receipt_envelopes")
      ;;
    src/mcp.rs|src/engine.rs|src/search.rs)
      targets+=("mcp_jsonrpc")
      ;;
    src/syntax.rs|src/primitives.rs)
      targets+=("extract_exports")
      ;;
    fuzz/fuzz_targets/*.rs)
      name=$(basename -- "$path" .rs)
      targets+=("$name")
      ;;
  esac
done <<< "$changed"

if [[ ${#targets[@]} -eq 0 ]]; then
  exit 0
fi

printf '%s\n' "${targets[@]}" | sort -u

#!/usr/bin/env bash
set -euo pipefail

# Prints shards=["0/N",...] covering every mutant in the src/ diff against a base commit,
# or shards=[] when the diff has none.
# Usage: ci/pr-mutant-shards.sh <base-commit>

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <base-commit>" >&2
  exit 2
fi

# A shard has 20 minutes, less about 2 for setup and the first build. Even if every mutant runs
# into the limit of 150 seconds, that is enough for 6.
per_shard=6
# GitHub allows 256 jobs in one matrix.
max_shards=256

diff=$(mktemp)
trap 'rm -f "$diff"' EXIT
git diff "$1...HEAD" -- src/ > "$diff"

count=0
if [[ -s "$diff" ]]; then
  mutants=$(cargo mutants --list --in-diff "$diff")
  count=$(grep -c . <<< "$mutants" || true)
fi

shards=$(( (count + per_shard - 1) / per_shard ))
if (( shards > max_shards )); then
  shards=$max_shards
fi
echo "${count} mutants in ${shards} shards" >&2
jq -nrc --argjson n "$shards" '"shards=" + ([range($n) | "\(.)/\($n)"] | tostring)'

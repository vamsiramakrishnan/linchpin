#!/usr/bin/env bash
# Native Bazel fixture. Staging prevents convenience symlinks in the source tree.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
out=$(mktemp -d /tmp/linchpin-bazel.XXXXXXXX)
printf 'Bazel artifacts: %s\n' "$out" >&2
trap 'rm -rf -- "$out/work" "$out/cache"' EXIT
mkdir -p "$out"/work/{pricing,shop}
cp optional/bazel/{BUILD.bazel,WORKSPACE,shop_test.sh} "$out/work/"
chmod +x "$out/work/shop_test.sh"
cp examples/pricing/{index.ts,package.json} "$out/work/pricing/"
cp examples/shop/{checkout.ts,preview.ts,package.json} "$out/work/shop/"

bazel=("${BAZEL:-bazel}" --batch --output_user_root="$out/cache" --ignore_all_rc_files)
flags=()
if [[ -n ${BAZEL_DISTDIR:-} ]]; then flags+=(--distdir="$BAZEL_DISTDIR"); fi
cd "$out/work"
"${bazel[@]}" query "${flags[@]}" 'tests(rdeps(//..., //:pricing))' > "$out/targets.txt"
if [[ $(<"$out/targets.txt") != //:shop_test ]]; then
    echo "Unexpected selection. Inspect targets.txt before proceeding." >&2
    exit 3
fi
rc=0
"${bazel[@]}" test "${flags[@]}" --target_pattern_file="$out/targets.txt" \
    --test_env=NODE="$(command -v node)" --nocache_test_results --test_output=errors \
    --build_event_json_file="$out/events.ndjson" >&2 || rc=$?
for log in bazel-testlogs/shop_test/test.{log,xml}; do
    if [[ -f $log ]]; then cp "$log" "$out/"; fi
done
if ((rc)); then exit "$rc"; fi
python3 - "$out" <<'PY'
import json, pathlib, sys
out = pathlib.Path(sys.argv[1])
events = [json.loads(line) for line in (out / "events.ndjson").read_text().splitlines()]
labels = [e["id"]["testSummary"]["label"] for e in events
          if e.get("testSummary", {}).get("overallStatus") == "PASSED"]
if labels != ["//:shop_test"] or not events[-1].get("lastMessage"):
    sys.exit("Missing or incomplete Bazel test evidence")
print(json.dumps({"passed": labels, "artifacts": str(out)}))
PY

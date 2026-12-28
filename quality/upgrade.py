"""Compare local Linchpin binaries with clean Go builds. No inference or network.

Run on a prepared pair of manifests with relative source directories and cached
modules. The head manifest holds consumer checkouts at their original pins.
The compiler receives source directories only. Never run a consumer binary.
"""

import argparse
import json
import os
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path


def compiler(src, module, target):
    with tempfile.TemporaryDirectory() as tmp:
        mod = Path(tmp) / "trial.mod"
        shutil.copyfile(src / "go.mod", mod)
        if (src / "go.sum").exists():
            shutil.copyfile(src / "go.sum", mod.with_suffix(".sum"))
        env = dict(
            os.environ, GOPROXY="off", GOWORK="off", GOTOOLCHAIN="local", GOFLAGS=""
        )

        def go(*args):
            return subprocess.run(
                ["go", *args],
                cwd=src,
                check=False,
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=300,
            )

        def build():
            return go(
                "build",
                "-mod=mod",
                f"-modfile={mod}",
                "-buildvcs=false",
                "-o",
                os.devnull,
                "./...",
            )

        base = build()
        if base.returncode:
            return "unknown", base.stdout
        go(
            "mod", "edit", f"-modfile={mod}", f"-replace={module}={target}"
        ).check_returncode()
        head = build()
        if not head.returncode:
            return "pass", ""
        # Never score unavailable dependencies, tooling or stale sums as incompatibility.
        if any(
            s in head.stdout
            for s in (
                "module lookup disabled",
                "missing go.sum",
                "requires go >=",
                "permission denied",
                "no space left",
                "killed",
            )
        ):
            return "unknown", head.stdout
        if (
            f"module {module}" in head.stdout
            and "does not contain package" in head.stdout
            or any(
                s in head.stdout
                for s in (
                    "undefined:",
                    "cannot use ",
                    "not enough arguments",
                    "too many arguments",
                    "has no field or method",
                    "unknown field",
                )
            )
        ):
            return "fail", head.stdout
        return "unknown", head.stdout


def score(labels, predicted):
    failed = {r for r, v in labels.items() if v == "fail"}
    passed = {r for r, v in labels.items() if v == "pass"}
    tp, fp, fn = (
        len(predicted & failed),
        len(predicted & passed),
        len(failed - predicted),
    )
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": len(passed - predicted),
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("manifest", type=Path)
    ap.add_argument("base")
    ap.add_argument("provider")
    ap.add_argument("binaries", nargs="+", type=Path)
    ap.add_argument("--runs", type=int, default=7)
    ap.add_argument("--limit", type=int, default=5000)
    args = ap.parse_args()
    if args.runs < 5:
        ap.error("use at least five runs")
    head = json.loads(args.manifest.read_text())
    root = args.manifest.resolve().parent
    targets = head["targets"]
    (provider,) = [t for t in targets if t["repo"] == args.provider]
    target = root / provider["sources"]
    module = next(
        line.split()[1]
        for line in (target / "go.mod").read_text().splitlines()
        if line.startswith("module ")
    )
    labels, diagnostics = {}, {}
    for row in targets:
        repo = row["repo"]
        if args.provider not in row.get("pins", {}):
            continue
        if repo in labels:
            ap.error("compiler benchmark requires one Go target per repository")
        labels[repo], diagnostics[repo] = compiler(
            root / row["sources"], module, target
        )
    if not labels:
        ap.error("no pinned consumers")
    report = {
        "compiler": labels,
        "diagnostics": diagnostics,
        "runs": args.runs,
        "base": args.base,
        "head": head["view"],
        "limit": args.limit,
        "results": {},
    }
    timings = {binary: [] for binary in args.binaries}
    first = {}
    # Rotate order and discard one warmup per binary. Include startup, opening
    # the catalog, loading maps and serializing the full result in each sample.
    for i in range(args.runs + 1):
        for binary in args.binaries if i % 2 == 0 else reversed(args.binaries):
            command = [
                str(binary.resolve()),
                "diff",
                args.base,
                head["view"],
                args.provider,
                "--limit",
                str(args.limit),
            ]
            start = time.perf_counter()
            result = subprocess.check_output(command)
            elapsed = 1000 * (time.perf_counter() - start)
            if not i:
                first[binary] = result
            elif result != first[binary]:
                raise RuntimeError("diff output varied across repetitions")
            else:
                timings[binary].append(elapsed)
    for binary, durations in timings.items():
        answer = json.loads(first[binary])
        if any(
            g["code"] == "UNINDEXED" and g["target"] == args.provider
            for side in ("base", "head")
            for g in answer[side]["gaps"]
        ):
            raise RuntimeError("provider missing from the selected views")
        measurement = {
            "ms": {
                "median": statistics.median(durations),
                "low": min(durations),
                "high": max(durations),
                "samples": durations,
            },
            "coverage": answer["coverage"],
            "truncated": answer["truncated"],
            "build_impact": answer["build_impact"],
            "score": score(labels, set(answer["build_impact"])),
        }
        if "compatibility" in answer:
            groups = {
                key: [r["repo"] for r in rows]
                for key, rows in answer["compatibility"].items()
                if isinstance(rows, list)
            }
            if set(labels) != {r for group in groups.values() for r in group}:
                raise RuntimeError("consumer set differs between manifest and diff")
            measurement.update(
                groups=groups,
                removals=score(labels, set(groups["breaks"])),
                false_clear=sorted(
                    r for r in groups["no_break_found"] if labels[r] == "fail"
                ),
            )
        report["results"][str(binary)] = measurement
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

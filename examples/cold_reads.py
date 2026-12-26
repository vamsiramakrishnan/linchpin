"""Measure the local cost of starting the CLI once per read on the same demo snapshot."""

import json
import os
import subprocess
from pathlib import Path
from time import perf_counter

db = Path(os.environ["LINCHPIN_DB"]).resolve(strict=True).as_uri() + "?mode=ro"
times = []
for _ in range(50):
    start = perf_counter()
    result = json.loads(
        subprocess.check_output(
            ["linchpin", "query", "reverse", "repo:demo/pricing", "--view", "demo", "--require-complete"],
            env={"PATH": os.environ["PATH"], "LINCHPIN_DB": db},
            timeout=10,
        )
    )
    times.append((perf_counter() - start) * 1000)
    if set(result["nodes"]) != {"repo:demo/pricing", "repo:demo/shop"}:
        raise RuntimeError("unexpected query answer")
times.sort()
print(
    json.dumps(
        {"fresh_processes": 50, "p50_ms": round(times[24], 2), "p95_ms": round(times[47], 2)}, indent=2
    )
)

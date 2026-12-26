"""Measure a bounded read-only agent workflow. No model, indexing or external calls."""

import asyncio
import json
import math
import os
import sys
from pathlib import Path
from time import perf_counter

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    db = Path(os.environ["LINCHPIN_DB"]).resolve(strict=True).as_uri() + "?mode=ro"
    server = StdioServerParameters(
        command=sys.executable, args=["-m", "linchpin", "mcp"], env={"LINCHPIN_DB": db}
    )
    start = perf_counter()
    async with stdio_client(server) as (reader, writer), ClientSession(reader, writer) as session:
        await session.initialize()
        startup = (perf_counter() - start) * 1000
        expected_tools = {
            "view",
            "query",
            "diff",
            "search",
            "refs",
            "linchpin_capsule",
            "linchpin_overlay",
            "linchpin_wave",
            "linchpin_bisect",
        }
        if {tool.name for tool in (await session.list_tools()).tools} != expected_tools:
            raise RuntimeError("Unexpected tool surface")

        async def call(tool, args):
            result = await session.call_tool(tool, args)
            if result.isError or not isinstance(result.structuredContent, dict):
                raise RuntimeError(f"{tool} failed")
            return result.structuredContent

        request = {"op": "reverse", "node": "repo:demo/pricing", "view": "demo"}
        times = []
        for _ in range(51):
            before = perf_counter()
            answer = await call("query", request)
            times.append((perf_counter() - before) * 1000)
            if answer["coverage"] != "indexed_scope" or set(answer["nodes"]) != {
                "repo:demo/shop",
                "repo:demo/pricing",
            }:
                raise RuntimeError("Expected one known consumer in demo")
        impact = await call("diff", {"view": "demo", "head": "head", "repo": "demo/pricing"})
        gaps = sorted({g["code"] for g in impact["head"]["gaps"]})
        if "PIN_MISMATCH" not in gaps or impact["coverage"] != "partial":
            raise RuntimeError("Fixture must retain the pin mismatch")
        warm = sorted(times[1:])
        print(
            json.dumps(
                {
                    "startup_ms": round(startup, 2),
                    "first_query_ms": round(times[0], 2),
                    "warm_calls": len(warm),
                    "p50_ms": round(warm[24], 2),
                    "p95_ms": round(warm[math.ceil(0.95 * len(warm)) - 1], 2),
                    "consumers": impact["impacted_repos"],
                    "coverage": impact["coverage"],
                    "gaps": gaps,
                    "release_decision": "withhold",
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    asyncio.run(asyncio.wait_for(main(), timeout=60))

"""Run from the root with python -m examples.java.smoke on a JDK 21 runner."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from ci.index import index
from linchpin.engine import query
from linchpin.ingestion import ingest
from linchpin.store import SQLiteStore

SYMBOL = "scip:scip-java maven maven/demo/pricing 1.0.0 demo/Price#quote()."


def package(root: Path, name: str, source_code: dict[str, str], provider: dict | None = None):
    repo = root / name
    source = repo / "jvm" / "src" / "main" / "java" / "demo"
    source.mkdir(parents=True)
    for classname, code in source_code.items():
        (source / f"{classname}.java").write_text("package demo;\n" + code + "\n")
    (repo / "jvm/pom.xml").write_text(
        '<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
        f"<groupId>demo</groupId><artifactId>{name}</artifactId><version>1.0.0</version></project>"
    )
    target = {
        "target": "jvm",
        "root": "jvm",
        "indexer": "scip-java",
        "sources": ["src/**/*.java"],
        "check": [["bash", "build.sh"]],
        "args": ["index", "--strict-compilation", "--scip-config=scip-java.json"],
    }
    build = "set -eu\nmkdir -p build/classes\n"
    classpath = [f"build/{name}.jar"]
    if provider:
        target["pins"] = {"demo/pricing": provider["commit"]}
        target["siblings"] = {"demo/pricing": "pricing"}
        build += """(cd ../../pricing/jvm && bash build.sh)
cp ../../pricing/jvm/build/pricing.{jar,pom} build/
"""
        classpath.append("build/pricing.jar")
    (repo / "jvm/scip-java.json").write_text(json.dumps({"classpath": classpath}))
    (repo / "jvm/build.sh").write_text(
        build
        + f"""javac -classpath build/pricing.jar -d build/classes src/main/java/demo/*.java
(cd build/classes && python -m zipfile -c ../{name}.jar demo)
cp pom.xml build/{name}.pom
"""
    )
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(
        ["git", "-c", "user.name=Demo", "-c", "user.email=demo@example.invalid", "commit", "-qm", name],
        cwd=repo,
        check=True,
    )
    plan = {"repo": f"demo/{name}", "view_prefix": "jvm", "targets": [target]}
    result = index(repo, plan, root / "evidence")
    row = result["targets"][0]
    if row["status"] != "indexed":
        raise RuntimeError(row)
    return row


def smoke(root: Path):
    provider = package(
        root,
        "pricing",
        {"Price": "public class Price { public static int quote(int x) { return x + 1; } }"},
    )
    consumer = package(
        root,
        "shop",
        {
            "Cart": "public class Cart { public int total() { return Price.quote(7); } }",
            "Decoy": "class Decoy { static int quote(int x) { return x; } int total(){ return quote(7); } }",
        },
        provider,
    )
    manifest = root / "evidence/manifest.json"
    manifest.write_text(json.dumps({"view": "jvm", "targets": [provider, consumer]}))
    db = SQLiteStore(":memory:")
    try:
        summary = ingest(db, manifest)
        callers = query(db, "jvm", "reverse", SYMBOL, kinds=["references"])
        repos = query(db, "jvm", "reverse", "repo:demo/pricing")
        if summary["gaps"] or callers["gaps"] or repos["gaps"]:
            raise RuntimeError((summary, callers, repos))
        if [e["src"] for e in callers["edges"]] != ["file:demo/shop/jvm/src/main/java/demo/Cart.java"]:
            raise RuntimeError(callers)
        if {e["src"] for e in repos["edges"]} != {"repo:demo/shop"}:
            raise RuntimeError(repos)
        print(f"Verified {SYMBOL} across two repos. Cart.java matched, Decoy.java excluded, zero gaps.")
    finally:
        db.close()


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        smoke(Path(tmp))

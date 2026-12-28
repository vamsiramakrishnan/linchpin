# Use Linchpin on your own code

This guide checks two TypeScript repositories: `pricing`, which has a function called `quote()`, and `shop`, which uses it. Replace them with your own.

You need Linchpin (see the [README](../README.md)), Git, Node.js and Python 3.

## 1. Make a map of each repository

A free tool called [scip-typescript](https://github.com/sourcegraph/scip-typescript) reads the code and writes down where every name is defined and used. Run it in each repository, after installing that repository's packages:

```bash
npm install -g @sourcegraph/scip-typescript

cd ~/code/pricing && scip-typescript index
cd ~/code/shop && scip-typescript index
```

Each repository now has a file called `index.scip`. Commit your changes first, so that the map and the commit match.

For Go, use [scip-go](https://github.com/sourcegraph/scip-go) instead. We have followed this guide from start to finish with TypeScript only.

## 2. Tell Linchpin what to load

Linchpin reads a list of repositories, called a manifest. It records which commit each map was made from and which version of `pricing` the shop uses. This script writes one. Save it as `make_manifest.py` in `~/code`, and edit the top part:

```python
import hashlib, json, pathlib, subprocess

REPOS = {
    # name in Linchpin: (folder, the repositories it uses)
    "acme/pricing": ("pricing", []),
    "acme/shop": ("shop", ["acme/pricing"]),
}
LANGUAGE, TOOL, FILES = "ts", "scip-typescript", ["*.ts", "*.tsx"]
# For Go: LANGUAGE, TOOL, FILES = "go", "scip-go", ["*.go"]

def git(folder, *args):
    return subprocess.check_output(["git", "-C", folder, *args], text=True)

def sha256(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()

commits = {name: git(folder, "rev-parse", "HEAD").strip()
           for name, (folder, _) in REPOS.items()}
targets = []
for name, (folder, uses) in REPOS.items():
    files = git(folder, "ls-files", *FILES).splitlines()
    targets.append({
        "repo": name,
        "target": LANGUAGE,
        "commit": commits[name],
        "indexer": TOOL,
        "status": "indexed",
        "verified": True,
        "scip": f"{folder}/index.scip",
        "sha256": sha256(f"{folder}/index.scip"),
        "sources": folder,
        "checksums": {f: sha256(f"{folder}/{f}") for f in files},
        "pins": {other: commits[other] for other in uses},
    })
pathlib.Path("manifest.json").write_text(
    json.dumps({"view": "main", "targets": targets}, indent=2))
```

`"verified": True` is your word that each map was made from that commit. `pins` says which commit of `pricing` the shop really uses. The script assumes the newest one. If the shop still uses an older release, put that release's commit there.

Then load it:

```bash
cd ~/code
python3 make_manifest.py
export LINCHPIN_DB=~/code/linchpin.sqlite
linchpin ingest manifest.json
```

`"gaps":[]` in the output means everything was loaded. If you see `UNINDEXED`, that repository wasn't. The most common reasons are a missing `index.scip` and files that changed after the map was made.

Linchpin keeps its data in `linchpin.sqlite` and in a folder next to it, `linchpin.sqlite.blobs`. Move or copy the two together.

## 3. Ask who uses a function

Find where `quote` is defined:

```bash
linchpin search --view main quote
```

Then ask who uses it, with the file, line and column from that answer:

```bash
linchpin refs --view main --repo acme/pricing \
  --file index.ts --line 1 --column 17 --require-complete
```

`results` lists the places. An import counts as a place. The exit code tells you whether to trust the list:

- **0:** the list is complete for the repositories you loaded.
- **3:** something couldn't be checked. `gaps` names it. For example, `PIN_MISMATCH` with `requires acme/pricing@1111…` means the shop uses a version of `pricing` that you haven't loaded.

Linchpin only knows the repositories in your manifest. It can't warn you about one you never listed.

## 4. Stop a build when the list isn't complete

`refs` ends with 3 when `--require-complete` is set and something is missing, so a build step that runs it fails. To compare two versions of your code and see what a change affects, load both and use `linchpin diff`. The [reference](reference.md) has an example.

## 5. Connect a coding agent

Add Linchpin to your agent's MCP settings as shown in the [README](../README.md#use-it-with-a-coding-agent). Tell the agent the names it needs, for example in `CLAUDE.md`:

> The linchpin tools know where our code is, who uses it and what depends on it. Use view `main`. Our repositories are `acme/pricing` and `acme/shop`. `refs` takes a file, line and column.

## 6. Add packages, security notices and services

This part is optional. The [reference](reference.md#packages-security-notices-and-services) says which files Linchpin reads and what you can ask about them.

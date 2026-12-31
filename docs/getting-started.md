# Use Linchpin on your own code

- **Go and TypeScript:** one command loads your repositories, so that you can ask who uses what.
- **Any language:** the same command loads their text, so that you can [search it](reference.md#search-for-text).
- **You already have maps**, for example from a build server: see [Load maps you made yourself](#load-maps-you-made-yourself).

## Load your repositories

You need Linchpin (see the [README](../README.md)) and Git. If any of your repositories has Go code, you also need Go and the free tool [scip-go](https://github.com/scip-code/scip-go):

```bash
go install github.com/scip-code/scip-go/cmd/scip-go@v0.2.10
```

For TypeScript code, you need Node.js, the program your repositories install packages with (npm, pnpm, Yarn or Bun), and the free tool [scip-typescript](https://github.com/sourcegraph/scip-typescript):

```bash
npm install -g @sourcegraph/scip-typescript@0.6.2
```

Then name your repositories. A folder on your machine works too, if it starts with `./` or `/`:

```bash
export LINCHPIN_DB=~/code/linchpin.sqlite
linchpin load github.com/acme/pricing github.com/acme/shop
```

Linchpin fetches them and keeps the text of every file, so you can search all of it with `linchpin search --view main "some text" --mode text`, whatever the language.

For Go and TypeScript code it does more. It makes a map of where every name is defined and used. It also works out which version of `pricing` the shop uses. If that is an older release, it loads that release too. You can now ask questions of the view `main`. Go on with [Ask who uses a function](#ask-who-uses-a-function).

Good to know:

- Private repositories work if `git clone`, `go build` and `npm install` work for you. Don't put a password or token in the address.
- Run the same command again to pick up new commits. Only what changed is mapped again.
- It loads committed code. Add `#` and a branch, tag or commit to choose one: `github.com/acme/shop#release-2`.
- For a long list, put one repository on each line of a file and use `--from repos.txt`.
- It runs `go list`, which compiles the code, so load only repositories you would build on that machine. A large project can take a minute or more the first time.
- For TypeScript, it installs the packages in a temporary copy, without running their install scripts. Your project files can be anywhere, and files that no `tsconfig.json` lists, such as tests, are mapped too.
- A TypeScript package is matched with its source by its name and version. The version needs a tag, such as `v1.2.0` or `@acme/pricing@1.2.0`, or a commit on the branch you load that set it in `package.json`. If several source files define the same name, Linchpin can't tell which one a use leads to, and answers about it are marked not complete. We [compared the answers with TypeScript's own](typescript-check.md).
- Fetched code and maps are kept next to the database, in `linchpin.sqlite.work`. You can delete that folder. The next run makes it again.

The output tells you what to look at:

| Part | Meaning |
| --- | --- |
| `unknown_versions` | One repository uses another, but it isn't clear which commit. `reason` says why, for example that no tag matches the version. Answers about that use are marked not complete. |
| `partly_loaded` | These files use something that isn't there, such as a library that couldn't be downloaded. An answer mentions them if they contain the name you ask about. |
| `unindexed` | These modules have no map. Every answer is marked not complete until they do. The command ends with exit code 3. |
| `text_only` | These repositories have code without a map. You can search its text, but other questions don't cover it. If they have TypeScript code and scip-typescript didn't start, `reason` says why. |

## Load maps you made yourself

Most people don't need this part, because `load` does it for them. It uses two TypeScript repositories: `pricing`, which has a function called `quote()`, and `shop`, which uses it. Replace them with your own.

You need Linchpin (see the [README](../README.md)), Git, Node.js and Python 3.

### Make a map of each repository

A free tool called [scip-typescript](https://github.com/sourcegraph/scip-typescript) reads the code and writes down where every name is defined and used. Run it in each repository, after installing that repository's packages:

```bash
npm install -g @sourcegraph/scip-typescript

cd ~/code/pricing && scip-typescript index
cd ~/code/shop && scip-typescript index
```

Each repository now has a file called `index.scip`. Commit your changes first, so that the map and the commit match.

### Tell Linchpin what to load

Linchpin reads a list of repositories, called a manifest. It records which commit each map was made from and which version of `pricing` the shop uses. This script writes one. Save it as `make_manifest.py` in `~/code`, and edit the top part:

```python
import hashlib, json, pathlib, subprocess

REPOS = {
    # name in Linchpin: (folder, the repositories it uses)
    "acme/pricing": ("pricing", []),
    "acme/shop": ("shop", ["acme/pricing"]),
}
LANGUAGE, TOOL, FILES = "ts", "scip-typescript", ["*.ts", "*.tsx"]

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

## Ask who uses a function

Find where `quote` is defined:

```bash
linchpin search --view main quote
```

If you used `linchpin load`, you can also search every file for text, as `grep` would, in all repositories at once:

```bash
linchpin search --view main "retry_limit" --mode text
linchpin search --view main "func New\w+Client" --mode regex --path internal/
```

This looks at the commits you loaded, not at files on your disk. Use it to find a place to start. A line that holds the same word may be about something else, so ask `refs` who really uses it.

Then ask who uses it, with the file, line and column from that answer:

```bash
linchpin refs --view main --repo acme/pricing \
  --file index.ts --line 1 --column 17 --require-complete
```

`results` lists the places. An import counts as a place. The exit code tells you whether to trust the list:

- **0:** the list is complete for the repositories you loaded.
- **3:** something couldn't be checked. `gaps` names it. For example, `PIN_MISMATCH` with `requires acme/pricing@1111…` means the shop uses a version of `pricing` that you haven't loaded.

Linchpin only knows the repositories you loaded. It can't warn you about one you never listed.

## 4. See who your edit breaks

For a Go library that you loaded with `linchpin load`, change some code and run this in its folder. You don't need to commit:

```bash
linchpin breaks --view main
```

`breaks` lists the repositories that stop compiling because of your edit, with the file and line. Where the names and signatures leave a doubt, it compiles the repository, which can take a few minutes the first time. `may_break` lists what it couldn't settle. The [reference](reference.md#who-does-my-edit-break) explains the rest.

## 5. Stop a build when the list isn't complete

`refs` ends with 3 when `--require-complete` is set and something is missing, so a build step that runs it fails. To compare two versions of your code and see what a change affects, load both and use `linchpin diff`. The [reference](reference.md) has an example.

## 6. Connect a coding agent

Add Linchpin to your agent's MCP settings as shown in the [README](../README.md#use-it-with-a-coding-agent). Tell the agent the names it needs, for example in `CLAUDE.md`:

> The linchpin tools know where our code is, who uses it and what depends on it. Use view `main`. Our repositories are `acme/pricing` and `acme/shop`. `refs` takes a file, line and column.

An agent can also ask why code is the way it is: which pull requests changed a file, which issues they closed, and whether the builds passed. That comes from GitHub, so put a `GITHUB_TOKEN` that can only read next to `LINCHPIN_DB` in the settings. The [reference](reference.md#see-what-happened-around-code) shows the answer.

## 7. Add packages, security notices and services

This part is optional. The [reference](reference.md#packages-security-notices-and-services) says which files Linchpin reads and what you can ask about them.

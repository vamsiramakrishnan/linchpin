# Reference

New here? Start with the [README](../README.md) and [Use Linchpin on your own code](getting-started.md).

## Words you will meet

| Word | Meaning |
| --- | --- |
| view | A named set of repositories, each at one commit. You ask your questions about a view. |
| manifest | The JSON file that lists what goes into a view. |
| pin | The version of a repository that another repository uses. |
| gap | Something Linchpin couldn't check. It has a code, such as `UNINDEXED`. |
| coverage | `indexed_scope` means the answer is complete for the repositories in the view. `partial` means it isn't. |
| receipt | The signed record of a check. |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | It worked. With `--require-complete`, the answer is also complete. |
| `1` | A check failed, or Linchpin hit an error. |
| `2` | The command, its input or a signature isn't valid, or a key is missing. |
| `3` | Something couldn't be checked, so the answer is not complete. The web API returns 409 for this. |

## Common gaps

| Code | What it means | What to do |
| --- | --- | --- |
| `UNINDEXED` | A repository or file wasn't loaded. | Make its map again from the same commit, and load it. |
| `PIN_MISMATCH` | A repository uses a version that isn't loaded. | Load that version, or correct `pins` in the manifest. |
| `UNVERIFIED_BINDING` | The manifest doesn't say which version is used. | Add it to `pins`. |
| `SKIPPED_FILE_MATCH` | A file that wasn't read, such as a Windows-only one, mentions the name. | Look at the named file. |
| `MISSING_IMPLEMENTATION_LINK` | A type may follow the interface, but the map doesn't say so. | Look at the named types. |

[DESIGN.md](DESIGN.md) lists all of them.

## Commands

These use the demo in `examples/`. Run `linchpin <command> --help` for every option.

```bash
export LINCHPIN_DB=/tmp/linchpin.sqlite

# Load two versions of the demo repositories
./target/release/linchpin ingest examples/demo.json
./target/release/linchpin ingest examples/head.json --base demo

# Who uses the function at this place? (5 places, exit 0)
./target/release/linchpin refs --view demo --repo demo/shop \
  --file checkout.ts --line 4 --column 10 --encoding utf-16 --require-complete

# What does the change from `demo` to `head` in demo/pricing affect?
# upgrade_impact lists repositories that are affected when they move to the new version
./target/release/linchpin diff demo head demo/pricing --brief --require-complete

# Which projects break if they move to the version of demo/pricing in `head`?
./target/release/linchpin breaks demo/pricing --view head --require-complete

# Collect the code around one function, small enough to give to an agent
./target/release/linchpin capsule --view demo --focus demo/pricing/index.ts#quote

# Give a view a fixed name, move the name, and move it back
./target/release/linchpin pointer set prod demo
./target/release/linchpin pointer set prod head --expect demo
./target/release/linchpin pointer rollback prod

# Run checks from quality.toml, sign the result, and check a signed result again
export LINCHPIN_HMAC_KEY=dev-secret
./target/release/linchpin check fmt lint unit
./target/release/linchpin presubmit demo head demo/pricing --policy presubmit.toml --plan quality.toml --run
./target/release/linchpin verify-pr demo demo demo/pricing --policy presubmit.toml --plan quality.toml --run
./target/release/linchpin replay <receipt_id> --policy presubmit.toml --plan quality.toml

# Break the changed lines in a copy, and see whether the test notices
./target/release/linchpin oracle --work-dir <dir> --target pricing/index.ts --base-file examples/pricing/index.ts -- node shop/checkout.mjs

# Compare an Argo CD deployment with a signed result
./target/release/linchpin verify-rollout --project core --name pricing-prod --revision <40-hex-sha> --image <repo@sha256:...> --envelope <receipt.json> --app-file <argo.json>
```

`quality.toml` lists the checks and `presubmit.toml` says when to run them. The ones in this repository check Linchpin itself, so write your own. Replace the parts in `<angle brackets>`. `verify-pr`, `replay` and `verify-rollout` need `LINCHPIN_HMAC_KEY` unless you pass `--allow-unsigned-local`.

## What `breaks` tells you

Ask it before you release a new version of a shared repository, or before you move others to it. Load a view with the new version of that repository and the projects that use it. Load a view with each older version that the projects still use, too.

| List | What it means |
| --- | --- |
| `breaks` | The project uses a Go name or package that the new version no longer has. |
| `may_break` | Something the project uses changed. Compile the project to be sure. |
| `not_checked` | Something was missing, so there is no answer. `gaps` says what. |
| `no_break_found` | Nothing the project uses changed in a way that Linchpin can see. |
| `up_to_date` | The project already uses this version. |

It doesn't replace a compiler. It looks only at a project's own code, and not at its other libraries. It also misses Go code that fills a struct without naming the fields, and code that still compiles but behaves differently.

## Repository names

Repos are named `host/path`, for example `github.com/acme/api` or `gitlab.com/group/sub/api`. A name without a host is local: `demo/shop` is `local/demo/shop`. Version 2 manifests set the host:

```json
{
  "version": 2,
  "view": "main",
  "host": "github.com",
  "targets": [
    {
      "repo": "acme/web",
      "host_repo_id": "123456789",
      "target": "web",
      "commit": "<40-hex>",
      "pins": {"github.com/acme/api": "<40-hex>"}
    }
  ]
}
```

`host_repo_id` is the host's own ID for the repo, as a string. With it, a renamed repo keeps its history. Node IDs look like `repo:github.com/acme/web` and `file:github.com/acme/web//src/index.ts`.

## MCP server

`linchpin mcp` gives an agent ten tools that only read: `view`, `query`, `diff`, `breaks`, `search`, `refs`, `linchpin_capsule`, `linchpin_overlay`, `linchpin_wave` and `linchpin_bisect`. Add `"--workspace-root", "/path/to/workspace"` to its arguments, or set `LINCHPIN_WORKSPACE_ROOT`, to let `linchpin_overlay` read your uncommitted edits. The [README](../README.md#use-it-with-a-coding-agent) has the settings.

## Work on Linchpin itself

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
bash ci/rebuild.sh
```

The rules are in [AGENTS.md](../AGENTS.md), and the design is in [DESIGN.md](DESIGN.md).

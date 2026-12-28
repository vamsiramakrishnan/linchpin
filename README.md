# Linchpin

Linchpin finds out who uses your code before you change it, across all the repositories you give it. If there is a repository or a file it couldn't check, it tells you which one.

It is a free, open-source command-line tool that you run yourself.

## Why use it

Say you own a function called `quote()` and three other repositories use it. You want to add a parameter. A text search finds every line that says "quote", including functions that only share the name. It also can't tell you that one repository still uses last year's version.

Linchpin lists the exact places that use your function. Then it ends in one of two ways:

- **Complete (exit code 0).** Everything it was given has been checked.
- **Not complete (exit code 3).** Something couldn't be checked, and Linchpin names it. Your build can stop here.

## Try the demo

You need Git and Rust.

```bash
git clone https://github.com/vamsiramakrishnan/linchpin
cd linchpin && cargo build --release

export LINCHPIN_DB=/tmp/linchpin.sqlite
./target/release/linchpin ingest examples/demo.json

./target/release/linchpin refs --view demo --repo demo/shop \
  --file checkout.ts --line 4 --column 10 --encoding utf-16 --require-complete
```

The last command asks who uses the function on line 4 of `checkout.ts`. You should see five places: four in `checkout.ts` and one in `preview.ts`. The answer says `"coverage":"indexed_scope"`, which means the list is complete.

Next: [use it on your own code](docs/getting-started.md).

## What you can do with it

| You want to | Command |
| --- | --- |
| See who uses a function, type or field | `refs` |
| Find a function by name | `search` |
| See what a change affects in other repositories | `diff` |
| See which projects break if they move to a new version | `breaks` |
| Learn what to merge first when a change spans repositories | `wave` |
| Find tests that still pass when your changed lines are broken | `oracle` |
| Run the checks you choose, and sign the result | `verify-pr` |
| Refuse an Argo CD deployment that doesn't match the signed result | `verify-rollout` |
| Let a coding agent ask these questions | `mcp` |

Every command and exit code is in the [reference](docs/reference.md).

## Use it with a coding agent

Linchpin works with agents that support MCP, such as Claude Code, Cursor and Antigravity. Add this to the agent's MCP settings, with your own paths:

```json
{
  "mcpServers": {
    "linchpin": {
      "command": "/path/to/linchpin",
      "args": ["mcp"],
      "env": { "LINCHPIN_DB": "file:/path/to/linchpin.sqlite?mode=ro" }
    }
  }
}
```

The agent can ask questions, but it can't change anything through Linchpin.

Does it help? We gave an agent 20 questions, with and without Linchpin. It found every place in 19 of 20 with it and 18 of 20 without, which is too close to call. The agent had all the code on its machine and could search it. We haven't yet tested an agent that has only one of the repositories. [Read the trials](docs/agent-trial.md).

## How accurate is it?

We asked for every use of 200 names in each of two open-source projects, and compared the lists with what code editors find.

| Project | Complete lists | Of those, with something missing | Marked "not complete" | Usual answer time |
| --- | --- | --- | --- | --- |
| Prometheus (Go) | 171 | 0 | 29 | 48 ms (40 to 320) |
| TypeORM (TypeScript) | 168 | 0 | 32 | 46 ms (39 to 514) |

Names that are used widely get "not complete" more often. It was 5 of the 10 names in our [first agent trial](docs/agent-trial.md), and most often Go interfaces.

Each question started a new Linchpin process on a 4-core cloud machine. Most of the time goes to opening the data file.

## What it doesn't do yet

- It finds what breaks an upgrade by comparing names and types. It doesn't compile or run the projects, so it can't see code that still compiles but behaves differently.
- It doesn't watch your repositories. You prepare the data and load it yourself.
- It has been tested on large projects only in Go and TypeScript.
- It keeps its data in one SQLite database on one machine.
- It has no web page to search from, and no ready-made program to download.

The plan is in [docs/plans/release-1.md](docs/plans/release-1.md).

## Licence

Apache 2.0. To work on Linchpin itself, start with [AGENTS.md](AGENTS.md) and [docs/DESIGN.md](docs/DESIGN.md).

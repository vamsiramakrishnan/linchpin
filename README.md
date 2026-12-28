# Linchpin

Linchpin gives coding agents one place to ask about the code in all your repositories: where something is, who uses it, which packages depend on it and which services call it. If it couldn't check something, it tells you what.

It is a free, open-source command-line tool that you run on your own machines. People and builds can ask it the same questions.

## Why use it

A coding agent sees the repository it is working in. In a company, the code it needs to know about is often somewhere else: a library three teams share, a service that calls yours, a project still on last year's version.

You load what you know about your code into Linchpin once, and every agent can ask about it:

| Question | Answered from |
| --- | --- |
| Where is this function, type or field? | Maps of your code, made by free tools such as `scip-typescript` and `scip-go` |
| Who uses it, and in which version? | The same maps, and the version each repository uses |
| What does my change affect in other repositories? | Two versions of the maps |
| Which packages depend on this one? | npm and SBOM files |
| Does this security notice affect us? | OSV scan results |
| Which services call this one? | API descriptions and OpenTelemetry traces |
| What should I read before I change this? | All of it, cut to the length you choose |

Every answer ends in one of two ways:

- **Complete.** Everything it was given has been checked.
- **Not complete.** Something couldn't be checked, and Linchpin names it. With `--require-complete`, the command ends with exit code 3, so your build can stop there.

You can also limit which repositories a person or an agent may see. Linchpin doesn't show or name the others.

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

The demo also has packages, a made-up security notice and two running services. This asks how the notice reaches the shop:

```bash
./target/release/linchpin query --view demo path service:demo/store/shop \
  --to advisory:OSV-TEST-1 --require-complete
```

`path` in the answer goes from the shop service to the `shop` package, to the `pricing` package, to the notice.

## Use it on your own code

For Go, one command fetches your repositories, makes the maps and loads them, with the older versions they use of each other:

```bash
linchpin load github.com/acme/pricing github.com/acme/shop
```

You need Go and `scip-go` for this. The [guide](docs/getting-started.md) shows this, and what to do for TypeScript.

## What you can do with it

| You want to | Command |
| --- | --- |
| Load your Go repositories | `load` |
| Find a function by name | `search` |
| Search the text of every file, in all repositories | `search --mode text` |
| See who uses a function, type or field | `refs` |
| Follow packages, security notices and services | `query` |
| See the pull requests, issues and builds behind a file on GitHub | `activity` |
| Collect what to read before changing a function | `capsule` |
| See what a change affects in other repositories | `diff` |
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

Does it help? We have tried one kind of question so far, "who uses this?" We gave an agent 20 of them, with and without Linchpin. It found every place in 19 of 20 with it and 18 of 20 without, which is too close to call. The agent had all the code on its machine and could search it. We haven't yet tested an agent that has only one of the repositories. [Read the trials](docs/agent-trial.md).

## How accurate is it?

We asked for every use of 200 names in each of two open-source projects, and compared the lists with what code editors find.

| Project | Complete lists | Of those, with something missing | Marked "not complete" | Usual answer time |
| --- | --- | --- | --- | --- |
| Prometheus (Go) | 171 | 0 | 29 | 48 ms (40 to 320) |
| TypeORM (TypeScript) | 168 | 0 | 32 | 46 ms (39 to 514) |

Names that are used widely get "not complete" more often. It was 5 of the 10 names in our [first agent trial](docs/agent-trial.md), and most often Go interfaces.

Each question started a new Linchpin process on a 4-core cloud machine. Most of the time goes to opening the data file.

## What it doesn't do yet

- It shows what a change affects, but it can't yet tell you which of those projects will stop working. [We tried it](docs/agent-trial.md#a-harder-question-what-breaks).
- It reads issues, pull requests and build results from github.com only. It doesn't read other trackers or chat.
- It doesn't watch your repositories. Run `load` again to pick up new commits.
- `load` handles Go only. For TypeScript, you make the maps yourself.
- It has been tested on large projects only in Go and TypeScript. The package, security and service answers have only been tried on small examples.
- It keeps its data in one SQLite database on one machine.
- It has no web page to search from, and no ready-made program to download.

The plan is in [docs/plans/release-1.md](docs/plans/release-1.md).

## Licence

Apache 2.0. To work on Linchpin itself, start with [AGENTS.md](AGENTS.md) and [docs/DESIGN.md](docs/DESIGN.md).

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

One command fetches your repositories, makes the maps and loads them. For Go, it also loads the older versions they use of each other:

```bash
linchpin load github.com/acme/pricing github.com/acme/shop
```

Repositories in any language can be searched. Go and TypeScript code also gets a map, so that you can ask who uses a function. For Go, you can ask what an edit breaks too. The [guide](docs/getting-started.md) shows which tools you need for each.

## What you can do with it

| You want to | Command |
| --- | --- |
| Load your repositories | `load` |
| Find a function by name | `search` |
| Search the text of every file, in all repositories | `search --mode text` |
| See who uses a function, type or field | `refs` |
| Follow packages, security notices and services | `query` |
| See the pull requests, issues and builds behind a file on GitHub | `activity` |
| Collect what to read before changing a function | `capsule` |
| See who your change breaks, before you commit it | `breaks` |
| Compare two loaded versions, and see what the difference affects | `diff` |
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
      "args": ["mcp", "--workspace-root", "/path/to/your/code"],
      "env": { "LINCHPIN_DB": "file:/path/to/linchpin.sqlite?mode=ro" }
    }
  }
}
```

The agent can ask questions, but it can't change your code or the loaded data through Linchpin. `--workspace-root` is the folder whose edits it may check with `breaks`.

An agent sees only the repository it is working in. With Linchpin it can ask about the others: who uses the function it is about to change, in which version, and which projects may stop compiling.

## How accurate is it?

We asked for every use of 200 names in each of two open-source projects, and compared the lists with what code editors find.

| Project | Complete lists | Of those, with something missing | Marked "not complete" | Usual answer time |
| --- | --- | --- | --- | --- |
| Prometheus (Go) | 171 | 0 | 29 | 61 ms (47 to 290) |
| TypeORM (TypeScript) | 168 | 0 | 32 | 83 ms (63 to 919) |

"Not complete" is most common for names that are used widely, and for Go interfaces.

Each question started a new Linchpin process on a 4-core cloud machine. Most of the time goes to opening the data file.

## Limits

- `diff` warns which projects may stop compiling, and doesn't compile them. `breaks` does that where it isn't certain.
- `breaks` handles Go only.
- It reads issues, pull requests and build results from github.com only. It doesn't read other trackers or chat.
- It doesn't watch your repositories. Run `load` again to pick up new commits.
- Some uses in TypeScript code aren't found: a name used as text, such as `Options['size']`, and a property that a class provides with a getter or in its constructor's parameters, when it is used through an interface.
- Code in other languages can be searched as text, but Linchpin can't tell who uses what in it.
- Go and TypeScript are tested on large projects. The package, security and service answers are tested on small examples.
- It keeps its data in one SQLite database on one machine.
- It has no web page to search from, and no ready-made program to download.

The plan is in [docs/plans/release-1.md](docs/plans/release-1.md).

## Licence

Apache 2.0. To work on Linchpin itself, start with [AGENTS.md](AGENTS.md) and [docs/DESIGN.md](docs/DESIGN.md).

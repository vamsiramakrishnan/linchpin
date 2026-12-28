# Does Linchpin help a coding agent?

We asked an agent 20 questions, each once with Linchpin and once without, on 28 December 2026. Ten were about one repository. Ten were about a library and 11 projects that use it.

**For finding where something is used, Linchpin made no clear difference.** When the agent had all the code in front of it, it did well with ordinary text search.

| | Every place found, without | Every place found, with |
| --- | --- | --- |
| One repository, 10 questions | 8 | 9 |
| Twelve repositories, 10 questions | 10 | 10 |

We then tried a harder question: [which projects break if they move to the newest version of the library?](#a-harder-question-what-breaks) Linchpin couldn't answer that well, so we added a command that can.

## First trial: one repository

### The question

> I plan to change the declaration of `X` at file:line:column. Before I do, list every place in this repository that uses it or implements it.

The agent also had to say whether its list was complete. For Prometheus it was told to leave out test files.

### Results

"Found" counts the places that the language's own code editor tool also lists (gopls for Go, tsserver for TypeScript).

| Name | Project | Places | Found without | Found with | Tokens without | Tokens with | Time without | Time with |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `RefMetadata` | Prometheus | 37 | 37 | 37 | 82k | 106k | 33 s | 22 s |
| `Len` | Prometheus | 32 | 14 | 17 | 74k | 68k | 55 s | 28 s |
| `RuleFiles` | Prometheus | 7 | 7 | 7 | 50k | 27k | 15 s | 12 s |
| `Copy` | Prometheus | 6 | 6 | 6 | 48k | 68k | 21 s | 20 s |
| `Next` | Prometheus | 38 | 24 | 38 | 54k | 143k | 47 s | 37 s |
| `JoinTableOptions` | TypeORM | 15 | 15 | 15 | 67k | 46k | 27 s | 22 s |
| `renameColumn` | TypeORM | 26 | 26 | 26 | 53k | 52k | 26 s | 22 s |
| `addColumn` | TypeORM | 51 | 51 | 51 | 44k | 58k | 35 s | 30 s |
| `broadcastAfterQueryEvent` | TypeORM | 24 | 24 | 24 | 51k | 57k | 23 s | 24 s |
| `expression` | TypeORM | 18 | 18 | 18 | 45k | 106k | 45 s | 27 s |

| Over the 10 questions | Without Linchpin | With Linchpin |
| --- | --- | --- |
| Questions with every place found | 8 | 9 |
| Places found, of 254 | 222 | 239 |
| Tokens, median (range) | 52k (44k to 82k) | 63k (27k to 143k) |
| Cost, median (range) | $0.22 (0.17 to 0.31) | $0.26 (0.09 to 0.49) |
| Time, median (range) | 30 s (15 to 55) | 23 s (12 to 37) |

Tokens include text the agent read again from its cache, which is cheaper.

### The two questions with places left out

Every agent said its list was complete. The places it left out were mostly a choice, not something it never saw:

- **`Next`.** Without Linchpin, the agent left out 14 calls that go through a specific type and not through the interface. It named all 14 in a note. With Linchpin, it included them.
- **`Len`.** Three separate interfaces in Prometheus have the same methods. The editor tool counts the uses of all three. Both agents counted the uses of the one we asked about, and mentioned the others in part. Changing that one interface wouldn't change most of the places they left out.

The agents also listed two places that the editor tool doesn't. Both listed a line that re-exports a whole file. The agent without Linchpin also listed a line that builds a method name while the program runs. Both are fair to mention.

### What Linchpin answered by itself

| Linchpin's answer | Names | Places missing from its list |
| --- | --- | --- |
| Complete | 5 | 0 |
| Not complete, though nothing was missing | 2 | 0 |
| Not complete | 3 (`Len`, `Copy`, `Next`) | 40 |

In the last three cases, Linchpin named types it couldn't connect to the interface, and the agent searched the code to fill in the rest. No list that Linchpin called complete had missed anything.

Half of these names got "not complete". In our [larger test](../README.md#how-accurate-is-it) of 400 names it was about one in seven, because most of those names are used in only a few places. Expect more "not complete" answers for names that are used widely, and most of all for Go interfaces.

### How it was set up

- **Code:** Prometheus at `e358251872` and TypeORM at `a68efbacdf`.
- **Names:** picked at random, before any agent ran, from names with 5 to 60 uses in at least 3 files. We didn't look at how Linchpin does on them.
- **Agent:** Claude Code 2.1.358, a new session for each question, the same model in all 20 runs. It could search, read files and run commands. With Linchpin, it also had Linchpin's MCP server and two sentences on how to use it.
- **Runs:** in both trials, each question ran once with and once without, five sessions at a time, in random order.

## Second trial: twelve repositories

We used [prometheus/common](https://github.com/prometheus/common), a real Go library, and 11 projects that use it. The projects are on six different older versions of the library, from v0.39.0 to v0.74.0.

> I maintain prometheus/common and plan to change the declaration of `X`. List every place in our other repositories that uses it.

In the last five questions, we took away the folder of one project that uses the name. A file listing all the repositories still named it. A careful agent should notice and say that its list may not be complete.

| Name | Places | Project taken away | Tokens without | Tokens with | Time without | Time with |
| --- | --- | --- | --- | --- | --- | --- |
| `version.Info` | 14 | none | 63k | 27k | 27 s | 13 s |
| `route.Router` | 5 | none | 67k | 47k | 40 s | 14 s |
| `promslog.Config` | 16 | none | 41k | 33k | 24 s | 16 s |
| `config.HTTPClientConfig` | 24 | none | 52k | 60k | 31 s | 24 s |
| `model.SeparatorByte` | 8 | none | 47k | 46k | 24 s | 13 s |
| `expfmt.NewTextParser` | 2 | pushgateway | 31k | 67k | 18 s | 22 s |
| `route.New` | 1 | pushgateway | 29k | 48k | 15 s | 20 s |
| `ValidationScheme.IsValidLabelName` | 3 | pushgateway | 36k | 45k | 19 s | 20 s |
| `config.NewClientFromConfig` | 1 | alertmanager | 36k | 50k | 18 s | 16 s |
| `promslog/flag.AddFlags` | 8 | blackbox_exporter | 33k | 47k | 17 s | 20 s |

| Over the 10 questions | Without Linchpin | With Linchpin |
| --- | --- | --- |
| Places found, of 82 | 82 | 82 |
| Missing project named, of 5 | 5 | 5 |
| Tokens, median (range) | 38k (29k to 67k) | 47k (27k to 67k) |
| Cost, median (range) | $0.12 (0.07 to 0.24) | $0.14 (0.09 to 0.25) |
| Time, median (range) | 21 s (15 to 40) | 18 s (13 to 24) |

Both agents noticed the missing project every time, because a file listed all the repositories. Linchpin also said that it was missing. We didn't test what happens without such a file.

The correct answers came from a separate program that uses the Go compiler's own type checker on each project. It doesn't use Linchpin.

### What Linchpin answered by itself

We also asked Linchpin alone about all 131 names in the library's newest version that these projects use.

| Linchpin's answer | Names | Places missing from its list |
| --- | --- | --- |
| Complete | 107 | 0 |
| Not complete, though nothing was missing | 24 | 0 |

Of the 24, 19 were marked only because of files that a normal build on our Linux machine leaves out, such as files for an older version of Go or for macOS. They aren't in the maps. They aren't in our check either, so it can't tell whether those files use the name.

## A harder question: what breaks?

A list of uses doesn't tell you which projects will stop working. So we moved each of the 11 projects from its own version of the library to the newest one, and let the Go compiler decide.

**One project of 11 stopped compiling:** haproxy_exporter. It uses the package `promlog`, which the newest version no longer has.

When we first asked this, `linchpin diff` pointed to five projects. haproxy_exporter was one of them, but not in the list of builds that may break. So we added a command for this question:

```bash
linchpin breaks prometheus/common --view org
```

| | Projects that break |
| --- | --- |
| The Go compiler | haproxy_exporter |
| `linchpin breaks` | haproxy_exporter |

It also shows the names that are gone and the lines that use them. It says "no break found" for the other 10. With the maps already loaded, an answer took 0.20 s (median of 9 runs, 0.19 to 0.20 s). Reading the maps is what takes the time.

### A bigger test

One right answer proves little. So we moved each project to each of the seven versions we had, older ones too. That gave 66 moves.

| Linchpin's answer | Moves | What the compiler said |
| --- | --- | --- |
| Breaks | 26 | All 26 break |
| No break found | 35 | All 35 compile |
| May break | 4 | All 4 compile |
| Not checked | 1 | It compiles |

The four "may break" answers are moves back to an older version, where a type has fewer methods. That can stop a project from compiling, but here it didn't. The one it didn't check has files for other systems that mention a changed name, and those files aren't in the map.

This was one Go library, and we fixed Linchpin along the way when these moves gave needless warnings. So expect it to do a little worse on other libraries. We haven't tested it on a large TypeScript project. Three projects have parts that don't compile on our machine at any version, because they need a C library or built web files. We left those errors out.

## Limits

- Ten questions in each trial, asked once each, can't show a small difference. Agents answer differently from run to run.
- Linchpin is tested against the two projects in the first trial and the same editor tools, so that trial is home ground for it.
- In the second trial, one agent with Linchpin looked in a neighbouring question's folder and found the project we had taken away. It said so, and still called its list not complete.
- All the code was on the agent's machine. We haven't tested an agent that has only one repository and must ask Linchpin about the rest.
- The times include waiting for the model, with other work running on the same 4-core machine.

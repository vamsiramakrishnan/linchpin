# Does Linchpin help a coding agent?

We have tested this on two jobs, with real open source code and the compiler or the language's own editor tool deciding who was right.

**Agents gave the same right answers with and without Linchpin.** Today's agents are good at finding their way through code they can copy and search. What changed was the time it took and what had to be on the machine.

| Job | Right without Linchpin | Right with Linchpin | What else differed |
| --- | --- | --- | --- |
| [Change a shared library without breaking other repositories](#changing-a-shared-library), 18 tasks | 18 when compiling everything, 18 when only searching | 18 | With Linchpin, 3 to 5 times faster than compiling everything. Not faster than searching, and it cost more on the harder tasks. |
| [Answer for eleven repositories that aren't on the machine](#third-trial-the-other-repositories-are-elsewhere), 11 questions | 11 when it could copy them, 1 when it couldn't | 11 | Faster than compiling, and about twice the cost |
| Find every use of a name, one repository, 10 questions | 8 | 9 | No clear difference |
| Find every use of a name, twelve repositories, 10 questions | 10 | 10 | No clear difference |

## Changing a shared library

This is the job that `linchpin breaks` is for. We ran it on 30 December 2026 with Linchpin 0.8.0.

### The tasks

The libraries are `prometheus/common` and `prometheus/client_golang`. Eleven public Prometheus repositories use the first, and ten use the second.

- **Who breaks? 12 tasks.** The library has one edit that isn't committed. Which repositories stop compiling because of it?
- **Clean up, 6 tasks.** Here are 5 to 9 exported functions. Delete each one that no other repository needs, and keep the rest.

Each task was done three ways, in a new session each time:

- **With Linchpin:** the agent had the library, Go and Linchpin. The other repositories weren't on its machine.
- **Compiling:** the agent could copy every repository, search it and compile it.
- **Searching:** the agent could copy and search every repository, but Go wasn't there.

### Results

All 54 sessions were right. No agent missed a repository, named a wrong one, deleted a function that was needed or kept one that wasn't.

Median (range) for each session:

| Who breaks? 12 tasks | With Linchpin | Compiling | Searching |
| --- | --- | --- | --- |
| Exactly right | 12 | 12 | 12 |
| Time | 21 s (16 to 67) | 113 s (52 to 236) | 22 s (18 to 40) |
| Cost | $0.20 (0.07 to 1.02) | $0.21 (0.17 to 0.39) | $0.15 (0.07 to 0.42) |
| Tokens | 64k (43k to 306k) | 78k (62k to 163k) | 60k (31k to 169k) |

| Clean up, 6 tasks | With Linchpin | Compiling | Searching |
| --- | --- | --- | --- |
| Exactly right | 6 | 6 | 6 |
| Agent said it was sure | 6 | 4 | 4 |
| Time | 177 s (82 to 358) | 531 s (318 to 922) | 99 s (73 to 123) |
| Cost | $1.29 (0.64 to 2.63) | $0.90 (0.48 to 0.97) | $0.82 (0.68 to 1.24) |
| Tokens | 783k (391k to 2,564k) | 490k (179k to 594k) | 377k (308k to 636k) |

- **Compared with compiling,** Linchpin was faster in all 18 tasks. It cost less in 7 of the 12 first tasks and in none of the 6 clean-ups.
- **Compared with searching,** Linchpin was faster in 6 of 18 tasks and cheaper in 7 of 18.

### Where the extra cost came from

Agents rarely stopped at the answer from `breaks`. They went on to search the code through Linchpin to check it. The two sessions with the most searching, 28 and 30 searches after `breaks`, were ones where `breaks` had said that a repository *may* break.

`breaks` settled every repository in 10 of the 12 single edits, but in only 2 of the 6 clean-ups, where several functions go at once. So the most useful next step for agents is fewer unsure answers when several things change together.

### What this doesn't show

- **These tasks were too easy to tell the ways apart on being right.** When everybody gets everything right, the test can't show who would do better on harder ones.
- **Copying was free.** The repositories were small, only 11, and copied from the same machine in seconds. We haven't tested an organization with hundreds of repositories, or one where the agent may not copy them.
- **Loading isn't counted.** Linchpin had all the repositories loaded before the sessions began. The compiling agents had a warm build cache.
- Each task ran once each way, with one model. Two sessions ran at a time on a 4-core machine, so times include some waiting.

### How it was checked

We drew the functions and edits at random and left out every name used in [our test of `breaks` itself](breaks-trial.md). The rules, tasks and right answers were fixed before the first session, and none was run twice.

The right answers come from Go's type checker, run on every repository with its tests, before and after the change. For the clean-ups, it checked the library that each agent left behind. To make sure that this check notices a break, we then hid a needed function in 15 of those results: it caught all 15.

Before any session ran, we took out of the clean-ups the functions with no clear right answer: methods that read or write JSON, YAML or text, whose loss a compiler doesn't notice, and two methods whose calls would quietly go to another method of the same name. Few needed functions of `client_golang` were left to draw, so its clean-ups hold fewer of them, and one holds none.

The next sections describe our earlier trials, on finding where a name is used. An agent did 20 questions, each once with Linchpin and once without, on 28 December 2026.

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

| | Projects it pointed to | Was haproxy_exporter one of them? |
| --- | --- | --- |
| The Go compiler | 1 | yes |
| Original `linchpin diff` | 5 | yes, but not in its list of builds that may break |
| Names a project uses that are gone from the new version, from the same maps | 2 | yes |

A scan for removed names also pointed to alertmanager. Its code still compiles because the old name survives as a Go alias. The original diff listed projects that used changed code and marked the results incomplete. [The updated diff](reference.md#which-consumers-might-stop-compiling) compares each consumer's own pin with the proposed version and follows aliases.

This was one library and one move for each project, so it shows a gap in Linchpin and not how often it happens. We couldn't fully compile one part of snmp_exporter, because it needs a C library that our machine didn't have.

## Third trial: the other repositories are elsewhere

Here the agent had only `prometheus/common` on its machine, and eleven other repositories use it. We ran it with Linchpin 0.7.0 on two kinds of question: list every use of a name (5), and say which projects stop compiling if they move to a given version of the library (6).

| Median (range) | With Linchpin | Could copy and compile the others | Couldn't reach the others |
| --- | --- | --- | --- |
| Uses of a name: exactly right | 5 of 5 | 5 of 5 | 1 of 5 |
| Agent said its answer was complete | 0 | 5 | 0 |
| Time | 29 s (27 to 41) | 24 s (14 to 77) | 144 s (28 to 620) |
| Cost | $0.48 (0.34 to 0.52) | $0.21 (0.09 to 0.29) | $0.35 (0.10 to 0.65) |
| What stops compiling: exactly right | 6 of 6 | 6 of 6 | 0 of 6 |
| Agent said its answer was complete | 2 | 6 | 0 |
| Time | 64 s (33 to 100) | 259 s (187 to 431) | 128 s (72 to 157) |
| Cost | $0.91 (0.40 to 1.82) | $0.43 (0.29 to 0.53) | $0.77 (0.25 to 0.97) |

An agent needs some way to see the other repositories. Linchpin gave it one, and so did copying them, for less money. With Linchpin the agents were right but seldom said so with confidence.

We had planned 17 questions. After the first session cost more than expected, we cut them to 11 before running any other.

## Limits of the earlier trials

- Ten questions in each trial, asked once each, can't show a small difference. Agents answer differently from run to run.
- Linchpin is tested against the two projects in the first trial and the same editor tools, so that trial is home ground for it.
- In the second trial, one agent with Linchpin looked in a neighbouring question's folder and found the project we had taken away. It said so, and still called its list not complete.
- All the code was on the agent's machine. In [the later trial](#changing-a-shared-library), it wasn't.
- The times include waiting for the model, with other work running on the same 4-core machine.

# Does Linchpin help a coding agent?

We asked the same agent the same 10 questions with and without Linchpin, on 28 December 2026.

**In this trial, Linchpin made no clear difference.** The agent found every place in 8 of 10 questions without it and 9 of 10 with it. One question is too small a gap to mean anything. With Linchpin the agent read somewhat more text and finished a little sooner.

This trial didn't cover the job Linchpin is made for. Each question was about one repository, and the agent had all of its code to search and compile. We haven't yet tested questions that span several repositories, where the agent may not have the code or may not know that it exists.

## The question

> I plan to change the declaration of `X` at file:line:column. Before I do, list every place in this repository that uses it or implements it.

The agent also had to say whether its list was complete. For Prometheus it was told to leave out test files.

## Results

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

## The two questions with places left out

Every agent said its list was complete. The places it left out were mostly a choice, not something it never saw:

- **`Next`.** Without Linchpin, the agent left out 14 calls that go through a specific type and not through the interface. It named all 14 in a note. With Linchpin, it included them.
- **`Len`.** Three separate interfaces in Prometheus have the same methods. The editor tool counts the uses of all three. Both agents counted the uses of the one we asked about, and mentioned the others in part. Changing that one interface wouldn't change most of the places they left out.

The agents also listed two places that the editor tool doesn't. Both listed a line that re-exports a whole file. The agent without Linchpin also listed a line that builds a method name while the program runs. Both are fair to mention.

## What Linchpin answered by itself

| Linchpin's answer | Names | Places missing from its list |
| --- | --- | --- |
| Complete | 5 | 0 |
| Not complete, though nothing was missing | 2 | 0 |
| Not complete | 3 (`Len`, `Copy`, `Next`) | 40 |

In the last three cases, Linchpin named types it couldn't connect to the interface, and the agent searched the code to fill in the rest. No list that Linchpin called complete had missed anything.

Half of these names got "not complete". In our [larger test](../README.md#how-accurate-is-it) of 400 names it was about one in seven, because most of those names are used in only a few places. Expect more "not complete" answers for names that are used widely, and most of all for Go interfaces.

## How it was set up

- **Code:** Prometheus at `e358251872` and TypeORM at `a68efbacdf`.
- **Names:** picked at random, before any agent ran, from names with 5 to 60 uses in at least 3 files. We didn't look at how Linchpin does on them.
- **Agent:** Claude Code 2.1.358, a new session for each question, the same model in all 20 runs. It could search, read files and run commands. With Linchpin, it also had Linchpin's MCP server and two sentences on how to use it.
- **Runs:** each question ran once with and once without, five sessions at a time, in random order.

## Limits

- Ten questions, asked once each, can't show a small difference. Agents answer differently from run to run.
- Linchpin is tested against the same two projects and the same editor tools, so this is home ground for it.
- The times include waiting for the model, with other work running on the same 4-core machine.

# How `breaks` compares with the Go compiler

`linchpin breaks` says which repositories stop compiling because of an edit. The Go compiler can say so for certain, if you have every repository checked out and build them all. We checked how often the two agree.

Since then `breaks` has learned to compile the projects it isn't sure about. The first part below is about names and signatures alone, which is what `--no-compile` gives you. [The second](#with-the-compiler) is about both together.

Both parts count only errors in a project's own code. A project can also stop compiling because of a library it uses, and until 0.9.0 `breaks` missed that. [The third part](#through-other-libraries) shows how often it happened and what changed.

## What we did

- **Libraries:** `prometheus/common` at v0.75.0 and `prometheus/client_golang` at v1.25.0.
- **Projects:** the public Prometheus repositories that use them, loaded with `linchpin load`: 11 for the first library, 10 for the second.
- **Edits:** 40 for each library, one at a time, none of them committed. We drew 32 exported names that at least one project uses and 8 that none uses, and an edit that fits each: rename it, add an argument, add an optional argument, add a second result, add a field, add a method to an interface, or change only the inside of a function.
- **Truth:** the errors that Go's type checker finds in each project, tests included, with the edited library, minus those it finds with the unedited one.

The draw was random. The rules were written down first, and the program didn't change until the last answer was in. An edit was replaced by the next name if the library itself no longer compiled. That happened 2 times for the first library and 8 times for the second.

## What we found

Each edit gives one answer per project, 840 in all.

| Library | Go's type checker | `breaks` | `may_break` | `not_checked` | No new break |
| --- | --- | --- | --- | --- | --- |
| `common` | 33 stop compiling | 32 | 1 | 0 | 0 |
| | 407 still compile | 0 | 15 | 3 | 389 |
| `client_golang` | 59 stop compiling | 58 | 1 | 0 | 0 |
| | 341 still compile | 0 | 8 | 2 | 331 |

- No break in a project's own code was missed, and nothing in `breaks` was wrong.
- 90 of the 92 projects that stop compiling were named for certain. The other two are in `may_break`.
- 28 of the 748 that still compile, about 1 in 27, got an answer that you would have to check yourself.
- For 68 of the 80 edits, there was nothing left to check in any project.
- "No new break" includes projects in `already_breaks`. Each of those really doesn't compile with the library as it is now.

Of the 30 answers that are still unsure, 18 are about a changed method and 7 about a method added to an interface. In both cases someone may need the type to fit an interface, and Linchpin doesn't work out where.

## With the compiler

For the fourth round we took edits that names and signatures can't settle. From the names that a project uses and no earlier round had drawn, we took every method, with two different edits, and every interface, with one. Another 12 names per library were drawn from the rest. Libraries, projects and rules are the same as above. That gave 34 edits to `common` and 19 to `client_golang`, and 564 answers. 20 edits were left out or replaced because the library itself no longer compiled.

| Go's type checker | | `breaks` | `may_break` | `not_checked` | No new break |
| --- | --- | --- | --- | --- | --- |
| 57 stop compiling | `--no-compile` | 53 | 4 | 0 | 0 |
| | with the compiler | 57 | 0 | 0 | 0 |
| 507 still compile | `--no-compile` | 0 | 44 | 11 | 452 |
| | with the compiler | 0 | 0 | 16 | 491 |

- No break in a project's own code was missed, and nothing in `breaks` was wrong.
- Of the 48 doubts, the compiler found 4 to be real breaks and cleared 39. The other 5 compile here, but have files for other computers that may use the changed name, so they are `not_checked`.
- All 16 answers that are still unsure have that cause.
- For 46 of the 53 edits there was nothing left to check in any project, up from 28.

These edits were chosen to be hard, so they say nothing about how often everyday edits leave a doubt. In the third round, 12 of 80 did.

## Through other libraries

For this part we took 57 public Go projects that use `prometheus/client_golang`, from many different owners, and made 4 edits to it: rename `NewCounterVec`, add an argument to `NewDesc`, rename the field `HistogramOpts.Buckets`, and add an optional argument to `NewRegistry`. This time an error in any library that the project uses counts too. For 12 of the 228 answers, the project or the edit couldn't be compiled here, so they are left out. An error about a missing C header doesn't count, because the edit has nothing to do with it.

All answers are with `--no-compile`, before and after the fix:

| Go's type checker | | `breaks` | `may_break` | `not_checked` | No new break |
| --- | --- | --- | --- | --- | --- |
| 77 stop compiling in their own code | 0.9.0 | 76 | 1 | 0 | 0 |
| | now | 76 | 1 | 0 | 0 |
| 37 stop compiling only because of a library in between | 0.9.0 | 0 | 0 | 6 | 31 |
| | now | 25 | 12 | 0 | 0 |
| 102 still compile | 0.9.0 | 0 | 0 | 20 | 82 |
| | now | 0 | 9 | 19 | 74 |

- 0.9.0 missed 31 breaks. 30 of those projects were in `no_break_found`, and one in `may_already_break`, which says that the edit adds nothing. Now none are missed, and nothing in `breaks` is wrong.
- The 12 in `may_break` are all from the renamed field. The name `Buckets` in a library could belong to another type, so only a compile can tell.
- The 9 new doubts about projects that still compile come from one file in `controller-runtime` that uses newer Go than Linchpin can read. It counts every name in such a file.
- With the compiler, no doubt was left. We ran the two edits that leave doubts again without `--no-compile`. Of the 22 projects in `may_break`, 13 moved to `breaks` and really stop compiling. 8 were cleared, and one is `not_checked` because it has files for other computers. Each run took about 17 minutes, because we had emptied Go's cache and the computer was busy with other work.
- We found the problem with these 4 edits and used them again to check the fix, so they don't show how it does on others.

Reading the libraries makes `load` slower. For 7 of these repositories, with their maps already made, it took 24.0 s (22.9 to 25.4 s), against 21.5 s (20.0 to 23.3 s) without. `breaks` took 2.9 s (2.8 to 3.2 s) for the first edit, the same as before. That is five runs each on a computer with 4 cores, after one run that doesn't count. Go's own work takes most of the time.

## What came before

The table under "What we found" is from the third round. The first two are why the numbers are what they are.

1. **32 edits to `common`.** 14 of 25 real breaks were certain. 40 of the 327 projects that still compiled were unsure. We used these edits to find out why, so they can't show whether the fixes work on other edits.
2. **40 new edits to each library.** 92 of 110 real breaks were certain, up from 39 without the fixes. 26 of 730 projects that still compiled were unsure, down from 51. This round also showed a wrong claim: a project that compiles was listed in `already_breaks`, because Linchpin took `interface{}` and `any` for two types. That is fixed.
3. **The round above,** on names that no earlier round had drawn. Without the fixes, the same 80 edits give 52 of 92 certain and 56 of 748 unsure.

No round had a missed break in a project's own code, or a wrong entry in `breaks`.

Two things went wrong on the way. In the second round, the tool that renames things changed a file that all projects share, so we threw away the answers for `client_golang` and ran the same edits again. That time we also loaded the older releases that some projects use, as `linchpin load` does. Our test copies had been missing them. In the third, the disk was nearly full after 37 of the 40 edits to `client_golang`. We ran the last 3, already drawn, after making room.

## What this doesn't show

- These are two Go libraries with 11 and 10 users that all belong to Prometheus. Other code can give other numbers.
- Answers come in groups: one edit to a name that everybody uses gives ten answers at once. 840 answers from 80 edits say less than 840 separate edits would.
- 44 of the 80 edits are renames, partly because no other edit fits a field or a constant.
- It says nothing about changes in what a function does, which `breaks` can't see.

## How long it takes

Five runs on a computer with 4 cores, each with a different edit, after one run that fills Go's cache:

| Edited repository | Go files | Median | Range | First run |
| --- | --- | --- | --- | --- |
| `prometheus/common` | 79 | 1.6 s | 1.6 to 1.7 s | 3.8 s |
| `prometheus/prometheus` | 790 | 31.5 s | 29.9 to 33.1 s | 46.6 s |

Most of the time goes to Go, which compiles the edited code again. If Go has never built the code on this computer, the first run also builds everything it uses, which can take several minutes for a repository as large as Prometheus.

Compiling a project in doubt comes on top. Five more runs with an edit to `common` that leaves a doubt about Alertmanager took 2.7 s (2.6 to 2.7 s), against 1.6 s (1.5 to 1.7 s) with `--no-compile`. The first run took 18.9 s. In the fourth round, 24 edits needed the compiler, for one to five projects each. They took 17.6 s (4.6 to 105.7 s), with two edits running at once and only part of the code built before.

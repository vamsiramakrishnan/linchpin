# How `breaks` compares with the Go compiler

`linchpin breaks` says which repositories stop compiling because of an edit. The Go compiler can say so for certain, if you have every repository checked out and build them all. We checked how often the two agree.

## What we did

- **Library:** `prometheus/common` at v0.75.0.
- **Projects:** 11 public Prometheus repositories that use it, loaded with `linchpin load`.
- **Edits:** 32, one at a time, none of them committed. We drew 24 exported names that at least one project uses and 8 that none uses, and an edit for each: rename it, add an argument, add an optional argument, or change only the inside of the function. The draw was random and the rules were written down before the first run.
- **Truth:** the errors that Go's type checker finds in each project, tests included, with the edited library, minus those it finds with the unedited one.

An edit was replaced by the next name if the library itself no longer compiled. That happened 3 times. The draw could also have added a struct field, an interface method or a second result, but none of those came up in an edit that compiled.

## What we found

Each edit gives one answer per project, 352 in all.

| Go's type checker | `breaks` | `may_break` | `not_checked` | No new break |
| --- | --- | --- | --- | --- |
| 25 stop compiling | 14 | 11 | 0 | 0 |
| 327 still compile | 0 | 16 | 24 | 287 |

- No break was missed, and nothing in `breaks` was wrong.
- All 11 real breaks that were only `may_break` were fields or methods. Linchpin doesn't yet say for certain that one of those is gone.
- 40 of the 327 projects that still compile, about 1 in 8, got an answer that you would have to check yourself. Most come from an added optional argument, or from files that aren't in the map and use the same word. A file isn't in the map if it is for another system, or didn't compile when the map was made.

This is one library with 11 users, and one draw of edits. Other code can give other numbers. It says nothing about changes in what a function does, which `breaks` can't see.

## How long it takes

Five runs on a computer with 4 cores, each with a different edit, after one run that fills Go's cache:

| Edited repository | Go files | Median | Range | First run |
| --- | --- | --- | --- | --- |
| `prometheus/common` | 79 | 1.6 s | 1.5 to 1.6 s | 3.4 s |
| `prometheus/prometheus` | 790 | 29.9 s | 29.7 to 30.3 s | 46.9 s |

Most of the time goes to Go, which compiles the edited code again. For Prometheus, about 10 seconds are Linchpin's own work on the new map. If Go has never built the code on this computer, the first run also builds everything it uses: that took 4 minutes for Prometheus.

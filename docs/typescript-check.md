# How answers across TypeScript repositories compare with TypeScript itself

A TypeScript repository usually uses the compiled files of another's package, so its map names `dist/index.d.ts` where the package's own map names `src/index.ts`. `linchpin load` leads the first to the second. We checked how often that gives the right answer.

## What we did

- **Repositories:** 13 TanStack packages that use each other, among them `query-core`, `react-query`, `router-core`, `react-router`, `store` and `form-core`. We made a Git repository from the source in each published package, with its version as a tag, and loaded all of them with one command. Nothing else was prepared. `rxjs` and `zod` were loaded with them.
- **Questions:** who uses this name? We drew up to 60 names at random from each of the 9 packages that others use, and left out names that no other repository contains. That gave 481 questions.
- **Truth:** what TypeScript's language service finds, which is what editors use. For this, we put all 13 in one project where they import each other's source directly.

Only uses in other repositories are counted here.

## What we found

| | Before | Now |
| --- | --- | --- |
| Uses in other repositories that were found | 0 of 319 | 287 of 319 |
| Answers marked not complete | 138 of 481 | 80 of 481 |

"Before" is `load` with a map for each repository and no link between them.

Of the 32 that weren't found, 25 are in answers that are marked not complete, and 3 aren't uses: TypeScript also lists code that only has a matching shape. The other 4 are in 3 answers that were called complete, and shouldn't have been:

- One name was used as text, as in `Store['setState']`, in two places.
- Two are properties that a class provides with a getter or in its constructor's parameters. They were used through the interface of that class.

`scip-typescript` leaves both out of its maps.

In 3 answers Linchpin listed places that TypeScript didn't. Each of them does have the name.

Most answers that are still marked not complete are about types without a name of their own, such as `options: { mode: string }`, or about a property that an object may set. That isn't new, and has nothing to do with links between repositories.

## An older release

We also loaded `query-core` at 5.109.0 with `react-query` at 5.90.2, which uses `query-core` 5.90.2. `load` found that release and loaded it too. All 4 places where `react-query` uses `shouldThrowError` were found, and the answer was complete.

## What this doesn't show

- These packages share authors and tools. Others may bundle or rename their code in ways that we haven't seen. A name that can't be led to one place in the source stays marked not complete.
- The repositories hold the source that was published, without most tests. They aren't the authors' own repositories, where several packages live together.
- It is one draw of names, not several.

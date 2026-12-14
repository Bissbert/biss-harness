---
name: typescript-project
description: TypeScript/JavaScript work: npm/pnpm, tsc type errors, vitest/jest tests, eslint or biome lint.
---
# TypeScript project

## When
- package.json or tsconfig.json present; *.ts / *.tsx files; type errors from tsc.

## Method
1. Package manager from the lock file: pnpm-lock.yaml -> pnpm, yarn.lock -> yarn, bun.lockb -> bun,
   else npm. Read package.json `scripts` and use them (`npm run test`, `pnpm lint`).
2. If node_modules is missing, say so; installing needs approval and network. Check tools with
   `which tsc` and `ls node_modules/.bin`.
3. Types: `npx tsc --noEmit` (or the `typecheck` script). Read errors as `file(line,col): TSxxxx`.
   Fix the first error first; later ones often follow from it.
4. Tests: vitest `npx vitest run` (not watch mode), jest `npx jest`. One file: append its path.
5. Lint: eslint `npx eslint .`, biome `npx biome check .`; use the project script if present.
6. Re-run types, tests and lint after each fix.

## Type errors
- TS2322 type X not assignable to Y: fix the value or the declared type at its source.
- TS2345 argument type: check the function signature, convert at the call site.
- TS2339 property does not exist: wrong type, missing field in interface, or needs narrowing.
- TS2531/TS18047 possibly null: narrow with `if (x)`, `??`, or optional chaining `?.`.
- TS7006 implicit any: add a parameter type.
- Number from string: `Number(s)` or `parseInt(s, 10)`; string from number: `String(n)`.

## Cheat-sheet
- `npx tsc --noEmit -p tsconfig.json`  type-check only
- `npx tsc --noEmit --pretty false | head -40`  compact error list
- `node -e "console.log(require('./package.json').scripts)"`  list scripts
- `npx vitest run src/a.test.ts`  one test file

## Don't
| Don't | Instead |
|---|---|
| Cast with `as any` or add `// @ts-ignore` | Fix the type at its source or narrow it |
| Run watch mode (`vitest`, `jest --watch`) | `vitest run`, or bash(background=true) and job |
| `npm install` a package unasked | Ask first; say which and why |
| Loosen tsconfig (`strict: false`) | Fix the code |
| Mix package managers | Use the one matching the lock file |

## Done when
- [ ] `tsc --noEmit` reports 0 errors
- [ ] tests and lint pass (or are unchanged from the baseline)
- [ ] no casts to any or ignore comments added

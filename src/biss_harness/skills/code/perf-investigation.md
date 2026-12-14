---
name: perf-investigation
description: Something is slow or uses too much memory: measure first, profile, fix the hot spot, measure again.
---
# Performance investigation

## When
- "This is slow", timeouts, high CPU or memory, "make it faster".

## Method
1. Define the measurement: which command or function, which input, current time or memory.
   Make it repeatable and save it with notes.
2. Measure the baseline 3 times: `bash(command="/usr/bin/time -l python3 app.py big.txt")`
   (macOS: real time and "maximum resident set size").
3. Profile to find where time goes, do not guess:
   `bash(command="python3 -m cProfile -s cumtime app.py big.txt 2>&1 | head -40")`.
   For long runs use bash(background=true) and job(action="output").
4. Pick the single biggest hot spot. Typical causes: nested loops over data (O(n^2)), list
   membership tests (`x in list`) in loops, repeated I/O or regex compile inside loops,
   string concatenation in loops, N+1 queries, loading whole files when streaming works.
5. Fix that one thing (set/dict lookups, caching, batching, streaming). Keep output identical.
6. Verify correctness: tests pass, and output is identical to before (`diff old.txt new.txt`).
7. Measure again with the same command. Report before/after numbers. Stop when the target is
   met; otherwise go to step 3.

## Cheat-sheet
- `python3 -m timeit -s "import m" "m.f(data)"`  micro-benchmark
- `python3 -X importtime -c "import pkg" 2>&1 | sort -t'|' -k2 -n | tail`  slow imports
- `python3 -m tracemalloc` or `tracemalloc.start(); ... take_snapshot().statistics("lineno")[:10]`
- `node --cpu-prof app.js`  JS profile; `hyperfine 'cmd'` if installed
- `functools.lru_cache`, `collections.Counter`, `set()` for membership, generators for streams

## Don't
| Don't | Instead |
|---|---|
| Optimise without a baseline number | Measure first, same input every time |
| Micro-optimise code that is not in the profile | Fix the top entry of the profile |
| Change several things at once | One change, measure, keep or revert |
| Trade correctness for speed silently | Prove output unchanged with tests and diff |

## Done when
- [ ] before and after numbers from the same command are reported
- [ ] the profile showed the fixed spot was the hot one
- [ ] tests pass and output is unchanged

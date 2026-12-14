---
name: write-tests
description: Add or extend tests (pytest, vitest/jest): find the conventions, cover behaviour and edge cases, run them.
---
# Write tests

## When
- Asked to add tests, raise coverage, or add a regression test after a fix.
- A new function has no test.

## Method
1. Find the conventions: `list_files(glob="**/test_*.py")` or `glob="**/*.test.ts"`, read one
   existing test file fully. Copy its imports, fixtures, naming and layout.
2. Find the test command: `run_checks(which="list")`. If none, Python: `pytest -q`; JS: the
   `test` script in package.json.
3. Read the code under test. List the behaviours: normal case, boundaries (0, 1, empty, max),
   invalid input (expected exception), and one case per branch.
4. Write tests that check behaviour through the public API, one behaviour per test, with
   names that say it: `test_parse_returns_empty_list_for_blank_input`.
5. Run only the new tests first: `run_checks(which="test", args="tests/test_new.py")`.
6. Check the test can fail: break the code briefly (or assert a wrong value) and see it fail,
   then restore. A test that cannot fail proves nothing.
7. Run the whole suite: `run_checks(which="test")`.

## Patterns
- pytest: `@pytest.mark.parametrize("inp,out", [(...), (...)])` for tables of cases
- pytest: `with pytest.raises(ValueError, match="empty"):` for errors
- pytest: `tmp_path` fixture for files, `monkeypatch.setenv` for env vars, `capsys` for output
- vitest/jest: `describe` / `it` / `expect(x).toEqual(y)`, `expect(() => f()).toThrow()`
- Put new test files where the others are (`tests/` or next to the source).

## Don't
| Don't | Instead |
|---|---|
| Test private helpers or implementation details | Test through the public function or CLI |
| Mock the thing under test | Mock only slow or external edges (network, clock) |
| Write one giant test | One behaviour per test, parametrize the cases |
| Change the code to make a test pass without saying so | Report when a test exposed a real bug |
| Add a test framework the project does not use | Use the existing one |

## Done when
- [ ] new tests follow the existing style and location
- [ ] each new test was seen failing once and passing now
- [ ] the full suite passes

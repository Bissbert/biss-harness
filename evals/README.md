# Evals

Task suites for the harnesses (`bcode`, `bctf`, `bsoc`, `bforge`) and a runner that executes and grades
them. The runner (`run.py`) is standard-library Python and runs on the host; everything a task
executes (setup script, the harness itself, checks, solutions) runs inside a docker container.
Harnesses are never started on the host.

```mermaid
flowchart LR
    T[task file<br/>evals/tasks/b*/id.toml] --> S[setup container<br/>--network none]
    S -->|task dir, git commit| H[harness container<br/>-p --json --mode auto]
    H <-->|internal network only| L[llm:8000 proxy]
    H -->|answer, state, trace| C[check container<br/>--network none]
    C --> R{pass · fail · timeout · error · skip}
    R --> J[results.jsonl<br/>and the table]
```

## Requirements
- The docker image `biss-harness-test` (built from `evals/docker/Dockerfile`), with the harness
  entry points, python3, pytest, ruff and, for the CTF tasks, yara. Tasks whose `requires` commands
  are missing from the image are reported as `skip`.
- The runner mounts the current `src/` over the image's copy (`/app/src`, read-only), so
  framework changes take effect without rebuilding the image.
- Harness containers join the `--internal` docker network `biss-internal`: no internet, no LAN,
  only the model proxy `llm:8000` (a socat container forwarding to the model server on the host). The runner
  creates both via `evals/docker/run-in-docker.sh --net-only`. Default URL `http://llm:8000/v1`.
  Setup, check and solution containers run with `--network none`.
- The API key: `BISS_API_KEY` from the shell, else read from `~/.omlx/settings.json`. It is
  passed to docker by name (`-e BISS_API_KEY`), so the value is never on a command line, in logs
  or in results.

## Usage
```sh
uv run python evals/run.py --list                          # tasks, and which would be skipped
uv run python evals/run.py --self-test                     # no model: check fails before, solution passes
uv run python evals/run.py --harness bcode                 # run one suite (2 tasks at a time)
uv run python evals/run.py --task 'bctf/rsa-*' --parallel 1
uv run python evals/run.py --harness bctf --max-steps 40 --timeout 1200
uv run python evals/run.py --setup-only --task fix-off-by-one   # create the task dir to look at
uv run python evals/run.py --validate evals/tasks/bcode/*.toml  # check task files
```
Run `--self-test` first after changing tasks or the image: it needs no model.

Options: `--image` (default `biss-harness-test`, or `EVAL_IMAGE`), `--base-url` (model URL seen
from inside the container, or `EVAL_BASE_URL`), `--network` (docker network for the harness
containers, or `EVAL_NETWORK`). By default harness containers use docker's bridge network and
reach the model at `host.docker.internal`. For the isolated network of `docker/run-in-docker.sh`
(start that script once so the network and proxy exist):
```sh
uv run python evals/run.py --network biss-internal --base-url http://llm:8000/v1 --harness bctf
```
Every container drops all capabilities, sets no-new-privileges and has pid and memory limits.
Setup, check and solution containers run with `--network none`.

Per task the runner calls:
```
docker run --rm -e BISS_BASE_URL=<url> -e BISS_API_KEY -v <task dir>:/work -w /work \
  -v <task data dir>:/data -e BISS_DATA_DIR=/data biss-harness-test \
  <harness> -C /work -p --json --mode auto --max-steps N '<prompt>'
```
and checks with `docker run --rm -v <task dir>:/work -w /work biss-harness-test sh -c '<check>'`.
A timed-out task's container is killed by name (`biss-eval-<run>-<harness>-<id>`).

## Output
Each run writes to `evals/.runs/<timestamp>/`:
- `<harness>-<id>/work/`  the task directory (the harness's `/work`)
- `<harness>-<id>/data/`  the harness session (`sessions/<profile>/<id>/actions.jsonl`)
- `<harness>-<id>/stdout.txt`, `stderr.txt`
- `results.jsonl`  one JSON object per task: status, steps, tokens, seconds, answer, checks, trace path

The table printed at the end lists pass/fail/timeout/error/skip, steps, tokens and seconds, and
for every failed task the path of its `actions.jsonl` trace. Exit code 0 means nothing failed.

## Task format
One file per task: `evals/tasks/<harness>/<id>.toml` (or `.json` with the same keys). The id is
the file name.

```toml
harness = "bcode"                 # command name inside the image
prompt = "Fix the failing test in tests/test_pager.py. Run: pytest -q"
timeout_s = 900                   # default 900
max_steps = 30                    # default 30
mode = "auto"                     # permission mode, default auto
tags = ["python", "debugging"]
requires = ["pytest"]             # commands the image must have, else skip
git = true                        # default true: git init + commit after setup

[setup.files]                     # relative path -> content
"pager.py" = '''...'''

[setup]                           # alternatively or additionally (keys can be combined)
script = '''python3 - <<'PY' ... PY'''   # sh, run in /work inside the container

[check]                           # at least one; all given must pass
shell = '''pytest -q'''  # sh in /work inside the container, must exit 0
regex = '(?i)token.?bucket'        # searched in the answer (re.DOTALL)
flag = "flag{...}"                 # must appear in the answer or the harness state

[solution]                        # optional, used by --self-test only
script = '''python3 fix.py'''      # its stdout is used as the answer
```
Notes
- Use `pytest`, not `python3 -m pytest`: in the image pytest and ruff live in a separate venv
  that is on PATH, while `python3` is the framework's venv.
- Shell snippets run with `set -e` under `sh`. `set -e` ignores commands prefixed with `!`, so
  write negative checks as `if grep -q x f; then exit 1; fi`.
- Setup scripts are passed as an argument, not written to the task dir, so generated
  challenges do not leave their generator (or the flag) behind.
- `{{repo}}` in prompts and scripts becomes `/repo`, a read-only view of this repository with
  only `src/`, `docs/`, `pyproject.toml`, `evals/run.py` and `evals/README.md` (never the task
  files and their solutions). It is only mounted for tasks that use `{{repo}}`.
  `{{workdir}}` becomes `/work`. Scripts also get `EVAL_WORKDIR`, `EVAL_PYTHON` (python3) and,
  with the repo mounted, `EVAL_REPO`.
- Tasks must be solvable offline and without commands the harness refuses in `--mode auto`
  (installs, `rm`, `mv`, network tools, git push or history rewrites).
- Keep the check strict enough that the untouched dir fails it; `--self-test` verifies this.

## Suites
- `bcode` (8): off-by-one with pytest, add function and test, rename across files, TypeScript
  type error (needs tsc), explain a module, bug from a traceback, argparse flag, ruff clean.
- `bctf` (6, offline, generated in setup): base64+rot13, PNG tEXt chunk, zip inside firmware,
  single-byte XOR, RSA with e=3, HTTP basic auth in a pcap.
- `bsoc` (5, offline, generated in setup): SSH brute force in auth.log, password spray in a
  Splunk JSON export (4625/4624, multivalue Account_Name, internal decoys), encoded PowerShell
  download in an Elastic ECS NDJSON export (decode the -enc payload, benign encoded decoy),
  Sigma rule for certutil downloads (checked with held-out positives and negatives), YARA rule
  that separates sample and benign file. Live SIEM access is covered by unit tests against a
  local mock server (`tests/test_soc.py`), not by a real Splunk or Elasticsearch.
- `bforge` (3): scaffold a "notes" profile with one tool, write an eval task file for it,
  DESIGN.md for a log-summariser (checks the harness-design headings).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <img alt="biss-harness: terminal agents for local models" src="docs/assets/banner-light.svg" width="100%">
  </picture>
</p>

<p align="center">
  <img alt="Platform: macOS and Linux" src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux-555">
  <img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-3776ab">
  <img alt="Any OpenAI-compatible server" src="https://img.shields.io/badge/model-any%20OpenAI--compatible%20server-8250df">
  <img alt="Four harnesses" src="https://img.shields.io/badge/harnesses-4-0969da">
</p>

biss-harness is a set of terminal agents, in the style of the big coding CLIs, built for models
that run on your own machine. Point it at any OpenAI-compatible server (oMLX, llama.cpp, vLLM,
LM Studio, Ollama; `http://127.0.0.1:8000/v1` by default) and pick a harness. Each one is a
system prompt, a tool set and a shelf of short playbooks tuned for one kind of work, and all four
share one core: the agent loop, permissions and sandbox, sessions and the terminal app.

| Command  | For | Extra tools |
|----------|-----|-------------|
| `bcode`  | coding in a repository | `repo_map`, `run_checks`, `git` |
| `bctf`   | CTF challenges | `triage`, `decode`, `pcap`, `python`, `flags`, `record`, `report` (writeup) |
| `bsoc`   | SOC, incident response, DFIR, detection | `siem` (Splunk/Elastic, read-only), `logs`, `sigma`, `ioc`, `yara_scan`, `triage`, `pcap`, `python`, `record`, `report` (incident/hunt) |
| `bforge` | designing and building new harnesses | `framework`, `scaffold`, `check_harness`, `run_eval`, `trace` (plus the bcode tools) |

Every harness also has the core tools: `bash`, `job` (background commands), `read_file`,
`write_file`, `edit_file`, `list_files`, `grep`, `notes`, `todo`, `ask_user`, `view_image`,
`web_fetch`, `load_skill` (playbooks) and `subagents` (read-only helpers).

## A session

<p align="center">
  <img alt="A bcode session: asked to fix a failing test, the agent lists the project, asks before running the checks, reads pager.py and its tests, edits the off-by-one in range(), runs the checks and reports that all five tests pass. Done in 19 seconds and five steps." src="docs/assets/session-bcode.svg" width="88%">
</p>

<p align="center"><sub>A real run of <code>bcode</code> on one of the eval tasks, captured from the terminal
(only the model name is replaced).</sub></p>

## How it fits together

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
    <img alt="Four harnesses (bcode, bctf, bsoc, bforge) are profiles on one shared core: agent loop, tools, permissions and sandbox, sessions and the terminal app. The core talks to any OpenAI-compatible model server and keeps its state on your machine." src="docs/assets/architecture-light.svg" width="100%">
  </picture>
</p>

A harness is a profile: its prompt, tools, playbooks and slash commands. Harnesses register
through the `biss_harness.harnesses` entry point, so one from another package shows up in the
`biss` launcher once it is installed. Every tool call passes the same gate before it runs:

```mermaid
flowchart LR
    P([your prompt]) --> M[model]
    M -->|answer| Y([you])
    M -->|tool call| G{permission mode}
    G -->|destructive| X[blocked in every mode]
    G -->|needs a yes| A[/"approve: y · n · a · p · e · or say why not"/]
    G -->|allowed| S[run<br/>sandboxed on macOS]
    A --> S
    S -->|result| M
```

## Install

Needs macOS or Linux. The script installs [uv](https://docs.astral.sh/uv/) if it is missing, which
fetches Python 3.12 if needed.

```sh
curl -fsSL https://raw.githubusercontent.com/Bissbert/biss-harness/HEAD/install.sh | sh
```

This puts `biss`, `bcode`, `bctf`, `bsoc` and `bforge` in `~/.local/bin`, writes a starter
`~/.config/biss-harness/config.toml` if you have none, and checks that the model server answers.
Run it again to update. Options go after `sh -s --`:

```sh
curl -fsSL https://raw.githubusercontent.com/Bissbert/biss-harness/HEAD/install.sh | sh -s -- --completions --helpers
```

| Option          | Does |
|-----------------|------|
| `--ref REF`     | install a branch, tag or commit |
| `--completions` | zsh completion for `biss` and the harnesses, in `~/.zfunc/_biss` |
| `--helpers`     | set up the python libraries bctf and bsoc use (pwntools, z3, python-evtx, …) |
| `--no-config`   | don't write a starter config |
| `--uninstall`   | remove the commands, keep config and sessions |

From a clone, `./install.sh` installs that checkout, and `./install.sh --editable` makes source
edits take effect without reinstalling. For development without installing: `uv sync` and
`uv run bcode`.

The model, URL and effort come from `~/.config/biss-harness/config.toml` or the environment
(`BISS_BASE_URL`, `BISS_MODEL`, `BISS_API_KEY`, ...). Without a `model` setting the harness uses
the first model the server offers. With oMLX the API key is read from `~/.omlx/settings.json` if
it is not set.

bctf and bsoc share a python venv for their helper libraries (`BISS_CTF_VENV`): `bctf --setup`
installs pwntools, pycryptodome, z3, gmpy2, sympy, scapy and friends; `bsoc --setup` adds
python-evtx, pefile and oletools. System tools used when present: tshark, binwalk, yara,
exiftool, checksec, gdb, vol, jq, file, strings, xxd.

### bsoc and your SIEM

bsoc queries Splunk and Elasticsearch read-only. It takes the server and credentials only from
the environment or `~/.config/biss-harness/soc.toml`, never from the model, and never prints them:

```sh
export BISS_SPLUNK_URL=https://splunk.example:8089 BISS_SPLUNK_TOKEN=...    # or _USER/_PASSWORD
export BISS_ELASTIC_URL=https://es.example:9200   BISS_ELASTIC_API_KEY=...  # base64 id:key
export BISS_SPLUNK_VERIFY=/path/ca.pem            # or false for a lab with self-signed certs
```

```toml
# ~/.config/biss-harness/soc.toml (secrets stay in env vars named here)
[splunk]
url = "https://splunk.example:8089"
token_env = "SPLUNK_RO_TOKEN"
[elastic]
url = "https://es.example:9200"
api_key_env = "ES_RO_KEY"
```

Splunk searches go through the export endpoint (`search/v2/jobs/export`, falling back to
`search/jobs/export`); searches with `delete`, `collect`, `outputlookup`, `sendemail`, `script`,
`rest`, `map`, `savedsearch` and similar are refused. That list is best-effort: macros and saved
searches defined on the server are not expanded, so give bsoc a read-only Splunk role. On
Elastic only `_query` (ES|QL), `<index>/_search`, `_cat/indices`, `_resolve/index` and
`<index>/_mapping` are called; use an API key with read privileges only. The SIEM variables
(and any variable named by a `*_env` key) are removed from the environment of every command the
model runs, so `env` or a python script cannot read them. Results are saved as JSONL in the session so `logs` and `sigma test` can work
on them offline; exported files (Splunk JSON/CSV, Elastic `_search` or NDJSON, EVTX) work
without a SIEM.

## Use

```sh
bcode                                  # interactive, in the current directory
bcode -C ~/src/project "fix the failing test"
bctf --flag 'HTB{...}' --scope 10.10.11.5   # flag format and in-scope hosts
bsoc -C ~/cases/inc-042 "triage alert.json, hunt for the source in Splunk"
bforge -C path/to/biss-harness "build a harness for X"
bcode -p --json --mode auto "task"     # non-interactive, prints a JSON result
```

Options: `--effort off|low|high|xhigh`, `--mode ask|auto-edit|auto|yolo`,
`--sandbox off|workdir|no-network`, `--max-steps N`, `--resume [id]`, `-c/--continue`, `--model`, `--base-url`.

In the session `Tab` completes commands, their arguments and `@paths`, `Shift-Tab` cycles the
permission mode, `Esc` stops a turn and you can type ahead while the model works. `/help` lists
the slash commands (`/rewind`, `/undo`, `/resume`, `/fork`, `/export`, `/context`, `/doctor` …).
`@file` attaches a file, `!cmd` runs a shell command and shares its output, `!!cmd` keeps it
local. bctf adds `/scope`, `/flagfmt`, `/findings`, `/flags`, `/setup`; bsoc adds `/scope`,
`/siem`, `/findings`, `/iocs`, `/setup`; bforge adds `/check <harness>`.

`biss` starts any harness (`biss code`, `biss list`), and `biss completions zsh` prints shell
completion for all of them. Settings, key bindings, themes, hooks, your own slash commands and
the full key list: [docs/TERMINAL-APP.md](docs/TERMINAL-APP.md). None of it changes what the
model sees.

### Permission modes

| Mode        | Reads | Writes in the working dir | Shell commands                 | Outside / network / risky |
|-------------|-------|---------------------------|--------------------------------|---------------------------|
| `ask`       | yes   | ask                       | ask (safe read-only ones run)  | ask                       |
| `auto-edit` | yes   | yes                       | ask                            | ask                       |
| `auto`      | yes   | yes                       | yes while the sandbox is on    | ask                       |
| `yolo`      | yes   | yes                       | yes                            | yes (hard blocks remain)  |

On macOS the shell runs under `sandbox-exec`: `workdir` allows writes only in the working dir and
the session folder, `no-network` also cuts the network. Commands that are always destructive
(e.g. wiping disks) are blocked in every mode. In `-p` mode anything that would ask is refused.

Sessions (messages, `actions.jsonl`, outputs, notes, plan) are kept in
`~/.local/share/biss-harness/sessions/<harness>/<id>/`.

## Testing: only in Docker

Harnesses under test never run on the host. `evals/docker/run-in-docker.sh` starts a hardened
container (non-root, no capabilities, resource limits, source mounted read-only) on an internal
network whose only reachable service is the model proxy `llm:8000`:

```sh
evals/docker/run-in-docker.sh -w /path/to/scratch -- bctf          # interactive, isolated
evals/docker/run-in-docker.sh -w dir -- bcode -p --json --mode auto "task"
evals/docker/run-in-docker.sh -n -w dir -- pytest                  # no network at all
python3 evals/run.py --self-test        # grade the eval tasks themselves (no model)
python3 evals/run.py --harness bctf     # run an eval suite against the model
```

```mermaid
flowchart LR
    R[evals/run.py<br/>on the host] -->|--network none| S[setup container<br/>builds the task]
    R -->|isolated network| H[harness container<br/>bcode -p --json]
    H -->|the only route out| L[llm:8000 proxy] --> M[(model server<br/>on the host)]
    R -->|--network none| C[check container<br/>grades the result]
    C --> J[results.jsonl]
```

See [evals/README.md](evals/README.md) for the task format and the suites.

## Building a new harness

A harness is a profile (`src/biss_harness/profiles/<name>.py`: system prompt, tool list,
playbooks, slash commands), its tools (`src/biss_harness/tools/<name>.py`), playbooks
(`src/biss_harness/skills/<name>/*.md`, format in [docs/PLAYBOOK-FORMAT.md](docs/PLAYBOOK-FORMAT.md)),
eval tasks (`evals/tasks/b<name>/`) and a `[project.scripts]` entry. `bforge` does this for you:

```mermaid
flowchart LR
    D[design<br/>DESIGN.md] --> F[scaffold<br/>profile, tools, playbooks]
    F --> C[check_harness<br/>imports, schemas, prompt size]
    C --> E[run_eval<br/>in Docker]
    E --> T[trace<br/>read the failures]
    T -->|fix the prompt, a tool or a playbook| C
```

## Docs

| | |
|---|---|
| [docs/TERMINAL-APP.md](docs/TERMINAL-APP.md) | keys, slash commands, approvals, settings, hooks, themes, the launcher |
| [docs/PLAYBOOK-FORMAT.md](docs/PLAYBOOK-FORMAT.md) | how to write a playbook the model will actually follow |
| [evals/README.md](evals/README.md) | the eval runner, task format and suites |

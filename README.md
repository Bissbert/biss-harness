# biss-harness

Terminal agent harnesses for local models behind any OpenAI-compatible API (oMLX, llama.cpp,
vLLM, LM Studio, Ollama; `http://127.0.0.1:8000/v1` by default). Four harnesses share one core:

| Command  | For                                   | Extra tools                                                        |
|----------|---------------------------------------|--------------------------------------------------------------------|
| `bcode`  | coding in a repository                | `repo_map`, `run_checks`, `git`                                    |
| `bctf`   | CTF challenges                        | `triage`, `decode`, `pcap`, `python`, `flags`, `record`, `report` (writeup) |
| `bsoc`   | SOC, incident response, DFIR, detection | `siem` (Splunk/Elastic, read-only), `logs`, `sigma`, `ioc`, `yara_scan`, `triage`, `pcap`, `python`, `record`, `report` (incident/hunt) |
| `bforge` | designing and building new harnesses  | `framework`, `scaffold`, `check_harness`, `run_eval`, `trace` (plus the bcode tools) |

Every harness also has the core tools: `bash`, `job` (background commands), `read_file`,
`write_file`, `edit_file`, `list_files`, `grep`, `notes`, `todo`, `ask_user`, `view_image`,
`web_fetch`, `load_skill` (playbooks) and `subagents` (read-only helpers).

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

## Testing: only in docker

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

See `evals/README.md` for the task format.

## Building a new harness

A harness is a profile (`src/biss_harness/profiles/<name>.py`: system prompt, tool list,
playbooks, slash commands), its tools (`src/biss_harness/tools/<name>.py`), playbooks
(`src/biss_harness/skills/<name>/*.md`, format in `docs/PLAYBOOK-FORMAT.md`), eval tasks
(`evals/tasks/b<name>/`) and a `[project.scripts]` entry. `bforge` does this for you:
it designs the harness, scaffolds the files, checks them with `check_harness`, and iterates on
evals with `run_eval` and `trace`.

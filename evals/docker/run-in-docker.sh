#!/usr/bin/env bash
# Run a harness (or any command) inside the isolated test container.
#
#   evals/docker/run-in-docker.sh [-w WORKDIR] [-d DATADIR] [-n] -- bctf -p --json --mode auto "solve it"
#
# Isolation:
#   * container joins an --internal docker network: no route to the internet or the LAN
#   * the only reachable service is "llm:8000", a socat proxy to the oMLX server on the host
#   * non-root, all capabilities dropped, no-new-privileges, pid/memory/cpu limits
#   * only WORKDIR (rw, mounted at /work) and DATADIR (rw, sessions, at /data) are shared;
#     the package source is mounted read-only so edits on the host apply without a rebuild
#   * -n: no network at all (not even the model), for running check commands
#   * --net-only: set up the internal network and proxy, then exit (used by evals/run.py)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
IMAGE="${BISS_TEST_IMAGE:-biss-harness-test}"
NET=biss-internal
PROXY=biss-llm-proxy
WORK="$PWD"; DATA=""; NONET=0; NETONLY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    -w) WORK="$(cd "$2" && pwd)"; shift 2 ;;
    -d) mkdir -p "$2"; DATA="$(cd "$2" && pwd)"; shift 2 ;;
    -n) NONET=1; shift ;;
    --net-only) NETONLY=1; shift ;;   # only create the internal network + model proxy, then exit
    --) shift; break ;;
    *) break ;;
  esac
done
[[ $# -gt 0 ]] || set -- bash

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build -q -t "$IMAGE" -f "$HERE/Dockerfile" "$ROOT" >/dev/null
fi

net_args=(--network none)
if [[ $NONET -eq 0 ]]; then
  docker network inspect "$NET" >/dev/null 2>&1 || docker network create --internal "$NET" >/dev/null
  if [[ "$(docker inspect -f '{{.State.Running}}' "$PROXY" 2>/dev/null)" != "true" ]]; then
    docker rm -f "$PROXY" >/dev/null 2>&1 || true
    docker run -d --name "$PROXY" --restart unless-stopped --cap-drop ALL --read-only \
      alpine/socat -d TCP-LISTEN:8000,fork,reuseaddr TCP:host.docker.internal:8000 >/dev/null
    docker network connect --alias llm "$NET" "$PROXY"
  fi
  net_args=(--network "$NET")
fi
[[ $NETONLY -eq 1 ]] && exit 0

# API key: read from the oMLX settings into the environment of the docker CLI only (never printed)
if [[ -z "${BISS_API_KEY:-}" && -f "$HOME/.omlx/settings.json" ]]; then
  BISS_API_KEY="$(python3 -I -c 'import json,os;print(json.load(open(os.path.expanduser("~/.omlx/settings.json"))).get("auth",{}).get("api_key",""))')"
fi
export BISS_API_KEY="${BISS_API_KEY:-}"
# Model: the one configured on the host, so the container uses the same
if [[ -z "${BISS_MODEL:-}" ]]; then
  BISS_MODEL="$(python3 -I -c 'import os,sys,tomllib
p=os.path.join(os.environ.get("BISS_CONFIG_DIR") or os.path.expanduser("~/.config/biss-harness"),"config.toml")
try: print(tomllib.load(open(p,"rb")).get("model",""))
except OSError: pass' 2>/dev/null || true)"
fi
export BISS_MODEL="${BISS_MODEL:-}"

data_args=(--tmpfs /data:rw,size=512m,uid=1000)
[[ -n "$DATA" ]] && data_args=(-v "$DATA:/data")
tty_args=(-i); [[ -t 0 && -t 1 ]] && tty_args=(-it)

exec docker run --rm "${tty_args[@]}" "${net_args[@]}" \
  --cap-drop ALL --security-opt no-new-privileges --pids-limit 512 --memory 4g --cpus 4 \
  --tmpfs /tmp:rw,size=1g \
  -v "$ROOT/src:/app/src:ro" -v "$WORK:/work" "${data_args[@]}" \
  -e BISS_BASE_URL=http://llm:8000/v1 -e BISS_API_KEY -e BISS_MODEL -e TERM="${TERM:-xterm-256color}" \
  -w /work "$IMAGE" "$@"

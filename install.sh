#!/bin/sh
# Install biss-harness: the bcode, bctf, bsoc and bforge harnesses and the `biss` launcher.
#
#   curl -fsSL https://raw.githubusercontent.com/Bissbert/biss-harness/HEAD/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/Bissbert/biss-harness/HEAD/install.sh | sh -s -- --completions
#   ./install.sh              # from a checkout: installs that checkout
#
# Options:
#   --ref REF         branch, tag or commit to install (default: the repo's default branch)
#   --local DIR       install from a checkout instead of GitHub
#   --editable        with --local (or run from a checkout): source edits take effect without reinstalling
#   --completions     install zsh completion to ~/.zfunc/_biss
#   --helpers         also set up the python helper libraries for bctf and bsoc (large download)
#   --no-config       do not write a starter config file
#   --uninstall       remove the commands (your config, sessions and approvals stay)
#   -h, --help        show this help
#
# Environment: BISS_REPO (owner/name or git URL), BISS_REF, BISS_PYTHON (default 3.12),
# BISS_NO_UV_INSTALL=1 (fail instead of installing uv), BISS_CONFIG_DIR.
set -eu

REPO="${BISS_REPO:-Bissbert/biss-harness}"
REF="${BISS_REF:-}"
PYTHON="${BISS_PYTHON:-3.12}"
PKG="biss-harness"
LOCAL=""
EDITABLE=0
COMPLETIONS=0
HELPERS=0
CONFIG=1
UNINSTALL=0

if [ -t 1 ]; then B=$(printf '\033[1m'); D=$(printf '\033[2m'); R=$(printf '\033[31m'); G=$(printf '\033[32m'); N=$(printf '\033[0m')
else B=""; D=""; R=""; G=""; N=""; fi
say()  { printf '%s\n' "${B}==>${N} $*"; }
note() { printf '%s\n' "    ${D}$*${N}"; }
ok()   { printf '%s\n' "    ${G}✔${N} $*"; }
die()  { printf '%s\n' "${R}error:${N} $*" >&2; exit 1; }
usage() { sed -n '2,20p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' || true; }

while [ $# -gt 0 ]; do
    case "$1" in
        --ref) [ $# -ge 2 ] || die "--ref needs a value"; REF="$2"; shift 2 ;;
        --ref=*) REF="${1#*=}"; shift ;;
        --local) [ $# -ge 2 ] || die "--local needs a directory"; LOCAL="$2"; shift 2 ;;
        --local=*) LOCAL="${1#*=}"; shift ;;
        --editable|-e) EDITABLE=1; shift ;;
        --completions) COMPLETIONS=1; shift ;;
        --helpers) HELPERS=1; shift ;;
        --no-config) CONFIG=0; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (see --help)" ;;
    esac
done

is_checkout() { [ -f "$1/pyproject.toml" ] && grep -q "^name = \"$PKG\"" "$1/pyproject.toml"; }

# Run from a checkout (./install.sh) and no source given: install that checkout.
if [ -z "$LOCAL" ] && [ -z "$REF" ]; then
    case "$0" in
        */*) here=$(cd "$(dirname "$0")" && pwd); is_checkout "$here" && LOCAL="$here" ;;
    esac
fi

# ---------------------------------------------------------------- uv
find_uv() {
    for c in uv "$HOME/.local/bin/uv" "$HOME/.cargo/bin/uv"; do
        if command -v "$c" >/dev/null 2>&1; then UV=$(command -v "$c"); return 0; fi
    done
    return 1
}

if [ "$UNINSTALL" = 1 ]; then
    find_uv || die "uv not found, so nothing was installed with it"
    say "removing $PKG"
    "$UV" tool uninstall "$PKG" || true
    rm -f "$HOME/.zfunc/_biss"
    cfg="${BISS_CONFIG_DIR:-$HOME/.config/biss-harness}"
    note "kept your config ($cfg) and sessions (${BISS_DATA_DIR:-$HOME/.local/share/biss-harness}); delete them by hand if you want"
    exit 0
fi

if ! find_uv; then
    [ "${BISS_NO_UV_INSTALL:-0}" = 1 ] && die "uv is required: https://docs.astral.sh/uv/getting-started/installation/"
    command -v curl >/dev/null 2>&1 || die "uv is required and curl is missing to install it: https://docs.astral.sh/uv/"
    say "installing uv (Python package manager, from astral.sh) into ~/.local/bin"
    note "set BISS_NO_UV_INSTALL=1 to stop here instead"
    curl -LsSf https://astral.sh/uv/install.sh | env UV_NO_MODIFY_PATH=1 sh >/dev/null
    find_uv || die "uv was installed but cannot be found; open a new shell and run this again"
fi
ok "uv $("$UV" --version | cut -d' ' -f2)"

# ---------------------------------------------------------------- source
if [ -n "$LOCAL" ]; then
    LOCAL=$(cd "$LOCAL" 2>/dev/null && pwd) || die "no such directory: $LOCAL"
    is_checkout "$LOCAL" || die "$LOCAL is not a $PKG checkout (no pyproject.toml named $PKG)"
    SRC="$LOCAL"
    [ "$EDITABLE" = 1 ] && SRC_ARGS="--editable" || SRC_ARGS=""
    what="checkout $LOCAL"
else
    [ "$EDITABLE" = 1 ] && die "--editable needs a local checkout (--local DIR)"
    case "$REPO" in
        *://*|git@*) url="$REPO" ;;
        *) url="https://github.com/$REPO" ;;
    esac
    if command -v git >/dev/null 2>&1; then
        SRC="$PKG @ git+$url${REF:+@$REF}"
    else  # no git: a source archive works just as well for GitHub
        case "$url" in https://github.com/*) ;; *) die "git is required for $url" ;; esac
        SRC="$PKG @ $url/archive/${REF:-HEAD}.tar.gz"
    fi
    SRC_ARGS=""
    what="$url${REF:+ @ $REF}"
fi

# ---------------------------------------------------------------- install
say "installing $PKG from $what"
# shellcheck disable=SC2086
"$UV" tool install --force --python "$PYTHON" $SRC_ARGS "$SRC" 2>&1 | grep -Ev 'is not on your PATH|^ *([+-] |Resolved|Prepared|Installed|Uninstalled|Audited|Built|Building|Updating|Updated|Download)' | sed 's/^/    /' || true
BIN=$("$UV" tool dir --bin)
[ -x "$BIN/biss" ] || die "install failed; rerun with more output: $UV tool install --force --python $PYTHON $SRC_ARGS \"$SRC\""
ok "harnesses in $BIN (plus the biss launcher): $("$BIN/biss" list 2>/dev/null | awk '{printf "%s%s", sep, $1; sep=", "} END {print ""}')"

# ---------------------------------------------------------------- config
CFG_DIR="${BISS_CONFIG_DIR:-$HOME/.config/biss-harness}"
if [ "$CONFIG" = 1 ] && [ ! -f "$CFG_DIR/config.toml" ]; then
    mkdir -p "$CFG_DIR"
    cat > "$CFG_DIR/config.toml" <<'EOF'
# biss-harness settings. Environment variables (BISS_BASE_URL, BISS_MODEL, ...) and command-line
# flags override this file; <harness>.toml next to it (e.g. ctf.toml) overrides per harness.
# Any OpenAI-compatible server works (oMLX, llama.cpp, vLLM, LM Studio, Ollama's /v1).

base_url = "http://127.0.0.1:8000/v1"
# model = "your-model-name"   # default: the first model the server offers
# api_key: leave unset and use BISS_API_KEY; with oMLX it is read from ~/.omlx/settings.json

# effort = "low"              # off | low | high | xhigh
# permission_mode = "ask"     # ask | auto-edit | auto | yolo
# sandbox = "workdir"         # off | workdir | no-network
# context_window = 65536
EOF
    ok "starter config written to $CFG_DIR/config.toml"
elif [ -f "$CFG_DIR/config.toml" ]; then
    note "config: $CFG_DIR/config.toml (kept as it is)"
fi

# ---------------------------------------------------------------- extras
if [ "$COMPLETIONS" = 1 ]; then
    mkdir -p "$HOME/.zfunc"
    "$BIN/biss" completions zsh > "$HOME/.zfunc/_biss"
    ok "zsh completion in ~/.zfunc/_biss"
    if ! grep -qs 'zfunc' "$HOME/.zshrc"; then
        note "add before compinit in ~/.zshrc:  fpath=(~/.zfunc \$fpath); autoload -Uz compinit && compinit"
    fi
fi

if [ "$HELPERS" = 1 ]; then
    say "setting up helper libraries for bctf and bsoc"
    "$BIN/bctf" --setup && "$BIN/bsoc" --setup && ok "helpers ready" || note "helper setup failed; rerun later with: bctf --setup && bsoc --setup"
fi

# ---------------------------------------------------------------- checks
case ":$PATH:" in
    *":$BIN:"*) ;;
    *) note "$BIN is not on your PATH. Fix it with:  $UV tool update-shell   (then open a new shell)" ;;
esac

base=$(sed -n 's/^base_url *= *"\(.*\)"/\1/p' "$CFG_DIR/config.toml" 2>/dev/null | head -1)
base="${BISS_BASE_URL:-${base:-http://127.0.0.1:8000/v1}}"
if command -v curl >/dev/null 2>&1; then
    code=$(curl -s -o /dev/null -m 3 -w '%{http_code}' "$base/models" 2>/dev/null || true)
    case "$code" in
        2*|401|403) ok "model server answers at $base" ;;
        *) note "no model server at $base yet; start one or set base_url in $CFG_DIR/config.toml" ;;
    esac
fi

say "done. Start with:  ${B}biss${N}  (pick a harness)  or  ${B}bcode${N} / ${B}bctf${N} / ${B}bsoc${N} / ${B}bforge${N}"

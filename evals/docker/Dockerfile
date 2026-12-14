# Disposable test box for the biss-harness harnesses. Everything the agents run happens in here.
FROM python:3.12-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive PIP_DISABLE_PIP_VERSION_CHECK=1
RUN echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections \
 && apt-get update && apt-get install -y --no-install-recommends \
      tshark binwalk yara libimage-exiftool-perl gdb file ripgrep binutils xxd jq sqlite3 \
      unzip zip p7zip-full john nmap git curl ca-certificates procps less bsdextrautils \
      build-essential nodejs npm \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g --silent typescript@5 \
 && npm cache clean --force

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

RUN useradd -m -u 1000 agent
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never \
    BISS_CTF_VENV=/opt/ctf-venv BISS_DATA_DIR=/data BISS_CONFIG_DIR=/data/config \
    PATH=/app/.venv/bin:/opt/ctf-venv/bin:$PATH

# CTF python stack (pwntools also provides `checksec`)
RUN uv venv -q --python /usr/local/bin/python3 /opt/ctf-venv \
 && uv pip install -q --only-binary z3-solver --python /opt/ctf-venv/bin/python pwntools pycryptodome z3-solver gmpy2 sympy \
      scapy pillow requests numpy python-evtx pyyaml pefile oletools dnslib pytest ruff

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --frozen --no-cache && uv pip install -q --python /app/.venv/bin/python pytest && mkdir -p /data /work && chown -R agent /data /work /app

USER agent
WORKDIR /work
CMD ["bash"]

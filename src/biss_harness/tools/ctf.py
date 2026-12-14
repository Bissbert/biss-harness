"""CTF tools: triage, decoding, pcap, python, flags; record/report come from records.py.

triage, pcap and python are shared with bsoc (flag recording is off there)."""

from __future__ import annotations

import base64
import binascii
import collections
import gzip
import hashlib
import math
import os
import re
import shutil
import subprocess
import urllib.parse
import zlib
from pathlib import Path
from typing import Callable

from ..config import DATA_DIR, child_env
from .base import ToolContext, ToolError, ToolResult, tool
from .common import bash
from .records import add_record, make_record_tool, make_report_tool

CTF_VENV = Path(os.environ.get("BISS_CTF_VENV") or DATA_DIR / "ctf-venv")
DEFAULT_FLAG_RE = r"[A-Za-z0-9_\-]{2,20}\{[^{}\s]{2,160}\}"


def venv_has(package: str) -> bool:
    """True if the shared tools venv has this import package installed."""
    return any(CTF_VENV.glob(f"lib/python*/site-packages/{package}"))


def _run(argv: list[str], timeout: int = 120, cwd: Path | None = None) -> str:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=timeout, cwd=cwd,
                              env=child_env())
    except FileNotFoundError:
        return f"({argv[0]} not installed)"
    except subprocess.TimeoutExpired:
        return f"({argv[0]} timed out after {timeout}s)"
    return (proc.stdout + ("\n" + proc.stderr if proc.stderr.strip() and proc.returncode else "")).strip()


_KNOWN_PREFIX = re.compile(r"(?i)(flag|ctf|htb|thm|picoctf|ductf|csaw|hackthebox|uiuctf|lactf|actf|bctf|sekai|"
                           r"corctf|dice|hxp|plaidctf|pctf|rtcp|cyberapocalypse|nite|osu|wctf|ictf)$")


def _flag_re(ctx: ToolContext) -> re.Pattern[str]:
    return re.compile(ctx.agent.state.get("flag_format") or DEFAULT_FLAG_RE)


def _strong_flags(ctx: ToolContext, text: str) -> list[str]:
    """Flags worth auto-recording. With a user-set format every match counts; with the generic
    default only well-known prefixes (trimmed: 'txtflag{..}' -> 'flag{..}')."""
    custom = bool(ctx.agent.state.get("flag_format"))
    out = []
    for m in _flag_re(ctx).finditer(text):
        flag = m.group(0)
        if custom:
            out.append(flag)
            continue
        prefix, brace, body = flag.partition("{")
        km = _KNOWN_PREFIX.search(prefix)
        if km and sum(c.isalnum() or c in "_-" for c in body) >= len(body) * 0.85:
            out.append(km.group(0) + brace + body)
    return list(dict.fromkeys(out))


def _auto_flags(ctx: ToolContext, text: str, source: str) -> list[str]:
    """Record new strong flags; only in the CTF harness (bsoc shares triage/pcap/python)."""
    if getattr(ctx.agent.profile, "name", "ctf") != "ctf":
        return []
    found = []
    for flag in _strong_flags(ctx, text):
        known = {r["title"] for r in ctx.agent.state.get("records", []) if r["kind"] == "flag"}
        if flag not in known:
            add_record(ctx, {"kind": "flag", "title": flag, "evidence": f"found in {source}", "confidence": "observed"})
            found.append(flag)
    return found


# ---------------------------------------------------------------- triage


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


_SIGS = [
    (b"\x89PNG\r\n\x1a\n", "PNG"), (b"\xff\xd8\xff", "JPEG"), (b"GIF8", "GIF"), (b"PK\x03\x04", "ZIP"),
    (b"\x1f\x8b", "GZIP"), (b"BZh", "BZIP2"), (b"\xfd7zXZ\x00", "XZ"), (b"7z\xbc\xaf\x27\x1c", "7Z"),
    (b"Rar!", "RAR"), (b"%PDF", "PDF"), (b"\x7fELF", "ELF"), (b"MZ", "PE/DOS"), (b"\xcf\xfa\xed\xfe", "Mach-O 64"),
    (b"\xca\xfe\xba\xbe", "Mach-O fat / Java class"), (b"\xd4\xc3\xb2\xa1", "PCAP"), (b"\x0a\x0d\x0d\x0a", "PCAPNG"),
    (b"SQLite format 3", "SQLite"), (b"OggS", "OGG"), (b"RIFF", "RIFF (WAV/AVI/WEBP)"), (b"ID3", "MP3"),
    (b"\xd0\xcf\x11\xe0", "OLE (old Office/MSI)"), (b"ElfFile", "EVTX"), (b"regf", "Windows registry hive"),
    (b"-----BEGIN", "PEM"), (b"\x00asm", "WASM"), (b"dex\n", "Android DEX"),
]


def _png_chunks(data: bytes) -> list[str]:
    out, pos = [], 8
    while pos + 8 <= len(data):
        length = int.from_bytes(data[pos:pos + 4], "big")
        ctype = data[pos + 4:pos + 8].decode("latin1")
        body = data[pos + 8:pos + 8 + length]
        info = f"{ctype} {length}B"
        if ctype in ("tEXt", "iTXt"):
            info += f": {body[:200]!r}"
        elif ctype == "zTXt":
            key, _, rest = body.partition(b"\x00")
            try:
                info += f": {key!r} = {zlib.decompress(rest[1:])[:200]!r}"
            except zlib.error:
                info += f": {key!r} (bad zlib)"
        elif ctype == "IHDR":
            w, h = int.from_bytes(body[:4], "big"), int.from_bytes(body[4:8], "big")
            info += f": {w}x{h} bitdepth={body[8]} colortype={body[9]}"
        out.append(info)
        pos += 12 + length
        if ctype == "IEND":
            if pos < len(data):
                out.append(f"!! {len(data) - pos} bytes of trailing data after IEND (starts {data[pos:pos + 16]!r})")
            break
    return out


_INTERESTING = re.compile(
    r"(https?://\S{4,}|[\w.+-]+@[\w-]+\.[\w.]+|\b(?:\d{1,3}\.){3}\d{1,3}\b|"
    r"(?i:pass(?:word)?|secret|token|api[_-]?key|flag|ctf|admin|BEGIN [A-Z ]+KEY)\S*|"
    r"\b[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/]))"
)


@tool(
    "triage",
    """First look at an unknown file: type, size, hashes, entropy, magic signatures and embedded
files, trailing data, interesting strings, metadata (exif/PNG chunks), checksec for binaries,
archive listing, and which playbooks fit. Run this before anything else on a challenge file.""",
    params={"path": {"type": "string"}},
    required=["path"],
)
def triage(ctx: ToolContext, path: str) -> ToolResult:
    p = ctx.resolve(path)
    if p.is_dir():
        rows = []
        for f in sorted(p.rglob("*"))[:200]:
            if f.is_file():
                rows.append(f"{f.relative_to(p)}  {f.stat().st_size}B  {_run(['file', '-b', str(f)])[:80]}")
        return ToolResult("directory listing (run triage on individual files):\n" + "\n".join(rows))
    if not p.is_file():
        raise ToolError(f"{p} does not exist")
    data = p.read_bytes()
    size = len(data)
    out = [f"# {p.name}", f"size: {size} bytes", f"file: {_run(['file', '-b', str(p)])}",
           f"md5: {hashlib.md5(data).hexdigest()}  sha256: {hashlib.sha256(data).hexdigest()}"]
    ent = _entropy(data[:4_000_000])
    verdict = "high (compressed/encrypted)" if ent > 7.5 else "low (text/sparse)" if ent < 5 else "medium"
    out.append(f"entropy: {ent:.2f} bits/byte, {verdict}")
    sig = next((name for magic, name in _SIGS if data.startswith(magic)), None)
    out.append(f"magic: {sig or 'unknown'} (first bytes {data[:16].hex(' ')})")
    suggestions: list[str] = []

    # embedded signatures
    if shutil.which("binwalk") and size < 300_000_000:
        bw = _run(["binwalk", str(p)], timeout=120)
        lines = [l for l in bw.splitlines() if re.match(r"^\d+\s+0x", l)]
        if lines:
            out.append(f"binwalk ({len(lines)} signatures):\n" + "\n".join(lines[:25]))
            if len(lines) > 1:
                suggestions.append("embedded data: extract with `binwalk -e` or `dd`/python at the offsets (forensics-ctf)")
    # format-specific
    if sig == "PNG":
        out.append("PNG chunks:\n" + "\n".join(_png_chunks(data)[:40]))
        suggestions.append("stego (zsteg-like LSB checks with python, check chunks, palette, dimensions/CRC)")
    if sig == "JPEG" and b"\xff\xd9" in data and data.rfind(b"\xff\xd9") + 2 < size:
        out.append(f"!! {size - data.rfind(b'\xff\xd9') - 2} bytes after the last JPEG EOI marker")
    if sig in ("PNG", "JPEG", "GIF", "PDF", "RIFF (WAV/AVI/WEBP)", "MP3") or (sig or "").startswith("OLE"):
        exif = _run(["exiftool", "-a", "-u", "-G1", str(p)])
        keep = [l for l in exif.splitlines() if not re.match(r"^\[(System|ExifTool)\]", l)]
        out.append("metadata:\n" + "\n".join(keep[:40]))
        suggestions.append("view_image to look at it" if sig in ("PNG", "JPEG", "GIF") else "")
    if sig in ("ELF", "Mach-O 64", "PE/DOS", "Mach-O fat / Java class"):
        out.append("checksec:\n" + _run(["checksec", "--file=" + str(p)] if sig == "ELF" else ["checksec", str(p)])[:800])
        suggestions += ["rev-ctf or pwn-ctf", "r2 -A / objdump -d for disassembly"]
    if sig in ("ZIP",):
        out.append("zip listing:\n" + _run(["unzip", "-l", str(p)])[:1500])
        if _run(["unzip", "-Z", "-v", str(p)]).count("encrypted") or b"\x01\x00" in data[6:8]:
            suggestions.append("encrypted zip: zip2john + john, or known-plaintext (bkcrack)")
    if sig in ("PCAP", "PCAPNG"):
        suggestions.append("pcap tool: action=summary, then http/dns/streams (pcap-analysis)")
    if sig == "EVTX" or p.suffix.lower() in (".log", ".jsonl", ".csv") or "text" in out[2]:
        suggestions.append("a log: logs tool in bsoc, or jq/rg (log-hunting)")
    if sig in ("SQLite",):
        out.append("tables: " + _run(["sqlite3", str(p), ".tables"]))
    # strings
    text = data.decode("latin1")
    strs = re.findall(r"[\x20-\x7e]{6,}", text)
    interesting = []
    for s in strs:
        for m in _INTERESTING.finditer(s):
            interesting.append(m.group(0)[:160])
    seen = list(dict.fromkeys(interesting))
    out.append(f"strings: {len(strs)} printable runs >= 6 chars")
    if seen:
        out.append("interesting strings:\n" + "\n".join(seen[:40]))
    utf16 = re.findall(r"(?:[\x20-\x7e]\x00){6,}", text)
    if utf16:
        out.append(f"utf-16le strings: {len(utf16)}, e.g. " + ", ".join(u.replace('\x00', '') for u in utf16[:5]))
    flags = _auto_flags(ctx, text + "\n".join(u.replace("\x00", "") for u in utf16), f"triage of {p.name}")
    if flags:
        out.append("!! FLAG CANDIDATES (recorded): " + ", ".join(flags))
    if "text" in out[2] and size < 200_000:
        sample = data[:600].decode("utf-8", "replace")
        out.append(f"text sample:\n{sample}")
        suggestions.append("decode tool (no ops = magic) if it looks encoded; crypto-ctf if it is a cipher")
    sugg = [s for s in dict.fromkeys(suggestions) if s]
    if sugg:
        out.append("next: " + " | ".join(sugg))
    return ToolResult("\n".join(out), summary=f"{sig or 'unknown'} {size}B entropy {ent:.1f}" + (" FLAG" if flags else ""))


# ---------------------------------------------------------------- decode


_MORSE = {".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G", "....": "H", "..": "I",
          ".---": "J", "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
          "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y", "--..": "Z",
          "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4", ".....": "5", "-....": "6",
          "--...": "7", "---..": "8", "----.": "9", "..--.-": "_", "-.--.": "{", "-.--.-": "}", ".-.-.-": "."}
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b(x: str | bytes) -> bytes:
    return x if isinstance(x, bytes) else x.encode("latin1", "replace")


def _s(x: bytes) -> str:
    return x.decode("latin1")


def _b58(data: bytes) -> bytes:
    n = 0
    for ch in _s(data).strip():
        n = n * 58 + _B58.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    pad = len(_s(data)) - len(_s(data).lstrip("1"))
    return b"\x00" * pad + raw


def _rot(data: bytes, n: int) -> bytes:
    out = []
    for c in data:
        if 65 <= c <= 90:
            out.append((c - 65 + n) % 26 + 65)
        elif 97 <= c <= 122:
            out.append((c - 97 + n) % 26 + 97)
        else:
            out.append(c)
    return bytes(out)


def _rot47(data: bytes) -> bytes:
    return bytes(33 + (c - 33 + 47) % 94 if 33 <= c <= 126 else c for c in data)


def _xor(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def _parse_key(arg: str) -> bytes:
    if arg.lower().startswith("0x"):
        return bytes.fromhex(arg[2:].zfill(len(arg[2:]) + len(arg[2:]) % 2))
    if re.fullmatch(r"\d{1,3}", arg):
        return bytes([int(arg)])
    return arg.encode()


def _bits(data: bytes, base: int, width: int) -> bytes:
    tokens = re.findall(r"[0-9a-fA-F]+", _s(data)) if base != 2 else re.findall(r"[01]+", _s(data))
    if base == 2 and len(tokens) == 1 and len(tokens[0]) % 8 == 0:
        tokens = [tokens[0][i:i + 8] for i in range(0, len(tokens[0]), 8)]
    return bytes(int(t, base) for t in tokens if int(t, base) < 256)


OPS: dict[str, Callable[[bytes, str], bytes]] = {
    "base64": lambda d, a: base64.b64decode(_b(re.sub(r"\s", "", _s(d)).replace("-", "+").replace("_", "/")) + b"===", validate=False),
    "base32": lambda d, a: base64.b32decode(_b(re.sub(r"\s", "", _s(d)).upper()) + b"=" * (-len(re.sub(r"\s", "", _s(d))) % 8)),
    "base58": lambda d, a: _b58(d),
    "base85": lambda d, a: base64.b85decode(d.strip()),
    "ascii85": lambda d, a: base64.a85decode(d.strip(), adobe=d.strip().startswith(b"<~")),
    "hex": lambda d, a: binascii.unhexlify(re.sub(r"[^0-9a-fA-F]", "", _s(d).replace("0x", ""))),
    "url": lambda d, a: _b(urllib.parse.unquote_to_bytes(_s(d))),
    "html": lambda d, a: _b(__import__("html").unescape(_s(d))),
    "rot13": lambda d, a: _rot(d, 13),
    "rot47": lambda d, a: _rot47(d),
    "caesar": lambda d, a: _rot(d, int(a or 3)),
    "atbash": lambda d, a: bytes((155 - c if 65 <= c <= 90 else 219 - c if 97 <= c <= 122 else c) for c in d),
    "xor": lambda d, a: _xor(d, _parse_key(a or "0x00")),
    "reverse": lambda d, a: d[::-1],
    "binary": lambda d, a: _bits(d, 2, 8),
    "octal": lambda d, a: bytes(int(t, 8) for t in re.findall(r"[0-7]+", _s(d))),
    "decimal": lambda d, a: bytes(int(t) for t in re.findall(r"\d+", _s(d)) if int(t) < 256),
    "morse": lambda d, a: _b("".join(_MORSE.get(t, "?") if t not in ("/", "|") else " " for t in re.split(r"[ ]+", _s(d).strip().replace("\n", " / ")))),
    "zlib": lambda d, a: zlib.decompress(d),
    "gzip": lambda d, a: gzip.decompress(d),
    "deflate": lambda d, a: zlib.decompress(d, -15),
    "utf16": lambda d, a: _b(d.decode("utf-16-le", "replace")),
    "upper": lambda d, a: d.upper(),
    "lower": lambda d, a: d.lower(),
}


def _printable(data: bytes) -> float:
    if not data:
        return 0.0
    ok = sum(1 for c in data if 32 <= c < 127 or c in (9, 10, 13))
    return ok / len(data)


_ENGLISH = "etaoin shrdlu"


def _english(data: bytes) -> float:
    if not data:
        return 0
    text = _s(data).lower()
    return sum(text.count(c) for c in _ENGLISH) / len(text) + _printable(data)


def _looks(op: str, data: bytes) -> bool:
    s = _s(data).strip()
    if not s:
        return False
    if op == "base64":
        return bool(re.fullmatch(r"[A-Za-z0-9+/_\-\s]+={0,2}", s)) and len(re.sub(r"\s", "", s)) % 4 in (0, 2, 3) and len(s) >= 8
    if op == "base32":
        return bool(re.fullmatch(r"[A-Z2-7\s]+=*", s)) and len(s) >= 8
    if op == "base58":
        return bool(re.fullmatch(f"[{_B58}]+", s)) and len(s) >= 8
    if op == "base85":
        return len(s) >= 10 and _printable(data) == 1 and not re.fullmatch(r"[A-Za-z0-9+/=\s]+", s)
    if op == "hex":
        return bool(re.fullmatch(r"(0x)?([0-9a-fA-F]{2}[\s:,]?)+", s)) and len(s) >= 4
    if op == "binary":
        return bool(re.fullmatch(r"[01\s]+", s)) and len(s.replace(" ", "")) >= 8
    if op == "octal":
        return bool(re.fullmatch(r"([0-7]{3}\s*)+", s))
    if op == "decimal":
        return bool(re.fullmatch(r"(\d{2,3}[\s,]+)+\d{2,3}", s))
    if op == "morse":
        return bool(re.fullmatch(r"[.\-/\s|]+", s)) and "." in s and "-" in s
    if op == "url":
        return "%" in s and bool(re.search(r"%[0-9a-fA-F]{2}", s))
    if op == "html":
        return "&" in s and ";" in s
    if op in ("zlib", "gzip", "deflate"):
        return data[:1] in (b"\x78", b"\x1f") or op == "deflate" and _printable(data) < 0.7
    if op in ("rot13", "rot47", "atbash", "reverse"):
        return _printable(data) > 0.95
    return False


def _magic(ctx: ToolContext, data: bytes, depth: int = 4) -> list[tuple[float, list[str], bytes]]:
    frontier: list[tuple[list[str], bytes]] = [([], data)]
    results: list[tuple[float, list[str], bytes]] = []
    seen = {data}
    flag_re = _flag_re(ctx)
    for _ in range(depth):
        nxt = []
        for chain, cur in frontier:
            for op in ("base64", "base32", "base58", "base85", "hex", "binary", "octal", "decimal", "morse", "url",
                       "html", "zlib", "gzip", "deflate", "rot13", "rot47", "atbash", "reverse"):
                if not _looks(op, cur):
                    continue
                if op in ("rot13", "rot47", "atbash", "reverse") and chain and chain[-1] == op:
                    continue
                try:
                    out = OPS[op](cur, "")
                except Exception:
                    continue
                if not out or out in seen or len(out) < 2:
                    continue
                seen.add(out)
                c = chain + [op]
                score = _printable(out) + (5 if _strong_flags(ctx, _s(out)) else 1 if flag_re.search(_s(out)) else 0) - 0.05 * len(c)
                if _printable(out) > 0.8 or score > 4:
                    results.append((score, c, out))
                nxt.append((c, out))
        frontier = nxt[:60]
    # single-byte xor brute force on the raw input (and on base64/hex decodings)
    bases = [([], data)] + [(c, o) for _, c, o in results[:5]]
    for chain, cur in bases:
        if len(cur) < 4:
            continue
        base_eng = _english(cur) - _printable(cur)
        best = []
        for k in range(1, 256):
            out = bytes(b ^ k for b in cur)
            if _printable(out) > 0.95:
                bonus = 5 if _strong_flags(ctx, _s(out)) else 0
                eng = _english(out) - _printable(out)
                if bonus or eng > base_eng + 0.12:
                    best.append((_english(out) + bonus, chain + [f"xor:{k:#04x}"], out))
        best.sort(key=lambda t: -t[0])
        results += best[:2]
    for shift in range(1, 26):  # caesar on printable input
        if _printable(data) > 0.95 and shift != 13:
            out = _rot(data, shift)
            if _strong_flags(ctx, _s(out)):
                results.append((6, [f"caesar:{shift}"], out))
    results.sort(key=lambda t: -t[0])
    return results


@tool(
    "decode",
    """CyberChef-style decoder. With ops, applies them in order, e.g. ["base64","rot13"],
["hex","xor:0x42"], ["caesar:5"], ["xor:key"]. Without ops runs MAGIC: tries chains of
base64/32/58/85, hex, binary, octal, decimal, morse, url, html, zlib/gzip, rot13/rot47/atbash,
reverse, single-byte XOR and Caesar, and ranks readable results (flag matches first).
Ops: """ + ", ".join(OPS),
    params={
        "data": {"type": "string", "description": "Input text (or use path)"},
        "path": {"type": "string", "description": "Read input bytes from this file instead"},
        "ops": {"type": "array", "items": {"type": "string"}, "description": "Operations in order; omit for magic"},
    },
)
def decode(ctx: ToolContext, data: str = "", path: str = "", ops: list[str] | None = None) -> ToolResult:
    if path:
        raw = ctx.resolve(path).read_bytes()
    elif data:
        raw = data.encode("latin1", "replace") if all(ord(c) < 256 for c in data) else data.encode()
    else:
        raise ToolError("give data or path")
    if isinstance(ops, str):  # models often send "base64,zlib" instead of a list
        ops = [o for o in ops.replace("|", ",").replace(">", ",").split(",") if o.strip()]
    if ops:
        cur = raw
        steps = []
        for spec in ops:
            name, _, arg = str(spec).partition(":")
            name = name.strip().lower()
            if name not in OPS:
                raise ToolError(f"unknown op {name!r}; ops: {', '.join(OPS)}")
            try:
                cur = OPS[name](cur, arg.strip())
            except Exception as exc:
                raise ToolError(f"op {spec} failed after {steps or 'start'}: {exc}") from exc
            steps.append(spec)
        flags = _auto_flags(ctx, _s(cur), f"decode {ops}")
        shown = _s(cur) if _printable(cur) > 0.85 else f"(binary, {len(cur)} bytes) hex: {cur[:256].hex()}"
        return ToolResult(f"{' -> '.join(steps)}:\n{shown}" + (f"\n!! FLAG (recorded): {', '.join(flags)}" if flags else ""),
                          summary=("FLAG " if flags else "") + f"{len(cur)} bytes")
    results = _magic(ctx, raw)
    if not results:
        return ToolResult("magic found no readable decoding. Try explicit ops (e.g. multi-byte xor with a known key, "
                          "vigenere via python), or check whether this is a hash/cipher (crypto-ctf).")
    lines, flags = [], []
    for score, chain, out in results[:8]:
        flags += _auto_flags(ctx, _s(out), f"decode magic {chain}")
        preview = _s(out)[:300].replace("\n", "\\n")
        lines.append(f"[{score:.2f}] {' -> '.join(chain)}: {preview}")
    head = f"!! FLAG (recorded): {', '.join(flags)}\n" if flags else ""
    return ToolResult(head + "\n".join(lines), summary=("FLAG " if flags else "") + f"{len(results)} candidates")


# ---------------------------------------------------------------- pcap


@tool(
    "pcap",
    """Analyse a packet capture with tshark. Actions: summary (stats + protocol hierarchy),
conversations, http (requests/responses), dns (queries), streams (TCP streams by size),
follow (stream=N, ASCII payload), extract (export HTTP/SMB/TFTP/IMF objects to files),
creds (credentials and auth headers), query (custom display filter, e.g. 'tcp.port==4444').""",
    params={
        "path": {"type": "string"},
        "action": {"type": "string", "enum": ["summary", "conversations", "http", "dns", "streams", "follow", "extract", "creds", "query"]},
        "stream": {"type": "integer", "description": "TCP stream index for follow"},
        "filter": {"type": "string", "description": "Display filter for query"},
        "udp": {"type": "boolean", "description": "follow a UDP stream instead of TCP"},
    },
    required=["path", "action"],
)
def pcap(ctx: ToolContext, path: str, action: str, stream: int = 0, filter: str = "", udp: bool = False) -> ToolResult:
    p = ctx.resolve(path)
    if not p.is_file():
        raise ToolError(f"{p} does not exist")
    if not shutil.which("tshark"):
        raise ToolError("tshark is not installed (brew install wireshark)")
    ts = ["tshark", "-n", "-r", str(p)]
    if action == "summary":
        out = _run(["capinfos", "-csdlueyi", str(p)]) + "\n\n" + _run(ts + ["-q", "-z", "io,phs"])
    elif action == "conversations":
        out = _run(ts + ["-q", "-z", "conv,tcp"])[:5000] + "\n" + _run(ts + ["-q", "-z", "conv,udp"])[:3000]
    elif action == "http":
        out = _run(ts + ["-Y", "http.request or http.response", "-T", "fields", "-E", "separator=\t",
                         "-e", "frame.number", "-e", "tcp.stream", "-e", "ip.src", "-e", "ip.dst", "-e", "http.request.method",
                         "-e", "http.host", "-e", "http.request.uri", "-e", "http.response.code", "-e", "http.content_type",
                         "-e", "http.user_agent", "-e", "http.authorization", "-e", "http.file_data"])
        out = "frame\tstream\tsrc\tdst\tmethod\thost\turi\tcode\ttype\tua\tauth\tbody\n" + "\n".join(l[:400] for l in out.splitlines()[:300])
    elif action == "dns":
        q = _run(ts + ["-Y", "dns.flags.response==0", "-T", "fields", "-e", "dns.qry.name", "-e", "dns.qry.type"])
        counts = collections.Counter(q.splitlines())
        ans = _run(ts + ["-Y", "dns.flags.response==1", "-T", "fields", "-e", "dns.qry.name", "-e", "dns.a", "-e", "dns.txt"])
        out = "queries (count name type):\n" + "\n".join(f"{c:5} {n}" for n, c in counts.most_common(80))
        out += "\n\nanswers:\n" + "\n".join(list(dict.fromkeys(ans.splitlines()))[:80])
    elif action == "streams":
        out = _run(ts + ["-q", "-z", "conv,tcp"])
        rows = [l for l in out.splitlines() if "<->" in l]
        out = "TCP conversations (use follow with the stream index; index = order of first packet, see query 'tcp.stream==N'):\n"
        idx = _run(ts + ["-T", "fields", "-e", "tcp.stream", "-e", "ip.src", "-e", "tcp.srcport", "-e", "ip.dst", "-e", "tcp.dstport", "-Y", "tcp.flags.syn==1 and tcp.flags.ack==0"])
        out += "stream\tsrc\tsport\tdst\tdport\n" + "\n".join(idx.splitlines()[:150]) + "\n\n" + "\n".join(rows[:60])
    elif action == "follow":
        kind = "udp" if udp else "tcp"
        out = _run(ts + ["-q", "-z", f"follow,{kind},ascii,{int(stream)}"], timeout=180)
    elif action == "extract":
        dest = ctx.session_dir / f"pcap-objects-{p.stem}"
        dest.mkdir(parents=True, exist_ok=True)
        for proto in ("http", "smb", "tftp", "imf", "ftp-data"):
            _run(ts + ["-q", "--export-objects", f"{proto},{dest}"], timeout=300)
        files = sorted(dest.iterdir())
        out = f"exported {len(files)} objects to {dest}:\n" + "\n".join(f"{f.name}  {f.stat().st_size}B  {_run(['file', '-b', str(f)])[:60]}" for f in files[:100])
    elif action == "creds":
        out = _run(ts + ["-q", "-z", "credentials"])
        extra = _run(ts + ["-Y", "http.authorization or ftp.request.command==\"USER\" or ftp.request.command==\"PASS\" or "
                                "pop.request or imap.request or smtp.req.command==\"AUTH\" or telnet.data",
                           "-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "http.authorization",
                           "-e", "ftp.request.arg", "-e", "pop.request", "-e", "imap.request", "-e", "telnet.data"])
        out += "\n\nauth-related fields:\n" + extra[:5000]
        for m in re.finditer(r"Basic\s+([A-Za-z0-9+/=]+)", extra):
            try:
                out += f"\nbasic auth decoded: {base64.b64decode(m.group(1)).decode(errors='replace')}"
            except binascii.Error:
                pass
    else:  # query
        if not filter:
            raise ToolError("query needs filter=<display filter>")
        out = _run(ts + ["-Y", filter], timeout=180)
        out = "\n".join(out.splitlines()[:300])
    flags = _auto_flags(ctx, out, f"pcap {action}")
    if flags:
        out = f"!! FLAG (recorded): {', '.join(flags)}\n" + out
    return ToolResult(out or "(no results)", summary=f"pcap {action}: {len(out.splitlines())} lines" + (" FLAG" if flags else ""))


# ---------------------------------------------------------------- python


def ctf_python() -> str:
    py = CTF_VENV / "bin" / "python"
    return str(py) if py.exists() else shutil.which("python3") or "python3"


@tool(
    "python",
    """Run a Python 3 snippet (pwntools, pycryptodome, z3, gmpy2, sympy, scapy, PIL, requests
available) and return its output. Use for crypto math, custom decoders, brute force, parsing
binary formats, exploit scripts. Print what you need to see. Working dir = current dir.""",
    params={
        "code": {"type": "string"},
        "timeout": {"type": "integer", "description": "Seconds (default 120, max 1800)"},
    },
    required=["code"],
    risk="exec",
    describe=lambda a: a.get("code", "")[:400],
)
def python(ctx: ToolContext, code: str, timeout: int = 120) -> ToolResult:
    folder = ctx.session_dir / "py"
    folder.mkdir(exist_ok=True)
    script = folder / f"snippet_{len(list(folder.glob('*.py'))) + 1:03d}.py"
    script.write_text(code)
    res = bash.handler(ctx, command=f"PWNLIB_NOTERM=1 TERM=dumb {ctf_python()} {script}", timeout=timeout)
    flags = _auto_flags(ctx, res.text, f"python {script.name}")
    if flags:
        res.text = f"!! FLAG (recorded): {', '.join(flags)}\n" + res.text
    res.text += f"\n(script saved as {script})"
    return res


# ---------------------------------------------------------------- flags & records


@tool(
    "flags",
    "Scan text or a file (recursively for folders) for flags in the challenge's flag format; new ones are recorded.",
    params={"text": {"type": "string"}, "path": {"type": "string"}},
)
def flags(ctx: ToolContext, text: str = "", path: str = "") -> ToolResult:
    hay = text
    if path:
        p = ctx.resolve(path)
        files = [f for f in p.rglob("*") if f.is_file()] if p.is_dir() else [p]
        for f in files[:2000]:
            try:
                raw = f.read_bytes()[:50_000_000]
            except OSError:
                continue
            hay += "\n" + raw.decode("latin1") + "\n" + raw.decode("utf-16-le", "ignore")
    strong = _strong_flags(ctx, hay)
    weak = sorted(set(m.group(0) for m in _flag_re(ctx).finditer(hay)) - set(strong))
    _auto_flags(ctx, "\n".join(strong), path or "text")
    fmt = ctx.agent.state.get("flag_format") or DEFAULT_FLAG_RE
    text = ("flags (recorded):\n" + "\n".join(strong)) if strong else f"no flags matching {fmt}"
    if weak:
        text += "\n\nweaker brace patterns (not recorded; set the format with /flagfmt if one is real):\n" + "\n".join(weak[:40])
    return ToolResult(text, summary=f"{len(strong)} flags")


CTF_RECORD = make_record_tool(["fact", "finding", "flag"])
CTF_REPORT = make_report_tool(["writeup"])

CTF_TOOLS = [triage, decode, pcap, python, flags, CTF_RECORD, CTF_REPORT]

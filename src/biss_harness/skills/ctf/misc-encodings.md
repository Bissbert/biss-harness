---
name: misc-encodings
description: Misc CTF: layered encodings, esoteric languages, QR/barcodes, Python and shell jail escapes.
---
# Misc: encodings, esolangs, QR, jails

## When
- Text that is "just encoded", strange symbols or programs, a QR/barcode image, or a restricted
  shell/Python prompt that filters input.

## Method: encodings
1. `decode(data)` with no ops. Read the ranked candidates; a printable or flag-like result wins.
2. Layers: feed the best candidate back into `decode` until nothing improves. Record the chain
   as a fact, e.g. `base64 -> hex -> rot13`, and reproduce it with explicit ops:
   `decode(data, ops=["base64","hex","rot13"])`.
3. Recognise by charset: `A-Za-z0-9+/=` base64, `A-Z2-7=` base32, no `0OIl` base58,
   `0-9a-f` hex, only `.-/ ` morse, only `01` binary, `0-7` groups octal, `72 101 108` decimal,
   `%xx` url, `&#..;` HTML entities (`html`), `78 9c` / `1f 8b` zlib/gzip,
   `\u00..` unicode escapes, `=?utf-8?..` MIME, numbers 1-26 A1Z26, pairs of digits tap/polybius.
4. Not decodable but structured: think of classical ciphers (Vigenere, Playfair, rail fence,
   Bacon with two symbols, Atbash) and `load_skill("crypto-ctf")`.

## Method: esoteric languages
- `+-<>[].,` only: Brainfuck. Interpret with a 15-line `python` interpreter.
- `Ook. Ook?`: Ook (maps 1:1 to Brainfuck).
- Only spaces/tabs/newlines: Whitespace (`cat -A` style view via `python: repr(s)`).
- Colourful pixel blocks: Piet. Wild ASCII noise with `(=<`: Malbolge.
- Unknown: search the distinctive token with `load_skill("research-method")`, then run a known
  interpreter (`uv tool install` / pip) rather than writing a complex one.

## Method: QR and barcodes
1. `view_image(img)`. Damaged/inverted? Fix with Pillow (invert, threshold, add quiet zone).
2. Decode: `uv run --with opencv-python-headless python -c "import cv2; print(cv2.QRCodeDetector().detectAndDecode(cv2.imread('q.png'))[0])"`.
   Or `zbarimg q.png` (optional `brew install zbar`), which also reads barcodes.
3. Partial or distorted QR: crop, scale up 4x (nearest), threshold, then decode again.

## Method: jails (Python / shell)
1. Map the filter: send single characters and keywords and note which are blocked. Record it.
2. Python: try `print(open('flag.txt').read())`, then bypasses:
   - builtins removed: `().__class__.__base__.__subclasses__()` -> find `os._wrap_close` ->
     `.__init__.__globals__['system']('sh')`.
   - words blocked: string building `'o'+'s'`, `chr(111)`, `getattr(x, 'sy''stem')`,
     unicode lookalikes (`ｅｖａｌ` normalises to `eval` in identifiers).
   - `breakpoint()` opens pdb, `help()` then `!sh` style escapes, `exec(input())` for a second stage.
3. Shell: `$0`, `${IFS}` for spaces, `?` and `*` globs (`/???/c?t /f*`), `$(printf '\x63at')`,
   `echo *` when `ls` is blocked, `read -r l < flag; echo $l`, vim/less/man `!sh`.
4. A blocked attempt is a hint about the filter, not a dead end: vary one thing at a time.

## Cheat-sheet
- `decode(s, ops=["url","base64"])`  explicit chain; `decode("file.txt")` works on a file too
- ops: base64 base32 base58 base85 ascii85 hex url html rot13 rot47 caesar:N atbash xor:KEY
  reverse binary octal decimal morse zlib gzip deflate utf16 upper lower
- `decode(s, ops=["reverse","base64"])`  reversed base64; `ops=["base64","zlib"]` compressed blobs
- `python: bytes.fromhex(h).decode()`, `base64.b85decode`, `codecs.decode(s, "rot13")`
- `xxd -r -p hex.txt out.bin`  hex text to bytes
- `python: s.encode().decode('unicode_escape')`  `\x..` and `\u....` escapes

## Don't
| Don't | Instead |
|---|---|
| Decode by hand step by step | `decode` magic, then confirm with explicit ops |
| Spam the jail with random payloads | Map the filter first, then build around it |
| Write a big interpreter from scratch | Use a known one; write only tiny ones (Brainfuck) |
| Accept garbage output as "close" | Each layer must give cleaner text or a known header |

## Done when
- [ ] Decoding chain or escape payload recorded as a fact and reproducible with one call/script
- [ ] Flag recorded with `record(kind="flag", title=..., evidence=..., confidence="observed")`

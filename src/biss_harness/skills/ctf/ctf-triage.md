---
name: ctf-triage
description: First steps for any new CTF challenge: inventory files, pick a category, load the right playbook.
---
# CTF triage

## When
- A new challenge arrives (files, a host:port, a URL or just a text blob).
- You are stuck and want to re-check what the challenge really gives you.

## Method
1. Write the facts down before touching anything:
   `notes` with challenge name, points, description text, flag format (e.g. `flag{...}`), every
   hint, every file, every host:port. Hints in the title/description are usually deliberate.
2. Run `flags` on the description text and on every file. Some easy challenges end here.
3. For each file run `triage(path)`. Look at: file type, entropy (>7.5 = compressed/encrypted),
   embedded signatures (zip/png inside something else), interesting strings, checksec, exif.
   Follow the "suggested next playbooks" line, but confirm it against the description.
4. For a text blob or odd string (or a small text file) run `decode(data)` or `decode(path)` without ops. If a candidate contains the
   flag format, run `flags` on it.
5. For a remote service: `bash: nc -v host port` (or `curl -i http://host:port/`). Read the banner
   and the first prompt; note whether it is a menu, a shell, an HTTP app or a crypto oracle.
6. Pick the category with the table below and `load_skill(<playbook>)`.
7. Make a `todo` list of 3-5 concrete hypotheses ranked by cheapness. Work the cheapest first.
8. Record every confirmed fact at once: `record(kind="fact", title=..., evidence=...,
   confidence="observed")`. Guesses go in with `confidence="inferred"`.

## Category routing
| Signal | Playbook |
|---|---|
| URL, HTTP port, source of a web app | web-ctf |
| n/e/c, ciphertext, keys, "encrypt", oracle service | crypto-ctf |
| ELF/PE with a remote port, "overflow", libc given | pwn-ctf |
| Binary or script that checks a password/key, no port | rev-ctf |
| Disk image, .E01/.dd/.img, memory dump, odd file | forensics-ctf / memory-forensics |
| Image/audio where the data looks normal | stego |
| .pcap/.pcapng | pcap-analysis |
| Person, place, photo, username to locate | osint-ctf |
| Encoded text, QR, esoteric language, restricted shell | misc-encodings |
| Log files as a CTF challenge | log-hunting (jq/rg cheat-sheet) |
| Real incident, alert, SIEM, malware sample | not a CTF: point the user to bsoc |

## Self-checks
- Same approach failed twice: stop, write down why, switch to the next hypothesis.
- A first block (403, WAF, filter, "nope") is information, not proof the lead is dead: note
  what was blocked and try a variation before discarding it.
- Before claiming a flag, re-trigger it by a different path (rerun the script from scratch,
  decode again from the raw source) and check the exact flag format.
- Context gets compacted: anything not recorded with `record` or `notes` may be lost.
  After a compaction run `record(list=true)` and `notes` to get back what you know.

## Cheat-sheet
- `file *; ls -la`  quick inventory
- `strings -n 6 f | rg -i 'flag|ctf|key|pass'`  cheap string hunt
- `xxd f | head -20`  magic bytes by eye
- `binwalk f`  embedded files
- `exiftool f`  metadata, comments, GPS
- `shasum -a 256 *`  hashes for notes and later lookups
- `python(code="...", timeout=120)`  quick scripts; raise timeout for brute force loops

## Don't
| Don't | Instead |
|---|---|
| Jump into a deep tool before reading the description | Note every hint first, they narrow the category |
| Trust triage's suggestion blindly | Cross-check with file type and description |
| Brute force a flag submission | Find the flag in data; submit once you have proof |
| Keep findings only in your head | `record` facts as soon as they are observed |
| Modify the only copy of a file | Work on a copy: `cp f work/f` |

## Done when
- [ ] Category chosen with a reason written in `notes`
- [ ] Matching playbook loaded and a `todo` list of hypotheses exists
- [ ] Every file triaged and key facts recorded (observed vs inferred)

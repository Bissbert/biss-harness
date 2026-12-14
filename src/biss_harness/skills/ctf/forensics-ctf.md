---
name: forensics-ctf
description: Forensics CTF: disk images, broken or unknown files, archives, deleted data; find the hidden flag.
---
# Forensics CTF

## When
- Given a disk image (.dd/.img/.E01/.vmdk), a damaged or unknown file, an archive, or a memory dump.
- For memory dumps load `memory-forensics`; for pcaps `pcap-analysis`; for images/audio `stego`.

## Method
1. Preserve: `shasum -a 256 evidence > evidence.sha256`, work on a copy, `chmod a-w` the original.
   `record(kind="fact", title="evidence hash", evidence=<hash>, confidence="observed")`.
2. `triage(file)`. Wrong or missing magic bytes? Compare `xxd f | head -2` with the expected
   header (PNG `89 50 4E 47 0D 0A 1A 0A`, ZIP `50 4B 03 04`, JPEG `FF D8 FF`, PDF `%PDF`) and fix
   it with `python` (write a patched copy). Re-run triage on the result.
3. Embedded data: `binwalk f` lists offsets; `binwalk -e f` extracts to `_f.extracted/`.
   Data after the end marker (PNG `IEND`, JPEG `FFD9`, ZIP end record) is a common hiding place:
   `python` to slice from the marker offset to EOF.
4. Archives: `unzip -l f.zip`, `7z l f.7z` (optional `brew install p7zip`). Encrypted zip:
   `zip2john f.zip > h; john h --wordlist=rockyou.txt`. Nested archives: loop until no archive.
5. Disk images (optional `brew install sleuthkit`):
   `mmls disk.img`  partitions and start sectors;
   `fls -r -o <start> disk.img`  file list, `*` marks deleted entries;
   `icat -o <start> disk.img <inode> > out`  pull a file, including deleted ones;
   `tsk_recover -e -o <start> disk.img outdir/`  bulk export.
   Without sleuthkit: `hdiutil attach -readonly -imagekey diskimage-class=CRawDiskImage disk.img`
   works for FAT/HFS/APFS images on macOS.
   Look at: user homes, `.bash_history`, browser profiles, Recycle Bin, `$I/$R` files, temp dirs.
6. Carving when the filesystem is broken: `binwalk --dd='.*' f` or `foremost` (optional), then
   `triage` each carved file.
7. Documents: `exiftool doc`, `unzip -l doc.docx` (OOXML is a zip: check `word/media`,
   comments, `customXml`), `olevba doc` for macros (optional `uv tool install oletools`).
8. Search everything at once: `rg -a -i 'flag\{|ctf\{' extracted/` and `flags(path)` on
   interesting files. Also try the flag format base64-encoded (`ZmxhZ3` is "flag").
9. Record each artefact found (path, inode, offset) as a fact. Before claiming the flag,
   extract it a second way (other tool or manual offset) and compare.

## Cheat-sheet
- `xxd -s 0x1000 -l 64 f`  bytes at an offset
- `dd if=f of=out bs=1 skip=<offset>`  slice from an offset
- `strings -el f`  UTF-16LE strings (Windows data)
- `fsstat -o <start> disk.img`  filesystem type and details
- `file -s disk.img`  partition table type
- `pngcheck -v f.png` (optional)  chunk errors, CRC mismatch, wrong width/height
- `qemu-img convert -O raw disk.vmdk disk.raw` (optional `brew install qemu`)  VM disk to raw
- `ewfexport` (optional, libewf)  E01 to raw

## Don't
| Don't | Instead |
|---|---|
| Mount evidence read-write | Read-only mounts or sleuthkit tools |
| Work on the original file | Hash it, copy it, work on the copy |
| Stop at the first fake flag | Check the format and the challenge story; decoys are common |
| Rely on file extensions | Trust magic bytes and triage output |
| Repeat the same carving with the same tool | Try another tool or manual offsets |

## Done when
- [ ] Evidence hash recorded before analysis
- [ ] Location of the flag (file, inode, offset) recorded as observed fact
- [ ] Flag extracted a second way and recorded with `record(kind="flag", title=..., evidence=..., confidence="observed")`

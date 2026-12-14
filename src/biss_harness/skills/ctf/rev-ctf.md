---
name: rev-ctf
description: Reverse engineering CTF: crackmes, key checkers, obfuscated scripts, bytecode; recover the flag or key.
---
# Reverse engineering CTF

## When
- A binary, APK, .pyc, .NET/Java file or obfuscated script that checks input, with no exploit target.

## Method
1. `triage(file)`: type, arch, packer hints (UPX strings, high entropy), interesting strings.
   `strings -n 6 file | rg -i 'flag|correct|wrong|key|password'` often finds the check message.
2. Packed? `upx -d file -o unpacked` (optional, `brew install upx`) when UPX strings show up.
3. Pick the tool by type:
   - ELF/PE/Mach-O: radare2. `r2 -qc 'aaa; afl' f`, `r2 -qc 'aaa; pdf @ main' f`,
     `r2 -qc 'aaa; axt @ str.Correct' f` to find who uses the success string.
     Without radare2: `strings -t x f | rg -i correct` (file offset of the string),
     `objdump -d -M intel f | rg -n '<string address>'` (who loads it; on PIE/x86-64 look for
     `lea ... [rip+...]  # <address>` comments), `objdump -d -M intel --disassemble=main f`,
     `gdb -batch -ex 'disassemble main' f`. Symbols: `nm f`; sections: `objdump -h f`.
   - Python .pyc: check the magic/version with `xxd f.pyc | head -1`; disassemble with
     `python -c "import dis, marshal; c = marshal.loads(open('f.pyc','rb').read()[16:]); dis.dis(c)"`
     using the matching Python version (`uv run --python 3.X`). PyInstaller exe: pyinstxtractor first.
   - Java/APK: `jadx` (optional, `brew install jadx`); `unzip -l app.apk`, then read smali/java.
   - .NET: `ilspycmd` (optional, `dotnet tool install -g ilspycmd`).
   - JS/PowerShell/bash obfuscation: beautify, replace `eval` with `print/console.log`, decode
     layers with `decode`. Never run it with real side effects.
4. Locate the check: compare (`cmp`, `strcmp`, `memcmp`), a loop over input bytes, a table.
   Write the transformation in `notes` as pseudo-code, one line per operation.
5. Invert it:
   - Simple byte ops (xor/add/rol): invert in `python` byte by byte.
   - Many constraints: model them in z3 (`from z3 import *`), `BitVec` per byte, `s.check()`.
   - Hash or one-way check per char: brute force per position (printable range).
   - Input compared to a decrypted constant: break after decryption and read memory instead
     (lldb for Mach-O; ELF needs docker + gdb).
6. Verify: feed the recovered input to the original program (or a faithful Python port of the
   check) and confirm the success message. Then `flags` and `record`.
7. Same reading of a function failed twice: rename variables in r2 (`afvn`) or annotate the
   objdump listing in a file, and re-derive; or switch from static to dynamic.

## Cheat-sheet
- Check `which r2` first; if missing, use the objdump/gdb/nm lines instead.
- `r2 -qc 'izz~flag' f`  all strings with "flag"
- `r2 -qc 'aaa; pdc @ sym.check' f`  rough pseudo-C
- `rabin2 -I f` (info), `rabin2 -i f` (imports), `rabin2 -z f` (data strings)
- `objdump -d -M intel f > dis.txt`  plain disassembly, then `grep`/`read_file` it
- `objdump -s -j .rodata f`  constant data (tables, encrypted strings)
- `gdb -batch -ex 'info functions' f`  function list without r2
- `lldb ./macho -o 'b strcmp' -o run`  break on compare (Mach-O only)
- z3: `s = Solver(); x = [BitVec(f"x{i}", 8) for i in range(n)]; s.add(...); s.model()`
- Ghidra is not installed: `brew install --cask ghidra` if a decompiler is truly needed

## Don't
| Don't | Instead |
|---|---|
| Run unknown binaries outside a sandbox | Static first; dynamic only for known CTF binaries |
| Read the whole binary top to bottom | Start from the success/fail strings and cross-refs |
| Guess the key from partial understanding | Write the check as code and solve it |
| Trust pseudo-C blindly | Confirm tricky lines in the disassembly |
| Keep re-reading the same function | Switch method (dynamic, z3, brute force per byte) |

## Done when
- [ ] Check algorithm written down in `notes` and its inverse in a script
- [ ] Recovered input accepted by the original program or an exact port
- [ ] Flag recorded with `record(kind="flag", title=..., evidence=..., confidence="observed")`

---
name: pwn-ctf
description: Binary exploitation CTF: checksec, find the memory bug, build a pwntools exploit, get the remote flag.
---
# Pwn CTF

## When
- An ELF (sometimes with libc/ld) and a remote host:port. Words like overflow, format, heap.

## Method
1. `triage(binary)` and `bash: checksec --file=binary`. Write down: arch, NX, PIE, canary,
   RELRO, static or dynamic. If libc is given: `strings -a libc.so.6 | rg 'GNU C Library'`.
2. This Mac cannot run Linux ELF natively. Check `bash: which docker orb` for a Linux runner:
   `docker run --rm -it --platform linux/amd64 -v "$PWD":/w -w /w ubuntu:22.04 bash`.
   Without one, analyse statically and test against the remote only.
3. Find the bug (check `which r2` first) with radare2:
   `r2 -qc 'aaa; afl' binary`  function list; `r2 -qc 'aaa; pdf @ main' binary`  disassembly.
   Without radare2: `nm binary` (symbols), `objdump -d -M intel --disassemble=main binary`,
   or `gdb -batch -ex 'disassemble main' binary` (static, no need to run it).
   Look for `gets`, `scanf("%s")`, `read` larger than the buffer, `printf(buf)`, `strcpy`,
   free without nulling, an index without bounds check. Note buffer size from `sub rsp, 0x..`
   and `lea rax, [rbp - 0x..]`. Look for a win function: `r2 -qc 'aaa; afl~win,flag,shell' binary` or
   `nm binary | rg -i 'win|flag|shell'`.
4. Pick the technique by protections:
   - No canary, no PIE, win function: ret2win (offset + address).
   - NX on, libc given: ret2libc. Leak `puts@got` via `puts@plt`, compute libc base, then
     `system("/bin/sh")` (mind 16-byte stack alignment: add a `ret` gadget).
   - Format string: `%p.%p.%p` to leak, `%N$p` to find your offset, `fmtstr_payload` to write.
   - Canary on: leak it first (format string or partial read), then overflow.
   - PIE on: leak a code pointer, subtract its offset to get the base.
   - Static binary: ROP to `execve` syscall (`ROP(elf).execve` or ROPgadget).
   - Heap (glibc version matters): tcache poisoning, double free, UAF. Check glibc version first.
5. Find the offset: `cyclic(200)` as input, read the crashing value (core in docker or the
   remote's leaked value), `cyclic_find(value)`.
6. Write the exploit in a file `x.py` with pwntools and run it with `bash: python3 x.py REMOTE`.
   Print every leak in hex and record it as a fact. Use `context.log_level = "debug"` when stuck.
7. Got a shell: `cat flag*`, run `flags`, then re-run the exploit from scratch once more to
   prove it is reliable before recording the flag.
8. Same payload failed twice: check alignment, bad bytes (`\n` for gets, `\x00` for strcpy),
   wrong libc offsets, and that you read the right number of bytes before sending.

## Cheat-sheet
- `elf = ELF("./bin"); libc = ELF("./libc.so.6"); rop = ROP(elf)`
- `p = remote(H, P) if args.REMOTE else process("./bin")`
- `p.sendlineafter(b"> ", payload); leak = u64(p.recvline().strip().ljust(8, b"\0"))`
- `rop.call("puts", [elf.got.puts]); rop.call(elf.sym.main)`  leak then return to main
- `next(libc.search(b"/bin/sh\0"))`, `libc.sym.system`
- `ROPgadget --binary bin | rg 'pop rdi'`
- `one_gadget libc.so.6` (optional, `gem install one_gadget`)
- `pwn checksec bin`, `pwn cyclic 200`, `pwn cyclic -l 0x6161616c`

## Don't
| Don't | Instead |
|---|---|
| Hardcode libc addresses from another libc | Use the given libc or identify it by leaked offsets |
| Send a payload without reading prompts | `sendlineafter`/`recvuntil` to keep in sync |
| Assume a local crash offset equals remote | Confirm with a leak or a ret2win test remotely |
| Retry the same payload hoping for luck | Change one thing, log the response |
| Flood the remote service | One connection per test, add timeouts |

## Done when
- [ ] Bug, offset and technique recorded with evidence (disassembly lines, leaks)
- [ ] Exploit works twice in a row from a clean start
- [ ] Flag recorded with `record(kind="flag", title=..., evidence=..., confidence="observed")`, `x.py` saved for the writeup

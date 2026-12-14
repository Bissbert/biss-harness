---
name: memory-forensics
description: Memory dump analysis with volatility3 (vol): processes, network, injected code, command lines, dumped files.
---
> Shared by bsoc and bctf. `logs`, `yara_scan`, `ioc` and `siem` exist in bsoc only; in bctf use the
> jq/rg/yara commands from the cheat-sheet instead. `flags` and `kind="flag"` exist in bctf only.

# Memory forensics (volatility3)

## When
- A RAM image (.raw/.mem/.vmem/.lime/.dmp) from a CTF or an incident.

## Method
1. Hash and record the dump. Identify the OS:
   `vol -f mem.raw windows.info` (Windows: build, time of capture). If that fails:
   `vol -f mem.raw banners.Banners` shows Linux/macOS kernel banners.
   Linux and macOS need a symbol file (ISF) for that exact kernel; if missing, record the banner
   and `load_skill("research-method")` to find or build one (dwarf2json). Ask the user if stuck.
2. Run long plugins as background jobs and save output to files, e.g.
   `job: vol -f mem.raw -r json windows.pslist > out/pslist.json`. Read results with `read_file`/`grep`.
3. Windows core pass (save each to `out/`):
   - `windows.pstree`  parent/child; odd parents (Word -> powershell, services.exe child named
     `svchost` in a user dir), misspelled names (`scvhost`, `lsas`).
   - `windows.cmdline`  full command lines; encoded PowerShell, download cradles, temp paths.
   - `windows.netscan`  connections and listeners; map PIDs to processes, record remote IPs (ioc in bsoc, finding in bctf).
   - `windows.malfind`  RWX regions with MZ headers or shellcode = injection candidates.
   - `windows.dlllist --pid N`, `windows.handles --pid N`  what a suspicious process loaded/opened.
   - `windows.svcscan`, `windows.registry.printkey --key "Software\Microsoft\Windows\CurrentVersion\Run"`  persistence.
   - `windows.filescan | rg -i 'flag|\.ps1|\.exe|temp'`, then
     `windows.dumpfiles --virtaddr <addr>` (or `--pid N`) to extract files.
   - `windows.hashdump`, `windows.lsadump`  credentials (CTF only or with authorisation).
4. Linux pass: `linux.pslist`, `linux.pstree`, `linux.bash` (shell history from memory),
   `linux.sockstat`, `linux.malfind`, `linux.lsof --pid N`, `linux.elfs`.
5. macOS pass: `mac.pslist`, `mac.bash`, `mac.netstat`, `mac.lsof`, `mac.malfind`.
6. Dump a suspicious process for static work: `windows.memmap --pid N --dump` or
   `windows.pslist --pid N --dump`; then `triage` and `strings` the output; `yara_scan` it with a
   rule; never run it.
7. CTF quick wins: `strings -n 6 mem.raw | rg -i 'flag\{'`, clipboard/notepad content
   (`windows.memmap --pid <notepad> --dump` then `strings -el`), console history
   (`windows.cmdline`, `windows.consoles` if available), browser processes.
8. Cross-check each finding with a second plugin (process in pslist and in netscan; injected
   region in malfind and in dlllist gaps). `psscan` vs `pslist` differences show hidden or
   exited processes.
9. Same plugin errors twice: check the OS profile/ISF, try `-vvv` for details, try the scan
   variant (`psscan`, `filescan`) which does not rely on intact lists.

## Cheat-sheet
- `vol -f mem.raw -h`  list plugins; `vol -f mem.raw windows.pslist -h`  plugin options
- `vol -f mem.raw -r csv windows.netscan > out/netscan.csv`  CSV output for `logs`/`jq`
- `vol -f mem.raw windows.psscan`  includes terminated/unlinked processes
- `vol -f mem.raw windows.envars --pid N`  environment (user, temp paths)
- `vol -f mem.raw windows.vadyarascan --yara-file rule.yar`  YARA over process memory

## Don't
| Don't | Instead |
|---|---|
| Dump everything at once into context | Save plugin output to files, grep them |
| Trust one plugin's view | Confirm with a scan variant or a second plugin |
| Run dumped executables | Static triage and YARA only |
| Guess the Linux profile | Read the banner, get the exact ISF |

## Done when
- [ ] OS and capture time recorded
- [ ] Suspicious processes, connections and injections recorded with PID and plugin evidence
- [ ] Flag or IOCs recorded; key findings confirmed by a second plugin

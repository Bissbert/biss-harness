---
name: detection-yara
description: Write a YARA rule from a sample's unique traits and test it for hits on samples and no hits on clean files.
---
# Detection: YARA rules

## When
- You have one or more samples (malware, a webshell, a CTF artefact) and need a file-based detection.

## Method
1. Collect inputs: samples in `samples/` (never executed) and a goodware set in `clean/`
   (e.g. copies of `/bin/*`, `/usr/lib/*.dylib`, or clean files of the same type: legit PHP,
   legit Office docs). More clean files = better false-positive test.
2. Pick candidate strings: `strings -n 8 sample | sort | uniq -c | sort -rn | head -100` and
   `strings -el -n 8 sample`. Good: unique paths, mutexes, typos, C2 URL patterns, PDB paths,
   custom user agents, odd format strings. Bad: library strings, compiler strings, `kernel32.dll`.
3. Check each candidate against clean files: `rg -a -l -F 'candidate' clean/` should return nothing.
4. Add a byte pattern for code if strings are weak: copy 16-32 bytes of a distinctive routine
   from `r2 -qc 'aaa; p8 32 @ <addr>' sample` (without r2: `objdump -d sample` shows bytes per
   instruction, or `xxd -s <file offset> -l 32 -p sample`), wildcard addresses/offsets with `??`.
5. Write `rules/<name>.yar`:
```yara
rule Webshell_Example_Upload
{
    meta:
        description = "PHP webshell with base64 eval and upload form"
        author = "<your handle>"
        date = "2026-01-01"
        hash = "<sha256 of sample>"
    strings:
        $php = "<?php" ascii
        $s1 = "eval(base64_decode($_POST" ascii nocase
        $s2 = "move_uploaded_file" ascii
        $s3 = "c99shell_variant" ascii wide
        $hex = { 6A 40 68 00 30 00 00 ?? ?? ?? ?? 6A 00 }
    condition:
        $php at 0 and filesize < 200KB and ($s1 or (2 of ($s2, $s3, $hex)))
}
```
6. Compile and test with `yara_scan(target="samples/", rule_path="rules/<name>.yar")`.
   Expect every sample to match. Then `yara_scan(target="clean/", rule_path="rules/<name>.yar")`: expect zero.
   CLI equivalent: `yara -s -r rules/<name>.yar samples/` (`-s` shows matched strings).
7. Tune: a clean file matches -> remove the string it hit, or require more strings, add
   `filesize` and header checks (`uint16(0) == 0x5A4D` PE, `uint32(0) == 0x464C457F` ELF,
   `uint32(0) == 0xFEEDFACF` Mach-O 64). A sample misses -> check `wide`/`nocase`, packing,
   and whether the string lives only in memory (then it is a memory rule, test on a dump).
8. Re-test both sets after every edit. Record:
   `record(kind="finding", title="YARA rule <name>", evidence="5/5 samples, 0/800 clean",
   confidence="observed", path="rules/<name>.yar")`.

## Cheat-sheet
- `yara -w -s rule.yar file`  scan, show strings, hide warnings
- `yarac rule.yar rule.yarc`  compile check
- String modifiers: `ascii wide nocase fullword xor base64`
- Conditions: `any of them`, `3 of ($s*)`, `#s1 > 5`, `$s1 in (0..1024)`, `pe.imphash() == "..."` (`import "pe"`)
- `python: hashlib.sha256(open(p,'rb').read()).hexdigest()`  hash for meta

## Don't
| Don't | Instead |
|---|---|
| Use common strings (`http://`, `cmd.exe`) alone | Combine with unique strings and header checks |
| Skip the clean-set test | Always scan a clean set and report the count |
| Write a rule that only matches one exact hash | Target traits shared by the family/variant |
| Make huge hex patterns without wildcards | Wildcard addresses and immediates with `??` |

## Done when
- [ ] Rule compiles with no errors
- [ ] All samples match, zero clean files match; counts recorded as evidence
- [ ] Meta has description, author, date and sample hash

---
name: detection-sigma
description: Write a Sigma rule for observed activity and test it against positive and negative sample events.
---
# Detection: Sigma rules

## When
- You found malicious activity in logs and want a portable detection rule for it.

## Method
1. Start from evidence, not from memory: pick 1-3 real malicious events (JSON lines) and save
   them as `tests/positive.jsonl`. Save 20+ normal events of the same type as
   `tests/negative.jsonl` (same EventID/logsource, benign activity).
2. Choose the logsource. Common pairs:
   `product: windows, category: process_creation` (Sysmon 1 / 4688),
   `product: windows, service: security` (4624, 4625...), `category: network_connection`,
   `product: linux, service: auth`, `category: webserver`.
3. Pick fields that the attacker cannot change cheaply: parent/child process pair, command line
   flags, target paths, registry keys. Avoid hashes and IPs for behaviour rules (put those in IOC lists).
4. Write `rules/<name>.yml`:
```yaml
title: Encoded PowerShell launched by Office
id: <uuid4 from python -c "import uuid; print(uuid.uuid4())">
status: experimental
description: Detects Office apps spawning PowerShell with an encoded command.
references: [https://attack.mitre.org/techniques/T1059/001/]
author: <your handle>
date: 2026-01-01
tags: [attack.execution, attack.t1059.001]
logsource: {product: windows, category: process_creation}
detection:
  parent:
    ParentImage|endswith: ['\WINWORD.EXE', '\EXCEL.EXE']
  child:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: [' -enc', ' -EncodedCommand']
  condition: parent and child
falsepositives: [Admin scripts launched from Office add-ins]
level: high
```
5. Validate: `sigma(action="check", rule_path="rules/<name>.yml")` checks required keys,
   modifiers and the condition, and lists the fields the rule uses.
6. Test on both sets: `sigma(action="test", rule_path=..., path="tests/positive.jsonl")` and the
   same with `tests/negative.jsonl`. Expected: every positive matches, zero negatives match.
   Write both counts down. A note about fields that never appear in the data means the field
   names in the rule do not match the logs (Sysmon `Image` vs ECS `process.executable`).
   Then convert for the SIEM and run it there:
   `sigma(action="convert", rule_path=..., target="splunk"|"esql"|"lucene", index=..., field_map={...})`
   and `siem(action="search", query=<converted>)`.
7. Tune: a negative matches -> add a narrow `filter_*` block (`condition: sel and not filter_x`);
   a positive misses -> check field names, case (`|contains` is case-insensitive in Sigma), and
   the path separator escaping.
8. Record the rule: `record(kind="finding", title="Sigma rule <name>", evidence="matches 3/3
   positives, 0/25 negatives", confidence="observed")` with `path=` the rule file.

## Cheat-sheet
- Modifiers: `|contains`, `|startswith`, `|endswith`, `|re`, `|all`, `|base64offset|contains`, `|cidr`
- Condition: `1 of sel_*`, `all of them`, `sel and not filter`
- `logs(path, action="top", field="Image")`  see real field values before writing selections
- ATT&CK tag format: `attack.t1059.001`, tactic `attack.execution`

## Don't
| Don't | Instead |
|---|---|
| Write a rule without sample events | Collect positives and negatives first |
| Match on a single generic field (`powershell.exe`) | Combine parent, flags and path for precision |
| Claim the rule works after a YAML check only | Show `logs` search counts on positives and negatives |
| Encode IOCs (IPs/hashes) as a behaviour rule | Keep IOCs in a list; rules describe behaviour |

## Done when
- [ ] Rule file loads as YAML with title, logsource, detection and condition
- [ ] All positives match, zero negatives match, counts recorded as evidence
- [ ] Rule has ATT&CK tags, level and false-positive notes

---
name: elastic-query
description: Hunt in Elasticsearch / Elastic Security with ES|QL and Lucene, using ECS field names (winlogbeat, filebeat, endpoint).
---
# Elastic hunting (ES|QL, Lucene, ECS)

## When
- An Elastic cluster is configured (`siem(action="status")`), or the user has Kibana Discover
  exports / `_search` responses / NDJSON (use `logs` on the file; `_source` and `hits.hits` are unwrapped).

## Method
1. Find the data: `siem(action="indexes")` lists data streams and indexes with counts
   (`logs-*`, `winlogbeat-*`, `filebeat-*`, `logs-endpoint.events.*`).
   `siem(action="fields", index="logs-*")` shows the mapping (field names and types).
2. Bound the time: pass `earliest="now-24h"` (and `latest`) to the siem tool, or in ES|QL
   `| WHERE @timestamp > NOW() - 24 hours`. @timestamp is UTC.
3. Aggregate with ES|QL first: `FROM logs-* | WHERE ... | STATS c = COUNT(*) BY field | SORT c DESC`.
   Raw rows only for a narrow slice: `| KEEP @timestamp, host.name, user.name, ... | LIMIT 50`.
4. Pivot on each finding across all data: `FROM logs-* | WHERE source.ip == "1.2.3.4" | STATS c = COUNT(*) BY event.dataset, host.name`.
5. Keep the final queries for the report.

## ECS fields that matter
- Who/where: `user.name`, `user.domain`, `source.ip`, `destination.ip`, `host.name`, `host.os.type`
- What: `event.code` (Windows event id as text), `event.action`, `event.category`, `event.outcome`
  (`success`/`failure`), `event.dataset`, `process.name`, `process.executable`, `process.command_line`,
  `process.parent.name`, `file.path`, `registry.path`, `dns.question.name`, `url.full`, `http.response.status_code`
- Winlogbeat raw: `winlog.event_id`, `winlog.event_data.TargetUserName`, `winlog.event_data.IpAddress`,
  `winlog.event_data.LogonType`, `winlog.channel`

## Queries (ES|QL)
- Brute force: `FROM logs-* | WHERE event.code == "4625" | STATS fails = COUNT(*), users = COUNT_DISTINCT(user.name) BY source.ip | WHERE fails > 20 | SORT fails DESC`
- Success after failures: `FROM logs-* | WHERE event.code IN ("4624", "4625") | EVAL f = CASE(event.code == "4625", 1, 0), s = CASE(event.code == "4624", 1, 0) | STATS fails = SUM(f), ok = SUM(s) BY source.ip | WHERE fails > 10 AND ok > 0`
- Encoded PowerShell: `FROM logs-* | WHERE process.name == "powershell.exe" AND (process.command_line LIKE "*-enc*" OR process.command_line LIKE "*FromBase64String*") | KEEP @timestamp, host.name, user.name, process.command_line`
- Rare parent/child: `FROM logs-* | WHERE event.category == "process" | STATS c = COUNT(*) BY process.parent.name, process.name | SORT c ASC | LIMIT 30`
- DNS rare domains: `FROM logs-* | WHERE dns.question.name IS NOT NULL | STATS c = COUNT(*) BY dns.question.name | WHERE c < 3`
- Text search inside ES|QL: `WHERE message LIKE "*mimikatz*"` (or `RLIKE` for regex). Strings use `==`, not `=`.

## Lucene / KQL
- `siem(action="search", language="lucene", index="logs-*", query="event.code:4625 AND source.ip:10.0.0.0/8")`
  for quick filters and full-text; no aggregation. KQL (Kibana bar) is close: `event.code : 4625 and not user.name : "svc_*"`;
  the tool takes Lucene, so translate `:` spacing and `and/or/not` to `AND/OR/NOT`.

## Read-only rule
The `siem` tool only calls `_query`, `<index>/_search`, `_cat/indices`, `_resolve/index` and `<index>/_mapping`.
No writes, deletes or cluster settings; the API key should have the read privilege only.

## Don't
| Don't | Instead |
|---|---|
| `event.code == 4625` (number) | `event.code == "4625"` (keyword) |
| Assume winlogbeat and Elastic Agent field names match | Check `siem(action="fields")` |
| Huge result sets | STATS first; `LIMIT` is added automatically, keep it small |
| Conclude absence from 0 hits | Check the index pattern, field names and time range |

## Done when
- [ ] Each claim backed by a query and its result
- [ ] Time range stated (UTC); IOCs and findings recorded

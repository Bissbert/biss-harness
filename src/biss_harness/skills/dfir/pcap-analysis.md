---
name: pcap-analysis
description: Analyse packet captures (CTF or incident): protocols, streams, files, credentials, DNS exfil, USB HID.
---
> Shared by bsoc and bctf. `logs`, `yara_scan`, `ioc` and `siem` exist in bsoc only; in bctf use the
> jq/rg/yara commands from the cheat-sheet instead. `flags` and `kind="flag"` exist in bctf only.

# PCAP analysis

## When
- A .pcap/.pcapng file, in a CTF or as incident evidence.

## Method
1. Hash the file and record it (`shasum -a 256 f.pcap`). Then `pcap(f, action="summary")`: protocol
   hierarchy, time range, packet count. Write the top protocols in `notes`.
2. `pcap(f, action="conversations")`: who talks to whom, bytes per flow. The odd one out (one external
   IP, a big upload, a rare port) is the lead. Record suspicious IPs as `kind="ioc"` (bsoc) or `kind="finding"` (bctf).
3. By protocol:
   - HTTP: `pcap(f, action="http")` for requests/responses; `pcap(f, action="extract")` exports objects (files).
     Run `triage` on each exported file.
   - DNS: `pcap(f, action="dns")`. Long or random subdomains, many TXT queries, one domain repeated =
     exfiltration or C2. Join the labels in order and `decode` them (base32/base64/hex).
   - Credentials: `pcap(f, action="creds")` for FTP/HTTP basic/SMTP/POP/IMAP/Telnet.
   - TCP/UDP payloads: `pcap(f, action="streams")`, then `pcap(f, action="follow", stream=N)` on interesting ones;
     UDP streams: `pcap(f, action="follow", stream=N, udp=True)`.
   - TLS: without keys you only get metadata (SNI, certs, JA3). With an SSLKEYLOGFILE:
     `tshark -r f -o tls.keylog_file:keys.log -Y http -T fields -e http.request.uri`.
   - SMB/FTP-DATA: `pcap(f, action="extract")` again (it handles http, smb, tftp, imf exports).
   - ICMP: payload bytes often carry data: `pcap(f, action="query", filter="icmp")`, then fields.
   - USB keyboard: `tshark -r f -Y 'usb.capdata && usb.data_len == 8' -T fields -e usb.capdata`
     and map HID usage codes (byte 2; byte 0 bit 1/5 = shift) to keys in `python`.
   - USB mouse: same with 4-byte reports; plot the relative moves to an image, `view_image`.
4. For anything else use `pcap(f, action="query", filter="<display filter>")`, e.g.
   `ip.addr==10.0.0.5 && tcp.port==4444`, `frame contains "flag"`, `http.request.method=="POST"`.
5. Run `flags(path)` on exported objects and followed streams.
6. Incident use: build a timeline of the suspicious flows (first seen, last seen, bytes), record
   each IOC (IP, domain, URL, file hash) with the packet/stream number as evidence.
7. Same filter shows nothing twice: widen it (drop the port, use `frame contains`), check for
   non-standard ports (`tshark -r f -d tcp.port==8081,http`) and IPv6.

## Cheat-sheet
- `tshark -r f -q -z io,phs`  protocol hierarchy
- `tshark -r f -q -z conv,tcp`  TCP conversations
- `tshark -r f -q -z follow,tcp,ascii,N`  follow stream N
- `tshark -r f -Y dns.qry.name -T fields -e dns.qry.name | sort | uniq -c | sort -rn`
- `tshark -r f --export-objects http,out/`  export HTTP objects
- `tshark -r f -Y 'tcp.stream eq N' -T fields -e tcp.payload | xxd -r -p > raw.bin`
- `capinfos f`  capture metadata

## Don't
| Don't | Instead |
|---|---|
| Read packets one by one in a large capture | Start with summary and conversations |
| Assume HTTP lives on port 80 only | Decode-as for odd ports, `frame contains` |
| Discard TLS traffic as useless | Record SNI/certs; look for a keylog file in the challenge |
| Trust a single extracted file | Hash it, triage it, compare with the stream bytes |

## Done when
- [ ] Relevant streams and objects identified with stream/frame numbers recorded
- [ ] IOCs recorded with `kind="ioc"` (incident) or the flag recorded with `kind="flag"` (CTF)
- [ ] Result reproduced from the raw capture by a second filter or export

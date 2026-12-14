---
name: web-ctf
description: Web CTF challenges: recon a web app, find the bug class (SQLi, SSTI, LFI, IDOR, JWT...), get the flag.
---
# Web CTF

## When
- The challenge is a URL or an HTTP port, or ships web app source (Dockerfile, app.py, index.php).

## Method
1. Recon the surface, keep raw output in files:
   `curl -sik http://T/ -o r0.txt; cat r0.txt | head -40`  headers: Server, X-Powered-By, Set-Cookie.
   `curl -s http://T/robots.txt; curl -s http://T/.git/HEAD; curl -s http://T/sitemap.xml`
   Read the HTML/JS: `rg -o 'href="[^"]+"|src="[^"]+"|/api/[A-Za-z0-9_/]+' r0.txt`.
2. If source is given, read it before poking: `grep` for `exec|eval|system|render_template_string|
   query\(|f"SELECT|pickle|yaml.load|unserialize|include|open\(`. Find where the flag lives
   (env var, /flag.txt, DB row) and trace backwards to user input.
3. Map every input: query params, form fields, JSON body, cookies, headers (Host, X-Forwarded-For),
   file uploads. Write them to `notes`.
4. Probe one class at a time, one variable at a time:
   - SQLi: `'`, `' OR 1=1-- -`, `1 AND SLEEP(3)`. Look for errors, length changes, delays.
   - SSTI: `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`. `49` in the reply means template injection.
   - LFI/traversal: `../../../../etc/passwd`, `....//....//etc/passwd`, `php://filter/convert.base64-encode/resource=index.php`.
   - Command injection: `;id`, `$(id)`, `` `id` ``, `|id`. Blind: `;sleep 3`.
   - IDOR: change ids (`/user/1` -> `/user/2`, uuid from another response).
   - JWT: split on `.`, `decode(part, ops=["base64"])` each of the first two parts; try `alg:none`,
     weak secret (`hashcat -m 16500 jwt.txt wordlist`), kid/jku injection.
   - SSRF: `http://127.0.0.1:PORT/`, `http://169.254.169.254/`, `file:///etc/passwd`.
   - XSS bot challenges: payload that sends `document.cookie` to a request bin you control.
5. Script anything repeated with `python` (requests or pwntools); print status, length and a
   short body slice so differences are visible.
6. When blocked (403/WAF/filter), it is not proof the bug is absent. Try encodings (URL, double
   URL, unicode), case changes, comments `/**/`, alternative syntax, other HTTP methods or
   another parameter that reaches the same sink. Record what is filtered.
7. Same payload family failed twice with no signal: switch bug class or input.
8. Got the flag: run `flags` on the response, then re-trigger it with a fresh session or a
   clean script before recording `record(kind="flag", ...)`.

## Cheat-sheet
- `curl -sik -X POST -H 'Content-Type: application/json' -d '{"a":1}' URL`  JSON request
- `curl -sik -b 'session=...' URL`  send cookie
- `curl -s URL --path-as-is`  keep `../` unnormalised
- `nmap -sV -p- --min-rate 2000 HOST`  other ports on the box
- `git-dumper` (optional, `uv tool install git-dumper`)  pull an exposed `.git`
- `decode(cookie)`  flask/base64/url cookie contents
- `{{config}}` / `{{''.__class__.__mro__[1].__subclasses__()}}`  Jinja2 SSTI pivots
- `sqlmap` (optional, `brew install sqlmap`)  only after a manual SQLi signal

## Don't
| Don't | Instead |
|---|---|
| Fire a scanner at the whole app first | Read source/HTML, probe inputs by hand |
| Change several things per request | One variable at a time, compare length/status |
| Give up after the first 403 | Try encodings and alternate sinks, note the filter |
| Run destructive payloads (DROP, rm) | Read-only proofs: `SELECT`, `id`, file reads |
| Attack hosts outside the challenge scope | Only the given host:port and its documented services |

## Done when
- [ ] Bug class and vulnerable input recorded with request/response evidence
- [ ] Flag re-triggered by a clean script and recorded with `record(kind="flag", title=..., evidence=..., confidence="observed")`
- [ ] Exploit script saved in the session dir for the writeup

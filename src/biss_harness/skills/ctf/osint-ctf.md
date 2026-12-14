---
name: osint-ctf
description: OSINT CTF: geolocate photos, trace usernames, domains and archived pages from public sources only.
---
# OSINT CTF

## When
- The challenge gives a photo, a username, an email, a domain or a story and asks who/where/when.

## Method
1. List every given identifier in `notes`: names, handles, dates, places, image files, URLs.
   Write the exact question (e.g. "city name in lowercase") so the answer format is right.
2. Images first: `exiftool -a -u -g1 img` for GPS, camera, timestamps, software, author.
   GPS present: convert to decimal and open
   `web_fetch("https://nominatim.openstreetmap.org/reverse?format=json&lat=..&lon=..")`.
3. No metadata: `view_image(img)` and list clues: signs and language, licence plates, road
   markings, side of the road, vegetation, architecture, shop names, phone numbers, sun position.
   Search the most unique text clue; reverse image search needs a browser, ask_user to run it
   if needed and give them the image path.
4. Usernames: check the same handle across sites by fetching profile URLs
   (`https://github.com/<u>`, `https://api.github.com/users/<u>`, `https://www.reddit.com/user/<u>/about.json`).
   On GitHub look at public repos, commit emails (`https://api.github.com/users/<u>/events/public`)
   and gists.
5. Domains: `web_fetch("https://crt.sh/?q=<domain>&output=json")` for subdomains;
   `dig +short <domain> any`, `dig TXT <domain>`, `whois <domain>`.
6. History: `web_fetch("http://archive.org/wayback/available?url=<url>")`, then the snapshot URL;
   CDX list: `http://web.archive.org/cdx/search/cdx?url=<url>&output=json&limit=50`.
   Deleted posts and old page versions often hold the flag.
7. Every lead gets a confidence: `record(kind="fact", ..., confidence="observed")` when a source
   shows it directly, `inferred` when you concluded it. Keep the source URL as evidence.
8. Before answering, confirm with a second independent source (e.g. street view landmark plus
   a business listing, or two profiles linking each other).
9. A site blocks automated fetch (403, captcha): try its API, an archive copy or another mirror
   before dropping the lead; if it truly needs a browser, ask_user.

## Cheat-sheet
- `exiftool -n -GPSLatitude -GPSLongitude img`  decimal GPS
- `exiftool -DateTimeOriginal -OffsetTime img`  local capture time
- `https://overpass-turbo.eu`  map feature queries (describe the query to the user if needed)
- `https://crt.sh/?q=%25.<domain>&output=json`  wildcard certificate search
- `dig +short MX <domain>`, `dig +short NS <domain>`
- `decode(text)`  usernames and bios sometimes hold base64/hex

## Don't
| Don't | Instead |
|---|---|
| Contact, log in as or interact with real people | Passive lookups of public data only |
| Go beyond the challenge's subject | Stay on identifiers the challenge gives you |
| Answer from one weak clue | Confirm with a second independent source |
| Paste personal data of real people into notes needlessly | Keep only what answers the question |
| Drop a lead after one blocked fetch | Try API, archive copy or ask_user for a browser check |

## Done when
- [ ] Answer matches the requested format exactly
- [ ] Two independent sources recorded as evidence (URLs, exif fields)
- [ ] Flag/answer recorded with `record(kind="flag", title=..., evidence=..., confidence="observed")`

# Changelog

All notable changes to ProxyHive. Versions follow [Semantic Versioning](https://semver.org/).

## 1.1.0

- **Link builder** in the Pool & API tab: pick what you want (one proxy, a list, or a count) with buttons for type, anonymity, speed, countries (only these, or everything except these), ports, login, download speed, order and format. The link, the number of matching proxies and ready code (curl, Python, PowerShell, JavaScript) update as you click, and *Try it now* shows the answer.
- **Speed quick filters** in the Results toolbar: Under 1 s, Under 3 s, Under 5 s.
- Pool API: new filters `exclude_country`, `port`, `auth`, `search`, comma separated `type` (for example `http,socks5`), new `sort` (best, fastest, speed, newest, random), `strategy=next` (take turns), and `format=hostport|csv|proxychains` next to `json|text`.

## 1.0.1

- Much lower CPU use while scanning: the moving stripes on the progress bars no longer repaint every frame (the dashboard's main thread went from about 30% to about 11% of a core during a scan, and idle is now near zero).
- The dashboard stops drawing while its window is minimized or covered, and catches up when you come back.
- The live-update stream sends less: it only sends when something changed, and slower while idle. Pool statistics are reused for a second instead of being recounted on every update.
- README: note about VPN clients in TUN mode (they capture the scan's connections and can use a lot of CPU).

## 1.0.0

First release.

- Desktop app window (Edge WebView2) with ProxyHive icon; portable one-file `ProxyHive.exe` that keeps all data next to itself. Browser mode with `--server`.
- Streaming scan pipeline: scrape, port probe and verify at the same time; second-chance pass; measured default speed settings.
- Checks: HTTPS through the proxy, latency, exit IP and country, anonymity level, optional speed test, HTTP-only fallback, extra target sites.
- Parser for `ip:port`, `scheme://`, `user:pass@host`, `host:port:user:pass`, CIDR ranges, HTML tables and JSON.
- Persistent scored pool with a local API for your own scripts.
- Local gateway: use any proxy (or the pool, with rotation) to change your IP, optionally through the Windows system proxy with safe restore.
- Site check, import of your own proxies, saved files with re-check, scan history, offline city/ASN lookup, in-app Guide.
- Export as lists, proxychains, PAC, CSV, JSON or a custom template.
- Terminal scanner with the same engine.

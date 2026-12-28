# EdgeProbe — Live Edge API Profiler, Security Header Auditor & JSON Diff Workbench

**Live App:** [https://edgeprobe-svb.gabrielvalle.workers.dev](https://edgeprobe-svb.gabrielvalle.workers.dev)  
**Silicon Valley Buildathon** submission (`$500` Cash Track — Open Ended).

EdgeProbe runs directly on **Cloudflare Workers** so developers can profile any public `https://` API from the edge in one click: measuring sequential cold-vs-warm latency, auditing security headers (`A+` to `F`), previewing responses safely, and recursively diffing two live JSON endpoints side by side — with **zero storage** and strict **SSRF protection**.

## Features
- **Live Edge Probe (`POST /api/probe`):** Executes 2–5 sequential HTTPS probes from the Worker edge PoP, separating Run 1 cold-start variance from warm runs and rendering a crisp custom SVG latency waterfall with median & p95 lines.
- **Security Header Auditor:** Weighted scoring (`0–100`, grades `A+` to `F`) across HSTS, CSP, X-Content-Type-Options, X-Frame-Options / CSP `frame-ancestors`, Referrer-Policy, Permissions-Policy, Cache-Control, and CORS.
- **Recursive JSON Structural Diff (`POST /api/diff`):** Probes two live URLs in parallel and surfaces every `added`, `removed`, `changed`, and `type_changed` path alongside latency winner, security winner, and payload byte delta.
- **Strict SSRF Guard:** Blocks `http://`, `localhost`, `127.*`, `10.*`, `172.16–31.*`, `192.168.*`, `169.254.*`, `[::1]`, `.local`, and `.internal` hosts before opening any connection.
- **Developer Snippets:** Instant 1-click copy for `cURL` and JavaScript `fetch()`.

## What Changed After First Tests
1. **Non-JSON Graceful Fallback:** HTML/plain-text responses now fall back safely to a 12 KB raw preview.
2. **Modern Header Nuances:** Credits CSP `frame-ancestors` for clickjacking protection and distinguishes wildcard CORS on public read APIs.
3. **8-Second Timeout Guard:** Explicit `AbortController` per probe run prevents hung upstream sockets.

## Local Verification
```bash
npm install
npm run typecheck
npm test
```

## AI Tool Disclosure
AI coding and design assistance (**Antigravity / Gemini**) was used during the build window to scaffold TypeScript modules, write automated Node tests, craft the dark workbench UI/SVG charts, and generate voiceover narration (`edge-tts`) for the demo video. All probes, timings, security audits, and JSON diffs execute live on Cloudflare Workers against real public APIs.

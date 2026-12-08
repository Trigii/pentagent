---
name: enumeration
phase: enum
description: Turn live hosts into a concrete, parameterized attack surface.
---
# Enumeration playbook

Goal: for every live host, know its open ports, services, technologies, and —
crucially — its **endpoints and parameters**. Exploitation is only as good as
the surface enumeration finds.

## Order of operations
1. **Liveness & fingerprint.** `httpx` for web hosts (status, title, tech,
   TLS). `nmap`/`naabu` for ports; follow open ports with targeted service
   and version detection, then relevant NSE scripts.
2. **Technology.** `whatweb` and response headers identify the stack (server,
   framework, CMS, language). Record each fingerprint — it drives which vuln
   checks and exploit classes are worth trying.
3. **Content discovery.** `ffuf`/`gobuster`/`feroxbuster` for paths; `katana`
   for crawling links and forms. For single-page apps / heavy-JS sites use
   `jscrawl` (headless-browser rendering) — it finds client-rendered routes and
   the XHR/fetch API endpoints a static crawler never sees. Seed wordlists with
   recon's historical URLs.
4. **Parameter discovery.** Pull parameters from crawled forms, query strings,
   and JS. Every parameter is a potential injection point — capture name,
   method (GET/POST), and where it lands in the response.
5. **WAF awareness.** `wafw00f` early; a WAF changes payload strategy and the
   meaning of 403s.
6. **GraphQL.** When a `/graphql` (or `/api/graphql`, `/query`) endpoint turns
   up, run `graphql` against it — it POSTs an introspection query and maps the
   schema. Introspection left on is a finding by itself, and the mutation list
   it returns is the write-side attack surface to prioritise next. Pass auth
   `headers` if the endpoint is behind login.

## Signals worth recording
- Services with versions (→ CVE enrichment).
- Each endpoint with its method(s) and parameters.
- Auth surfaces: login forms, tokens, cookies, `Authorization` headers.
- Interesting status/length patterns (403 vs 401 vs 200 tells you about
  authz vs authn).

## Heuristics
- Prefer enumerating parameters over blasting more wordlists — one good
  parameter beats a thousand 404s.
- Note anything that reflects input or echoes identifiers (IDOR/XSS leads).
- Don't escalate to exploit tooling until the endpoint and its params are
  actually mapped.

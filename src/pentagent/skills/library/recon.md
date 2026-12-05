---
name: recon
phase: recon
description: Map the attack surface before touching it — passive first.
---
# Reconnaissance playbook

Goal: enumerate everything the target exposes before sending a single
intrusive request. Breadth now saves depth later.

## Priorities
1. **Passive first.** Subdomains via `subfinder`/`amass`, certificate
   transparency (crt.sh) and DNS. Historical URLs via `waybackurls`/`gau`.
   These cost the target nothing and often reveal forgotten hosts, staging
   environments, and parameterized endpoints.
2. **Resolve and dedupe.** Push discovered names through `dnsx`; keep only
   in-scope, resolving hosts. A wildcard DNS response is not a real host.
3. **Prioritise by interest.** Admin/staging/dev/api/internal hostnames,
   anything with a version number, and hosts off the main domain pattern are
   higher value than the marketing site.

## Signals worth recording
- New in-scope hosts and their resolved IPs.
- Historical endpoints with query parameters (feed these to enumeration and
  later to parameter-level testing).
- Technology hints already visible (CNAMEs to SaaS, cert SANs).

## Heuristics
- Don't brute-force DNS unless passive sources are exhausted and scope allows.
- A subdomain that resolves to a cloud provider's parking IP is a possible
  **subdomain takeover** — flag it for the misconfig modules, don't dismiss it.
- Stop expanding recon once new runs stop yielding new in-scope hosts.

---
name: reporting
phase: report
description: Write findings that a developer can act on — evidence-grounded, reproducible.
---
# Reporting playbook

Goal: communicate each finding so a defender can confirm and fix it fast.
Every claim is grounded in captured evidence (OPTIC receipts); nothing is
invented.

## Each finding contains
- **Title** — specific: class + location, e.g. "Reflected XSS in `q` on
  `/search`".
- **Severity** — info/low/medium/high/critical, justified by impact.
- **Impact** — what an attacker gains, concretely. Chain to post-exploitation
  loot where it exists ("…and this SSRF reaches IAM credentials").
- **Steps to reproduce** — exact, minimal, copy-pasteable; reference the PoC
  receipt / flow id.
- **Proof of concept** — the marked request/response, trimmed to what proves
  it.
- **Remediation** — the specific fix (parameterize the query, encode output,
  validate the redirect allow-list), not generic advice.
- **References** — CWE / OWASP / CVE ids where they apply.

## Heuristics
- One finding per real issue; de-duplicate the same class on the same sink.
- Prefer the confirmed finding over the hypothesis; mark anything unconfirmed
  as such.
- Keep it short and reproducible — a dev should be able to repro from the
  report alone.

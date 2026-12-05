---
name: vuln-analysis
phase: vuln
description: Find probable vulnerabilities cheaply before committing to exploitation.
---
# Vulnerability analysis playbook

Goal: convert the enumerated surface into a ranked list of *probable*
vulnerabilities, using low-cost checks and evidence, before any heavy
exploitation.

## Approach
1. **Templated scanning.** `nuclei` with technology-appropriate templates;
   `nikto` for web servers; `wpscan`/`trivy`/`testssl` where the stack fits.
   Scope templates to the fingerprints enumeration found — don't run the
   world against everything.
2. **CVE correlation.** For every service+version, check known CVEs. A
   version behind on a public CVE with a known exploit is a high-priority
   lead.
3. **Reason from evidence.** Reflected input → XSS/template-injection lead.
   SQL-ish errors → SQLi lead. User-controlled URLs/redirects → SSRF/open
   redirect. Numeric identifiers in paths → IDOR. Record each as a
   *hypothesis* with the concrete signal that raised it.

## Signals worth recording
- Confirmed-by-scanner findings with their evidence.
- Hypotheses with the exact header/param/response that suggests them.
- Severity and a rough confidence, so the planner can prioritise.

## Heuristics
- A scanner hit is a lead, not a confirmation — exploitation confirms it.
- Prefer cheap discriminators first: error-diff, length-diff, reflection,
  time-diff. Save intrusive tooling for leads that survive those.
- De-duplicate: the same class on the same parameter is one lead.

# pentagent

An AI-assisted penetration-testing agent for **authorized** offensive security
work: bug bounty programs, vulnerability disclosure programs, sanctioned
penetration tests, CTFs, and lab environments you own.

> **Authorized use only.** This tool refuses to start without a filled-in
> `scope.yaml` and an explicit `--i-have-authorization` flag. Running it
> against targets you do not have written permission to test is illegal in
> most jurisdictions and is explicitly outside the design envelope of this
> project. You are responsible for compliance.

## Ethics & legal

pentagent is published as a research and defensive-tooling project. By using,
forking, or distributing it you agree to the following:

1. **Written authorization is mandatory.** You will only run pentagent
   against systems for which you hold explicit written permission from the
   asset owner (e.g. a published bug-bounty program scope, a signed
   engagement letter, your own lab, or a CTF). Verbal agreements are not
   sufficient.
2. **Respect program rules.** Many bug-bounty programs forbid active
   exploitation, automated scanning, fuzzing, or DoS-adjacent activity.
   Configure `session.mode: safe` and enable/disable tools accordingly. Read
   the program policy before each run.
3. **Stay in scope.** `scope.yaml` is the source of truth. `ScopeGuard`
   rejects out-of-scope targets before any tool is spawned; do not try to
   bypass it.
4. **Preserve audit integrity.** Every run produces a hash-chained
   `audit.jsonl`. Do not edit it. Use `pentagent verify-audit` to confirm
   a session before sharing results.
5. **No offensive weaponization.** This project is not intended to be a
   launchpad for unauthorized access, credential stuffing, mass scanning,
   or attacks on infrastructure you do not own. Contributions that move in
   that direction will not be accepted.

Unauthorized testing is illegal under, among others, the U.S. Computer Fraud
and Abuse Act (CFAA), the UK Computer Misuse Act, the EU NIS2 Directive, and
analogous statutes in most jurisdictions. The authors disclaim all liability
for misuse.

## Highlights

- **Iterative pentest loop** — recon → enumerate → analyze → hypothesize →
  exploit → validate → store → iterate. The loop is recursive and driven by
  the current knowledge graph.
- **Hybrid planner** — a deterministic heuristic planner produces candidate
  actions from the graph; an LLM re-ranks them and may propose up to 3
  extra actions from a closed tool vocabulary. If the LLM fails or is
  disabled, the heuristic plan runs alone.
- **Typed knowledge graph** — SQLite-backed store of Hosts, Services,
  WebApps, Endpoints, Parameters, Evidence, Findings, Hypotheses with
  natural-key deduplication.
- **Structural safety** — `ScopeGuard` sits between every planner action
  and the executor. All activity is written to a hash-chained `audit.jsonl`
  that `pentagent verify-audit` can validate.
- **Pluggable tools** — recon (subfinder, amass, dnsx, waybackurls, gau),
  enumeration (httpx, nmap, naabu, ffuf, gobuster, katana, jscrawl, whatweb,
  wafw00f, arjun), vuln (nuclei, nikto, testssl) and exploitation (sqlmap,
  hydra) out of the box. `jscrawl` renders JS in headless Chromium (Playwright)
  to find SPA routes and XHR endpoints static crawlers miss. Add one by writing
  a `Tool` subclass and decorating it with `@register_tool`. New tools are
  default-disabled in config — enable the ones whose binaries you have.
- **Multi-model** — Anthropic, OpenAI, free / low-cost hosted suites
  (DeepSeek, OpenRouter, Groq, Together, Fireworks, Mistral, xAI — named by
  preset, so base URL / key env / default model are filled in), and any
  OpenAI-compatible local server (Ollama, vLLM, LM Studio). Per-task routing
  plus a failover chain in `config.yaml`, so you can run entirely on free
  models and roll over when one rate-limits.
- **Report-ready output** — `report.md` and `report.json` generated from
  the graph, with LLM-enriched impact / PoC / remediation when available.

## Layout

```
ai-pentest-agent/
├── ARCHITECTURE.md        — full system design
├── WALKTHROUGH.md         — end-to-end example run
├── config/
│   ├── config.example.yaml
│   └── scope.example.yaml
├── pyproject.toml
├── requirements.txt
└── src/pentagent/
    ├── cli.py             — typer CLI (run, report, verify-audit, list-tools)
    ├── config.py          — pydantic settings
    ├── safety/            — Scope, ScopeGuard, RateLimiter, AuditLog
    ├── llm/               — Anthropic / OpenAI / local adapters
    ├── memory/            — models + SQLite KnowledgeStore
    ├── tools/             — Executor + tool wrappers (nmap, httpx, ...)
    ├── parsers/           — tool-specific output parsers
    ├── strategy/          — heuristics + LLM planner + actions
    ├── prompts/           — system / planner / analyzer / reporter prompts
    ├── reporting/         — Markdown + JSON report generator
    ├── orchestrator/      — the controller loop
    ├── optic/             — OPTIC MCP client + PoC sender (receipt path)
    ├── analyst/           — distils OPTIC evidence (DB1) → knowledge graph (DB2)
    ├── exploit/           — active per-endpoint probe loop (PoCs via OPTIC)
    ├── postexploit/       — modular post-exploitation (chain confirmed findings)
    ├── misconfig/         — security-header / CORS / subdomain-takeover checks
    ├── api/               — OpenAPI/Swagger ingestion → graph endpoints
    └── skills/            — editable markdown playbooks + agent definitions
```

## Authenticated scanning

Give the agent credentials and every tool request *and* every OPTIC probe goes
out authenticated — so it tests the app as a logged-in user. Set them under
`auth:` in config (prefer `*_env` for secrets):

```yaml
auth:
  bearer_env: PENTAGENT_BEARER       # Authorization: Bearer <token>
  cookie: "session=abc; csrf=xyz"    # raw Cookie header
  headers: {"X-Api-Key": "..."}      # any extra headers
```

The credentials attach to httpx, nuclei, ffuf, gobuster, katana, arjun and
sqlmap (sqlmap via `--cookie`), and to the active/post-exploitation probes.
They are kept out of the audit log.

## Importing an API spec

An exposed OpenAPI/Swagger document is the richest attack-surface map there is.
Ingest one into a session to materialise every path, method and parameter as a
testable endpoint:

```
pentagent import-openapi <session-dir> ./openapi.json
pentagent import-openapi <session-dir> https://api.example.com/openapi.json
```

## Skills & agents

The agent's pentesting know-how lives as **editable markdown**, not hard-coded
prompts:

- `skills/library/*.md` — one playbook per phase (recon, enumeration,
  vuln-analysis, web-exploitation, post-exploitation, reporting). The LLM
  planner is handed the playbook for the phase it's working, so it reasons like
  a specialist with that methodology in context.
- `skills/agents/*.md` — a role definition per specialist (controller,
  enumerate, exploit, post-exploit, correlate).

Each file has optional front matter (`name`, `phase`/`role`, `description`).
Tune the agent's behaviour by editing text — add a file and it's picked up, no
code change. Browse them with:

```
pentagent skills                     # list all
pentagent skills --show web-exploitation
```

## Install

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e .[anthropic,openai]
```

External binaries must be on `PATH`: `nmap`, `httpx`, `subfinder`, `amass`,
`ffuf`, `gobuster`, `nuclei`, `sqlmap`, `nikto`, `katana`. Missing tools
simply cannot be scheduled; the executor detects their absence at spawn
time and logs an `exec_rejected/binary_missing` audit event.

## Quickstart (one command)

The simplest way in — no config files:

```bash
export ANTHROPIC_API_KEY=sk-ant-...        # optional; without it, heuristics only
pentagent auto -t https://example.com --i-have-authorization
```

`auto` builds scope and settings in memory (core tool set enabled) and runs the
full loop. Add `--profile fast|deep`, `--ctf` (lab/HTB boxes you own), or
`--no-llm`.

For a repeatable engagement, generate a scope file once, then `run` it:

```bash
pentagent init-scope -t example.com -t '*.example.com' \
    --by "Jane (AppSec)" --source "pentest SOW #42"
pentagent run -s config/scope.yaml -t https://example.com --i-have-authorization
```

## Minimal usage (full control)

```bash
cp config/config.example.yaml config/config.yaml
cp config/scope.example.yaml   config/scope.yaml

# 1. Edit scope.yaml — fill program_name, authorized_by, authorized_on,
#    authorization_source, operator, include, exclude, aggressive_opt_in.

export ANTHROPIC_API_KEY=sk-ant-...

pentagent run \
    -c config/config.yaml \
    -s config/scope.yaml \
    -t https://api.example.com \
    --i-have-authorization
```

## Without an LLM

```bash
pentagent run -t ... --no-llm --i-have-authorization
```

The agent uses only the heuristic planner; the reporting step falls back
to deterministic sections (no LLM-written impact/PoC/remediation blocks).

## Verifying a session is intact

```bash
pentagent verify-audit -s runs/2026-04-18_12-00-00_abc123
```

## OPTIC integration (ARTEX mode)

pentagent can route its HTTP actions through [OPTIC](https://github.com/Trigii)
— a passive-analysis intercepting proxy — so that **every request it makes is a
proof-of-concept first and a request second**, and nothing it does to the
target happens off the record. This is the "keeps its receipts" property: each
action is crafted with OPTIC's `add_poc`, replayed through the proxy carrying an
`X-Optic-PoC` marker, captured and correlated by OPTIC, and read back for a
verdict — so OPTIC's store is a complete, replayable log of what the agent did.

```bash
pentagent run -t https://api.example.com -s config/scope.yaml \
    --i-have-authorization --mode aggressive \
    --optic --auto-send full
```

Enable it in `config.yaml` under `optic:` (see `config/config.example.yaml`) or
with `--optic` / `--auto-send`. Requires the extra: `pip install pentagent[optic]`,
plus a running OPTIC MCP server (`transport: http` at `mcp_url`, or `stdio`) and
its proxy (`send.proxy_url`).

What it adds:

- **Receipt path** — `pentagent/optic/` wraps OPTIC's MCP tools and a `PocSender`
  that replays each PoC through the proxy under guardrails (scope re-check, rate
  limit, concurrency cap, per-run request budget, kill switch, marker guarantee).
- **Two-tier memory** — OPTIC's store is the raw evidence tier (DB1); an
  **analyst** distils its findings into pentagent's knowledge graph (DB2), which
  the controller reads each iteration so token cost stays flat as evidence grows.
- **Controller + specialists** — the loop dispatches each iteration to the
  specialist that owns the current phase (enumerate / exploit / post-exploit;
  correlate is the analyst).
- **Active exploitation** — in `aggressive`/`ctf` mode the exploit specialist
  runs a per-endpoint probe loop (parameter discovery → marked, non-destructive
  payloads per vuln class → objective response evaluation), every probe a PoC
  with a receipt. Confirmed issues are filed in OPTIC and distilled to DB2.

### Autonomy & the kill switch

`auto_send: full` lets the agent send every in-scope PoC with no per-action human
gate. Autonomy stays bounded and auditable: **scope is enforced twice** (OPTIC
refuses out-of-scope PoCs at `add_poc`, and the sender re-checks before every
send), traffic is **rate/budget-limited**, and a **kill switch** halts sending at
once — either create the kill-switch file in the session dir, or:

```bash
pentagent stop runs/<session-id>
```

`auto_send: safe` instead sends only idempotent/read PoCs and queues
state-changing ones for review.

## Future extensions

See ARCHITECTURE.md §9 — Active Directory, cloud, containers, exploit dev,
authenticated crawler via headless Chromium, multi-operator Redis-backed
graph, HITL approval gate for aggressive mode.

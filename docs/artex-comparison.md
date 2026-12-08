# ARTEX (BaaRai/ARTEX) vs. our pentagent-based ARTEX

A study of the public ARTEX project to inform our build. Treat the upstream
repo as reference material, not as a spec to copy verbatim.

## What ARTEX is

A self-hosted, autonomous web-pentest platform written in **Go (server/agent)
+ React/TypeScript (web UI)**, shipped as Docker Compose (server, worker,
egress-proxy, Postgres). The agent runs an **event-driven planner/worker
engine** over a **dual-graph** model:

- **Asset graph** (shared across tasks): the source of truth for
  `root_domain → subdomain → ip → service → app → endpoint`, deduplicated by
  the program.
- **Exploration graph** (per task): `goal / intent / fact / finding / hint`
  nodes joined by `spawns / derived_from / yields / proves` edges — a lineage
  chain. *Anchors* link exploration nodes to assets, which powers per-asset
  **test-coverage** views.

A graph change wakes the planner, which dispatches intents; workers claim one
intent, execute real tools through a **recording MITM proxy** (`:8788`, with a
generated CA) so every Bash/HTTP call is traced and bindable to a finding, then
write facts/assets/findings back. A per-task **todolist** persists across
wake-ups so multi-step chains (injection → creds → lateral) run in order.
Workers can search each other's traces.

## LLM backend & Anthropic support

**ARTEX supports an Anthropic API key directly.** From `.env.example`:

```
ANTHROPIC_API_KEY=
OPENAI_API_KEY=
ARTEX_LLM_PROVIDER=
ARTEX_LLM_MODEL=
ARTEX_LLM_BASE_URL=
ARTEX_LLM_PROXY=
ARTEX_LLM_PRIVATE_ENDPOINTS=   # allow reaching a local model server
```

- Providers are configured by key/env **or in the UI** (System → LLM). Request
  format is `"anthropic" | "openai"` (`llmpool/pool.go`), so Anthropic-native
  and OpenAI-compatible endpoints (incl. local servers via `BASE_URL`) both work.
- **Multi-provider worker rotation**: a task can hold an ordered *LLM config
  chain* of profiles; rotation assigns successive intents A, B, A, B across
  providers, with ordered failover when one is exhausted/refuses.
- It explicitly treats provider **content/safety refusals** (e.g. OpenAI
  `cyber_policy`, `content_policy_violation`) as failover triggers — a different
  model is tried rather than failing the task.

**Our pentagent already works with an Anthropic key**, by the same model:
`src/pentagent/llm/anthropic_client.py` wraps the official `anthropic` SDK; the
key is read from an env var named in config (`routing.<role>` → provider →
`api_key_env`, default `ANTHROPIC_API_KEY`). We also have `openai_client.py` and
`local_client.py` (OpenAI-compatible `base_url`, e.g. Ollama). So to "run it with
an Anthropic key": `pip install -e ".[anthropic]"`, `export ANTHROPIC_API_KEY=…`,
point the chosen role's provider at `anthropic` in settings.

**Gap vs. ARTEX:** we route per *role* (planner/analyst/etc.) but have no
ordered failover chain or safety-refusal-aware rotation across providers. That
is a worthwhile future increment, not in the current build order.

## How the two compare

| Dimension | ARTEX | our pentagent |
| --- | --- | --- |
| Language / shape | Go + React, Docker Compose, Postgres | Python, single CLI (Typer/Rich), SQLite |
| Interface | Full web UI (tasks, findings, sessions, graphs, traffic, chat) | CLI; one-shot `status` snapshot |
| Engine | Event-driven planner/worker, dual graph | Phase-driven orchestrator + specialists |
| Evidence | Recording MITM proxy, CA-verified, bound to findings | OPTIC receipt path + hash-chained `audit.jsonl` |
| Audit | DB + activity log | **Tamper-evident hash chain** (a real edge) |
| LLM | Anthropic/OpenAI/local, UI config, multi-provider rotation | Anthropic/OpenAI/local, per-role routing |
| Scope enforcement | egress proxy + scope | `ScopeGuard` pre-exec gate |

### Worth copying / adapting (ranked)
1. **Live monitoring interface** — their biggest UX win. We already have the
   data (`knowledge.db`, `audit.jsonl`, report artifacts); a live-refreshing
   dashboard over it is the highest-value, lowest-risk copy. *(Build-order PR.)*
2. **Evidence bound to findings via a recording proxy** — we already have the
   OPTIC proxy-replay path; binding a captured request/response to a finding as
   first-class evidence is a natural extension.
3. **Exploration-graph lineage** (`derived_from / yields / proves`) — our
   findings/hypotheses are flatter; lineage edges would make chains explainable.
4. **Multi-provider LLM chain with refusal-aware failover.**
5. **Per-asset test-coverage view** — "what did we actually touch."

### Where we are already ahead / deliberately different
- **Hash-chained audit** ("keeps its receipts") is stronger tamper-evidence
  than ARTEX's DB log — our core differentiator; keep it central.
- **OPTIC integration** for request analysis is ours, not theirs.
- Python CLI is lighter to run than a 4-container Compose stack; we should not
  adopt their full web/Postgres/worker topology. A **local read-only dashboard**
  (TUI now, optional small web view later) gives the ARTEX feel without the ops
  weight.

## Interface: where it fits in the build order

Recommend slotting the monitoring interface as **PR 3** (after audit redaction
and web-form hydra), built as a **live Rich TUI** `pentagent monitor <session>`
that reuses the existing `status` data sources and refreshes while a run is in
flight — modular, no new runtime deps, on the OPTIC/receipt path. A small
static-HTML or web dashboard can follow later if wanted.

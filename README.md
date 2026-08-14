# Compliance Toolkit

Platform-agnostic compliance automation: one normalized domain model
(monitors, findings, people, controls), pluggable providers for **Vanta**
and **Drata**, and reports designed to run headless — in CI, in cron, or
behind an MCP server for AI agents.

Built as a portable, from-scratch distillation of patterns I've used running
ISO 27001 / SOC 2 programs day to day. The compliance platform is the system
of record, but the recurring work wants to live in code, versioned and
scheduled like everything else.

## Why

Compliance platforms are excellent system-of-record UIs and mediocre
automation surfaces. Every team ends up hand-rolling the same four things
against whichever platform they bought:

1. **"What's failing right now?"** — a posture digest for standups and Slack.
2. **"What's been failing longer than policy allows?"** — SLA enforcement
   with teeth, not a dashboard nobody opens.
3. **"Who has access to what, on a worksheet an auditor will accept?"** —
   quarterly access-review evidence.
4. **"What did our posture look like on March 3rd?"** — history, which most
   platforms only sell as an enterprise feature.

This toolkit implements those four against a small provider interface instead
of a vendor SDK, so switching platforms — or running two in parallel during a
migration — is a config change, not a rewrite.

## Architecture

```
                       ┌────────────────────────┐
  Vanta  ──────────▶   │      providers/        │
  Drata  ──────────▶   │  (translate once into  │
  <your platform> ─▶   │   the domain model)    │
                       └───────────┬────────────┘
                                   │  Monitor · Finding · Person · Control
                    ┌──────────────┼───────────────┬──────────────┐
                    ▼              ▼               ▼              ▼
                 posture         sla          access-review    export
               (digest)     (CI gate, exit 1)  (CSV evidence)  (JSONL
                                                               snapshots)
                    └──────────────┴───────┬───────┴──────────────┘
                                           ▼
                              CLI (`ctk`) · MCP server
```

Design rules:

- **Read-only core.** The toolkit never mutates platform state. Writes
  (closing findings, accepting risks) belong behind human review, and the
  credentials you hand this tool should reflect that.
- **Translate once.** Each provider maps its API into the domain model in
  small per-entity helpers; every report is provider-blind. Schema drift in a
  vendor API is a one-function fix.
- **Reports are exit codes.** `ctk sla` fails the pipeline when findings
  breach policy — a scheduled green run *is* the evidence trail.
- **History is cheap.** Snapshots are hive-partitioned JSONL
  (`snapshot_date=YYYY-MM-DD/`), queryable directly from DuckDB, BigQuery, or
  Athena. No warehouse required to start.

## Quickstart

```bash
uv sync
cp .env.example .env        # fill in one provider's read credentials
set -a; . ./.env; set +a

uv run ctk posture
uv run ctk sla                       # exit 1 if anything is past SLA
uv run ctk access-review --system okta --out review.csv
uv run ctk export --out snapshots/
```

### `ctk posture`

```
42 monitors · pass rate 92.5%
  failing         3
  in_progress     1
  not_applicable  1
  passing         37

Failing, worst first:
  [critical] Production DB publicly accessible · 1 resources
  [    high] Employee laptops encrypted · 3 resources
  ...
```

### `ctk sla` — SLA as code

Default policy: critical 14d · high 30d · medium 90d · low 180d, overridable
per run (`--sla critical=7,high=21`). Non-zero exit on breach means a
scheduled CI job doubles as continuous SLA enforcement.

```
1 finding(s) past SLA · 5 on track · 2 with no first-seen date
  [critical] openssl heap overflow — 40d old, SLA 14d (26d overdue) · api-gateway · CVE-2026-0001
```

### `ctk access-review`

Scaffolds the quarterly access-review worksheet from the platform's people
data: one row per person, blank reviewer/decision columns, inactive people
sorted to the top (those are the rows that matter). Fill it in, attach it as
evidence.

### `ctk export`

Everything the provider exposes, as date-partitioned JSONL. Point DuckDB at
it and posture history becomes SQL:

```sql
SELECT snapshot_date, count(*) FILTER (status = 'failing') AS failing
FROM read_json_auto('snapshots/*/monitors.jsonl')
GROUP BY 1 ORDER BY 1;
```

## MCP server

`compliance_toolkit.mcp_server` exposes the same reports as read-only
[MCP](https://modelcontextprotocol.io) tools, so an AI assistant can answer
"what's failing?", "what's past SLA?", "who still has access?" against your
platform — without holding write credentials.

```bash
uv sync --extra mcp
uv run python -m compliance_toolkit.mcp_server
```

## Adding a provider

Implement four iterators (`monitors`, `people`, `findings`, `controls`) that
yield the domain models — see `providers/base.py` for the protocol and
`tests/conftest.py` for a complete in-memory example. Wire it into
`providers/get_provider()`. Reports, exports, CLI, and MCP tools pick it up
with zero changes.

## Caveats

- Provider field mappings were written against the Vanta and Drata public
  API docs current as of mid-2026. Vendors drift; each mapping is isolated in
  a `_to_*` helper so verifying against your tenant is quick.
- Drata's public API has no standalone vulnerability feed, so its `findings`
  are derived from failing monitors with a conservative SLA clock (details in
  `providers/drata.py`).
- Tests run against an in-memory fake provider — no credentials needed:
  `uv run pytest`.

## License

MIT

# UCAM agentic roadmap

UCAM v1 ships the *foundations* an agent needs; it does not ship an agent. This document
records what is already in place and the decision points for the agentic phase, including
when (and whether) to adopt [NVIDIA Auto Ontology](https://github.com/NVIDIA/auto-ontology).
The README's architecture diagram shows the intended shape: an ontology engine sits at
Tier 4 as a **read-only consumer** of the curated views (`ucam_agent` role) — never a
system of record, never a write path.

## What is already agent-ready in v1

| Piece | Where | Why it matters later |
|---|---|---|
| Documented schema | `db/init/*.sql` — `COMMENT ON TABLE/COLUMN` everywhere | Ontology compilers (Auto Ontology's Postgres connector harvests Postgres comments) and text-to-SQL agents read meaning from the database itself |
| Curated read views | `db/init/03-agent.sql` (+ NTP views in `04-ntp.sql`, Axis timezone in `05-axis.sql`, asset metadata in `07-asset-meta.sql`, MAC registry + camera opinion in `08-camera-hints.sql`) — `v_assets`, `v_subnets`, `v_camera_syslog_state`, `v_camera_ntp_state`, `v_scan_jobs`, `v_syslog_endpoints`, `v_ntp_endpoints`, plus read-only `oui_vendors` | Agents read governed views, never base tables; column names are business vocabulary (`ip_address`, `is_alive`, `first_observed_at`, `runs_on_ip`, `is_virtual_device`, `camera_suggested` + `camera_suggested_evidence` — a scanner opinion with provenance, never an engine switch) |
| `ucam_agent` role | `03-agent.sql` (created `NOLOGIN`, no password in Git) | Give an analytics runtime `ALTER ROLE ucam_agent PASSWORD …`; its reach is exactly the curated read views |
| Scoped API tokens | `api_tokens` table + `/api/tokens` | An agent authenticates as itself (`token:<name>` in the audit ledger) with only the scopes it needs: `read`, `scan`, `syslog_apply` |
| Audit ledger | `action_audit` table | Every consequential action is already append-logged with actor + target; agent actions slot in as new actors without schema change |
| Hard write gates | syslog gate + per-subnet NTP readiness gate (423), typed `APPLY`, human-only endpoint changes | The dangerous paths cannot be unlocked by a token — an agent inherits the same lock as a human operator |

## Deliberately NOT in v1

No Auto Ontology containers in the default compose. It is a 5–6 container stack
(Next.js front, FastAPI backend, ingestion/compilation, FastMCP, Postgres+pgvector) that
needs an LLM endpoint, and its ingestion + backend services have **no auth of their own** —
they must sit on a private network behind a gateway. For a six-table operational database,
its own README's guidance applies: *one well-modeled source and a fixed question set →
direct SQL may be enough.*

## Data-flow warning (read before compiling)

Auto Ontology's compilation sends your **schema plus profiled column values** to the
configured model endpoint. For UCAM that means camera IP addresses, MACs, vendors, hostnames
and subnet layout — a map of the CCTV estate. For sensitive/production networks:

1. use a **self-hosted, OpenAI-compatible endpoint** (NIM on-prem or similar), and
2. treat the compilation as a data export that needs the same review as any other, and
3. point the connector at the `ucam_agent` role so it can only see the curated views.

## The two adoption paths (choose with evidence, not vibes)

**Path A — Auto Ontology connector (zero UCAM code).**
Add `docker-compose.ontology.yml`, point its PostgreSQL connector at UCAM's db as
`ucam_agent`, compile, serve via its MCP/REST. Choose this when questions span many tables,
metrics need *certified* governance definitions, or several agents must share one semantic
layer.

**Path B — minimal FastMCP server (`mcp/`, ~100 lines).**
Expose `search_assets`, `subnet_summary`, `camera_syslog_state`, `syslog_gate_status`,
`recent_audit` as read-only tools; write actions only ever as scope-checked calls through
UCAM's REST API (never direct DB writes). Choose this when the question set is small and
the views + comments already answer it. Path B is often sufficient, and it doesn't close
off Path A later.

**Decision procedure:** freeze an eval question set (e.g. 20 real operator questions:
"which cameras in 172.20.88.0/24 still aren't sending syslog?", "assets first-seen since the
last scan?", "auth-failed devices grouped by model"). Run it against Path B first; adopt
Path A only if measured accuracy lift justifies the operational weight.

## Rules any agent must inherit

1. Read through `ucam_agent` views or `read`-scoped tokens only.
2. Writes go through the public API and its gates — an agent never bypasses the syslog
   verification or the typed `APPLY` (confirmation remains a human act).
3. Every agent action carries its token name into `action_audit`.
4. The credential vault is off-limits to agents: tokens may list saved cameras and read
   coverage, but only an interactive login can store, change or remove credentials — an
   agent that needs camera access brings its own inline credentials, which are never
   promoted into the vault on its behalf.

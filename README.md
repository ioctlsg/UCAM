# UCAM — Unify Configuration and Asset Management

**Network asset discovery + Hikvision camera syslog enrolment** in one 3-tier containerized app.

UCAM builds on [IPAsset](https://github.com/ioctlsg/IPAsset) (Nmap discovery, subnet-grouped
inventory, CSV export) and adds the workflow from
[hikvision-syslog](https://github.com/ioctlsg/hikvision-syslog): point cameras at a syslog
receiver — but only after the receiver has been *proven*, and driven straight from the
discovered inventory instead of hand-typed IP lists.

## Positioning: supplements vendor tools, does not replace them

UCAM is **not a replacement for native vendor CCTV management tools** (Hikvision SADP Tool /
iVMS-4200 / HikCentral, Uniview EZTools, etc.). Those remain the right tool for firmware
upgrades, video/stream configuration, password resets, device discovery on L2, and anything
outside UCAM's narrow scope.

UCAM **supplements** them where vendor tools are weak — fleet-scale, cross-subnet, repeatable
jobs driven from an IP inventory rather than a vendor's own discovery:

- **Mass syslog configuration** — point every Hikvision camera across many subnets at a syslog
  receiver in one audited, verified run, instead of clicking through each camera's web UI.
- **Audit each camera's exposed ports** — the Nmap inventory records what every asset (cameras
  included) has listening: 80/443 web, RTSP, SDK ports, etc. That's a compliance view vendor
  tools don't give you: *is this camera exposing more attack surface than it should?*
- **Fleet-wide syslog audit** — read-only reports of which cameras log to the correct receiver,
  which are misconfigured, and which are unreachable, with a CSV trail.
- **Inventory hygiene** — MAC/vendor/first-seen/last-seen tracking across the whole estate,
  not just cameras.

**Best used together:** keep the vendor tool for per-device depth, use UCAM for the estate-wide
view and bulk configuration/audit. A typical loop: UCAM scans and flags (e.g. "camera X isn't
logging, and has RTSP open") → vendor tool or the camera's web UI for the device-specific fix
→ UCAM re-audit to confirm across the fleet.

## What UCAM is, in priority order

1. **First: an inventory.** The authoritative answer to *"what is on my network"* — every asset
   per /24 with MAC, vendor, hostname, open ports/services, OS guess, alive state and
   first/last-seen history. Everything else in UCAM hangs off this record. If you never touch
   the syslog feature, the inventory alone is the product.
2. **Second: an ontology that gives an agentic AI context.** The same data is deliberately
   modeled so an AI agent can *understand* it, not just query it: every table and column carries
   a SQL `COMMENT` describing its business meaning, the read-only `v_*` views expose
   business-vocabulary views of the data (`is_alive`, `first_observed_at`, `syslog_status`…),
   an `action_audit` ledger records who did what, and scoped API tokens let an agent act as
   itself, under the same gates as a human. An agent — or an ontology compiler like
   [NVIDIA Auto Ontology](https://github.com/NVIDIA/auto-ontology) — can therefore answer
   questions like *"which cameras in 172.20.88.0/24 still aren't logging, and what did we
   change last week?"* with governed definitions instead of guessed joins. The adoption playbook
   is in [`docs/AGENTICS.md`](docs/AGENTICS.md); the syslog tooling above is simply the first
   consumer of the inventory, and today's preparation for tomorrow's agent.
3. **And the syslog workflow** — the first bulk configuration/audit built on top, proving the
   inventory-then-act pattern.

## The workflow UCAM adds

```
 1. SCAN        Nmap finds your assets, including cameras, per /24. Anything with RTSP
                (port 554) open — or a Hikvision MAC vendor / `hikvision http server`
                banner — is treated as a camera asset and gets a vendor dropdown.
 2. CLASSIFY    The Camera column dropdown starts at "— Select vendor… —". Scan data never
                decides anything: an asset with RTSP/web ports or a Hik banner is only
                *suggested* — the row shows "Additional camera configuration" until you act. You
                choose the camera's vendor, and that choice is what activates the vendor's
                API for this asset — syslog, NTP time sync, enrichment, all live today for
                Hikvision (ISAPI) and Axis (VAPIX). UCAM never calls a vendor API for an asset
                you have not explicitly selected.
                The registry-driven list grows as engines ship (Bosch, Panasonic planned);
                a manual choice persists across re-scans; "Not a camera" silences the asset.
 3. ENRICH      Optional, needs no syslog verification (it only reads): give the camera
                username/password once per subnet run and UCAM pulls each selected camera's
                exact model, firmware version, hardware version and serial over that vendor's
                API. The row goes from "Additional camera configuration" to
                "DS-2CD2132F-IS · fw V5.7.10", serial included for your asset register.
                Wrong credentials simply report AuthenticationFailed.
 4. PROVE       Configure the syslog receiver (e.g. Kiwi at 172.20.47.29:1468 TCP) and run
                a test. UCAM sends a message carrying a one-time token. The token is NOT
                shown in the UI — you read it back from the receiver to unlock the gate.
 5. APPLY       Only now do "Audit subnet" / "Apply to subnet" buttons appear. A run walks
                the alive assets you classified as cameras and drives each one through its
                selected vendor's API — recognizing it, and (in apply mode) setting its
                syslog server with read-back verification.
 6. SYNC        Per-subnet NTP: give the /24 its own NTP server and an enforced timezone.
                Before UCAM pushes either to a camera, the worker must receive a real SNTP
                answer (RFC 4330) from that server — the reply's stratum / reference / clock
                offset is the readiness proof, shown to you before anything is written. Only
                then do “Audit NTP” / “Apply NTP” unlock for that subnet, writing
                NTP server + timezone with read-back verification. Timezones speak each
                vendor's vocabulary: the subnet carries a POSIX string for Hikvision
                (SGT-8:00:00) and an IANA zone for Axis (Asia/Singapore).
 7. TRACK       Every asset carries its syslog and time-sync badges (configured / needs
                change / failed / not recognized by the selected vendor) plus enriched
                camera identity in the inventory, subnet rollups, filters, and CSV export.
```

Both gates are enforced **server-side** (HTTP 423), not just in the UI. The syslog gate
re-locks on receiver change or after `SYSLOG_VERIFY_TTL_HOURS`; each subnet's NTP gate
re-locks when its server, port or enforced timezone changes or after `NTP_VERIFY_TTL_HOURS`
— a server that no longer answers must answer again before cameras are touched.

## What it does

**Discovery (from IPAsset):**
- Target CIDR up to /16, expanded to **/24 units processed one at a time** (resumable, cancellable).
- Pinpoint targets too: a single IP (`10.0.5.64`) or any range finer than /24 (e.g. `/25`) is scanned
  as one unit - finishes in seconds even when the enclosing /24 crawls behind dropping firewalls.
- Trustworthy host discovery (nmap-reference style): ARP on the local LAN, ICMP echo + TCP
  SYN ping (`-PE -PS21,22,23,25,53,80,135,139,443,445,554,1723,3389,5060,8000,8080,8443…`)
  across routers — and nmap's own up-reason must be
  physically attributable to the target (`echo-reply/syn-ack/conn-refused/arp-response`). The old
  default probe set let stateful firewalls answer ACK/ICMP-timestamp probes on behalf of silent
  subnets, which is how an empty /24 came back "alive"; middlebox reasons are now discarded.
- Port detection follows discovery in the recommended order, at a **breadth you pick per scan**:
  quick (top-100), **standard (top-1000 — Zenmap's `-A` parity, the default)** or full (all 65535).
  Only hosts that answered discovery are port-scanned; then `-sV -sC` version+identity detection
  fires at **only the ports that actually answered** (+ `-O --osscan-limit` where raw sockets work).
  Version-probing a filtered /24 is what made jobs run for hours.
  **Measured on a real dense estate /24** (127 live hosts via Docker NAT):
  Quick ≈ 3 min · Standard ≈ 17 min · Full = hours (it auto-scans 4 hosts per call).
  Expect days for /16 + Standard - that is the honest cost of not guessing.
- **Identity honesty**: the identity column shows 🏷 what the device *says it is* (HTTP page title,
  TLS certificate name — from `-sC`) above 🔍 what we *fingerprinted* (`-O`), and an OS guess is
  only stored at **≥90% nmap confidence**, always with its percentage. Single-open-port routers
  used to inherit bogus "Windows Server" matches from partial probe data; `--osscan-limit` plus
  the confidence gate ended that. `.1`/`.254` rows get a display-only `gw?` chip — gateway
  addresses are exactly where fingerprints lie most often.
- **Scan telemetry**: every subnet task records its phase (`discovering → port_scan → done`),
  wall-clock per phase, discovery **mode** (`raw (ARP+SYN+ICMP)` vs `tcp-connect fallback` —
  the difference Docker Desktop makes, finally visible), and **ghost accounting**: hosts nmap
  called UP on a middlebox's answer that the trust filter ignored (`dropped_by_trust_filter`).
  The Details modal shows it as a table per /24 and auto-refreshes while running.
- **Timeout discipline**: nmap runs under internal patience caps (`--max-rtt-timeout`,
  `--max-retries`, `--host-timeout`) sized below the worker's hard subprocess budget, so it
  skips an unanswerable host instead of being killed with the whole /24's results lost. If a
  batch still overruns it is retried with recursively halved batches; a host that times out
  even alone lands in `stats.skipped_hosts` — a partial scan, never a failed one. Discovery
  hosts are persisted before port detection starts, so a slow port phase costs detail, not data.
  Genuine overruns surface as `⏱ TIMEOUT (phase, limit)` in the Error column with a hint.
  Knobs (worker env): `PING_TIMEOUT_SECONDS` (600), `VERSION_TIMEOUT_SECONDS` (1800),
  `VERSION_BATCH_SIZE` (25), `SCAN_TIMING` (4), `SCAN_PORTS` (top-1000 fallback).
- Searchable, sortable (numeric IP order), subnet-grouped inventory; CSV export of the filtered view.

**Inventory hygiene (new):**
- **Delete an asset** (✕ per row) or **erase a whole subnet** (subnet breadcrumb) to clear ghosts
  left by earlier, less strict scans; port rows go with the asset, scan history is kept, and a
  future scan re-adds addresses that genuinely answer. VMs hosted on a deleted asset are detached,
  not deleted; saved vault credentials stay (whoever lives at that IP next may reuse them).
- **Delete finished scans** from the history (running ones must be cancelled first).
- Every delete is audited (`asset.delete`, `asset.purge`, `scan.delete`); API-token deletion
  requires the `scan` scope.

**Camera detection (new):**
- `oui_vendors` holds the **full IEEE OUI registry** (~40k MAC prefixes), stamped with a coarse
  `device_class`: `camera` (registrant primarily builds surveillance gear — Hikvision, Dahua,
  Axis, Hanwha, Uniview…), `hypervisor`, or `other`. Extend coverage with one `INSERT` — no
  redeploy. It also fills the inventory's `vendor` column whenever ARP reveals a MAC.
- Every scan correlates the evidence a camera leaves behind and stores it per asset as
  `camera_suggested` + `camera_suggested_reason` (evidence with receipts, e.g.
  `MAC 00:BC:99:11:22:33 (Hangzhou Hikvision…); RTSP/554; banner Hikvision ISAPI`):
  - **suggests on its own:** camera-class OUI · open RTSP/554 · open 37777 (Dahua) · a service
    banner naming surveillance firmware (ONVIF/ISAPI/VAPIX/…) — the banner signal also works
    across routers, where MACs are invisible (ARP never leaves the local segment);
  - **recorded, never sufficient alone:** Hikvision private 8000 (legitimate things live there too).
- The suggestion is **an opinion, never a switch**: it shows a 📷 hint with its evidence in the
  tooltip, feeds the `Camera:` filter (suggested / classified / unclassified) and CSV
  (`camera_suggested, camera_reason`), but only the operator's dropdown pick activates an engine.
  A media server that merely serves RTSP gets suggested, never classified.

**Asset metadata — site, location, virtual hosts (new):**
- Every asset carries operator-owned metadata: free-text **description**, **WGS84 position**
  (manual lat/lng, pair-checked and range-checked in API *and* database) — no map-tile
  dependency, so it works on isolated brown-field networks.
- **Virtual devices** are tagged by hand (`This device is virtual`) and pointed at their
  **host** — the host must be another inventory asset, so the runsOn graph stays complete
  (self-reference, unknown hosts and hosting cycles are rejected server-side; deleting a
  host detaches its VMs instead of cascading).
- Scan data only ever **suggests**: a hypervisor MAC (VMware/Hyper-V/Xen/VirtualBox/QEMU
  OUIs or a locally-administered MAC) shows a "≈ virtual?" hint, exactly like the Hikvision
  suggestion — the flag is set by humans only, and re-scans never overwrite any of this.
- The inventory row shows 📍 (coordinates + note), `VM → <host>` / `hosts N` chips; filters
  for location/virtual/unhosted; CSV export carries `description, lat, lng, virtual, runs_on_ip`.

**Syslog enrolment (new):**
- Verification gate: TCP test message + operator token confirmation (receipt on the receiver is
  the only proof — a read-back from the camera is not delivery).
- The Hikvision ISAPI engine's safety rules, running in the Celery worker (the Axis VAPIX
  engine below mirrors every one of these):
  - only `DS-2*` / `iDS-2*` / `DS-QACAM` models are touched (`deviceInfo` gate);
  - `logServer` capabilities validated before any write (IP mode, port min/max, values);
  - unrelated fields (including transport) preserved verbatim;
  - apply = keep **before-XML backup** → PUT → read-back verify; uncertain writes abort the run (`WriteNeedsReview`);
  - authentication failures are collected, never retried with the same account;
  - camera credentials come from the per-camera **vault** (encrypted at rest) or inline for one run.
- Apply requires typing `APPLY` in the dialog; the API independently demands `confirm: "APPLY"`.

**Camera credential vault (new):**
- Brown-field subnets mix installation batches, so credentials are stored **per camera**, never
  per subnet: one dialog stores an account for a single camera or a pasted IP list (a batch).
- Enter it once and every later audit/apply/enrich run resolves each camera's own saved
  account — the run dialog says "all N cameras have saved credentials, nothing to type".
- Passwords are Fernet-encrypted (`VAULT_KEY`) before they reach Postgres, are never returned
  by any API, never land in the audit ledger (username only) and never travel through the
  Redis queue for vault-backed cameras — the worker decrypts per camera at task pickup.
- A camera without saved credentials is a visible `NoCredentials` outcome (badge + filter),
  not a silent failure; mixed-batch subnets just work.
- Vault writes require an interactive login and land in the audit ledger; API tokens can
  read coverage but can never write or read back the vault.

**NTP time sync (new):**
- Per-subnet NTP server + enforced timezone — each /24 asks for its own NTP address, so
  sites with local time servers configure naturally.
- Readiness gate: the worker sends a real SNTP query (RFC 4330). Only an answered query with
  a sane stratum/timestamps unlocks that subnet's Audit/Apply; the operator sees stratum,
  reference id and clock offset as the evidence. No override: no answer, no push.
- Apply writes only `timeMode=NTP`, `primaryNTPServer`, `timeZone` and `enabledDST=false`
  into `/ISAPI/System/time` (everything else preserved), then reads back to verify.
- Same explicit-selection rule as syslog: only cameras whose vendor you selected are touched.

**Multi-vendor engines — Axis VAPIX (new):**
- Selecting **Axis** in the dropdown activates a VAPIX engine that speaks Axis protocols
  with the same trust model: Digest auth (Basic on HTTPS), identify-first, read-back verify.
- Syslog via `/axis-cgi/remotesyslog.cgi` (`status` → `setup` → `enable` → `status`), honouring
  the Axis quirk that editing server parameters auto-disables the feature; up to two servers,
  existing slots preserved.
- NTP + timezone via the AXIS OS 11.8+ REST config APIs (`network-time-sync.v2`, `time.v2`),
  enforcing an **IANA** timezone (DST comes from the device's tz database). Pre-11.8 firmware
  that lacks those APIs is reported `Failed`, never guessed at.
- A device that does not speak VAPIX, or reports a non-Axis brand, is declined as `NotAxis`
  and never written to — the mirror of the ISAPI engine's `NotHikvision` guard.
- One audit/apply run mixes vendors: each asset is driven through the API of the vendor **you**
  selected for it, so a Hikvision + Axis estate is handled in a single per-subnet pass.

**Agent-ready foundations:**
- Every table/column has SQL `COMMENT`s (an ontology compiler's vocabulary); the asset
  metadata columns are commented ontology properties (`ucam:runsOn`, `geo:lat/long`,
  `rdfs:comment`, `ucam:VirtualDevice`) so a later triples view maps them directly;
- curated read-only views (`v_assets`, `v_subnets`, `v_camera_syslog_state`,
  `v_camera_ntp_state`, `v_scan_jobs`, `v_syslog_endpoints`, `v_ntp_endpoints`) + a
  `ucam_agent` Postgres role;
- `action_audit` ledger for every consequential action, human or machine;
- scoped API tokens (`read` / `scan` / `syslog_apply`) so a future agent acts as itself, under
  the same gate; see [`docs/AGENTICS.md`](docs/AGENTICS.md).

## Architecture

```
┌─────────────────────── Tier 1: Presentation ────────────────────────┐
│  web (nginx) — dashboard on http://localhost:8080, proxies /api     │
└──────────────────────────────┬──────────────────────────────────────┘
                               │ REST (JWT or ucam_ token)
┌─────────────────────── Tier 2: Application ─────────────────────────┐
│  api (FastAPI)             worker (Celery, concurrency 1)           │
│  · auth scans assets       · scan_subnet — one /24 per task         │
│  · syslog + NTP gates ─►   · syslog_test — TCP token message        │
│  · per-subnet endpoints    · hik_run — vendor audit/apply per /24   │
│  · scoped API tokens       · ntp_test/ntp_run — SNTP, time write    │
│  · credential vault        · per-camera vault decrypt at pickup     │
│  · action audit ledger     · chains next /24 after each finish      │
└──────────────┬──────────────────┬───────────────────────────────────┘
               │                  │ redis (job queue)
┌──────────────▼──────────────────▼── Tier 3: Data ───────────────────┐
│  db (PostgreSQL) — ip_assets (+syslog/NTP state) · asset_ports ·    │
│  scan_jobs · subnet_tasks · syslog/ntp_endpoints · hik/ntp_jobs ·   │
│  camera_credentials (encrypted) · hik_camera_results · action_audit │
│  · api_tokens · users · oui_vendors · v_* curated read views        │
└──────────────────────────────┬──────────────────────────────────────┘
                               │ read-only exit: ucam_agent role —
                               │ curated v_* views + oui_vendors only,
                               │ never base tables, never credentials
┌──────────────────────────────▼─ Tier 4: Ontology (optional) ────────┐
│  ontology engine / MCP gateway (e.g. Auto Ontology stack), running  │
│  OUTSIDE the default compose: compiles schema COMMENTs + views into │
│  semantic terms/triples, or exposes them to agents as MCP tools.    │
│  Read-only — UCAM's Postgres stays the system of record; write      │
│  paths through UCAM's own gated API only. docs/AGENTICS.md          │
└─────────────────────────────────────────────────────────────────────┘
```

An ontology engine is a **pluggable consumer, never a source of truth**: it derives
semantic terms from the documented schema and the curated views through the read-only
`ucam_agent` role, and any consequential write still has to come back through UCAM's
gated API. Nothing runs at Tier 4 by default — see [`docs/AGENTICS.md`](docs/AGENTICS.md)
for what shipping one would take.

## Quick start

```bash
git clone https://github.com/ioctlsg/UCAM.git
cd UCAM
cp .env.example .env        # then edit: DB password, SECRET_KEY, VAULT_KEY, admin credentials
docker compose up -d --build
```

Open **http://localhost:8080** and sign in with `ADMIN_USERNAME` / `ADMIN_PASSWORD` from `.env`.

1. **Scans** tab → scan your network (e.g. `192.168.1.0/24`).
2. **Additional configuration** tab → syslog receiver host/port → *Test syslog* → read the
   token in Kiwi → *Confirm receipt*. Save a camera batch account in the **credential vault**
   card below (per-camera; paste the whole batch's IPs at once) so runs stop asking.
3. **Assets** tab → per-subnet *Audit* / *Apply* buttons (or the run buttons on the Additional
   configuration tab); watch the Syslog badges update.
4. **Additional configuration** tab → *NTP per subnet* table → *Configure…* → server + both
   timezones → *Test NTP server* → *Audit NTP* / *Apply NTP*; watch the NTP badges turn
   *synced* (the Assets tab keeps the same per-subnet shortcuts).
5. The **Audit** tab is greyed out on purpose: baseline-vs-actual compliance reporting is
   planned there, not built yet.

## Testing without cameras

```bash
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d --build
python tests/e2e_syslog.py   # needs requests + a reachable docker CLI
docker compose -f docker-compose.yml -f docker-compose.test.yml down
```

The overlay adds four mock ISAPI devices (two Hikvision models, one non-Hik model, one that
rejects authentication), two mock **Axis VAPIX** devices (digest auth + remotesyslog.cgi +
REST time/NTP; one simulates pre-11.8 firmware with no REST APIs), a TCP syslog receiver
that records every line, an answering mock NTP server (stratum 2) and a black-hole one
(dropped UDP — the readiness test must fail against it). The E2E suite
walks the full lifecycle and asserts the gate cannot be bypassed (locked → 423, wrong token
→ re-test, apply → read-back, badges, scopes, audit ledger).

## API

All endpoints under `/api`; `Authorization: Bearer <jwt>` (login) or `Bearer ucam_…`
(scoped token). Interactive docs via FastAPI `/docs` on the api service.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/auth/login` | Get JWT |
| POST | `/api/scans` · GET `/api/scans[/{id}]` · POST `/api/scans/{id}/cancel` · DELETE `/api/scans/{id}` | Discovery jobs; `{"target": ..., "depth": "quick"|"standard"|"full"}` (default standard = top-1000); job detail includes per-/24 phase, duration and scan telemetry (mode, ghost counts, skipped hosts); delete only for finished jobs (409 otherwise) |
| GET | `/api/assets?q=&alive=&syslog=&ntp=&subnet=&camera=&sort=&dir=` | Inventory search (`syslog`/`ntp`: `none`/`configured`/`would_change`/`needs_review`/`failed`/`no_credentials`/`not_hikvision`/`not_axis`; `camera`: `suggested`/`classified`/`unclassified`) |
| GET | `/api/assets/subnets` · `/api/assets/export` | Subnet rollup (incl. syslog-configured count) / CSV export |
| GET | `/api/assets/vendors` | Camera-vendor registry driving the classification dropdown (`engine: null` = planned) |
| DELETE | `/api/assets/{id}` | Remove one asset from the inventory (ports cascade; history kept; audited `asset.delete`) |
| DELETE | `/api/assets?subnet=10.0.5.0/24` | Erase every inventory row in a CIDR (audited `asset.purge`) |
| PATCH | `/api/assets/{id}` | `{"camera_vendor": "hikvision" | "none" | null}` — manual classification (audited); planned vendors are rejected until their engine ships. Also accepts operator metadata: `{"description"?, "lat"?, "lng"?, "is_virtual"?, "runs_on_id"?}` — coordinate pair/range rules, host must be a known asset, no self-host, no cycles (audited as `asset.details`) |
| GET/PUT | `/api/syslog/endpoint` | Read / replace receiver (replacing re-locks the gate) |
| POST | `/api/syslog/endpoint/test` | Send tokened TCP test message |
| POST | `/api/syslog/endpoint/confirm` | `{"token": "…"}` — unlock with the token seen on the receiver |
| POST | `/api/syslog/jobs` | `{"subnet", "mode": "audit|apply|deviceinfo", "confirm": "APPLY", "camera_username"?, "camera_password"?, "save_credentials"?}` — credentials optional: omitted → each camera's vault row is used (422 if the vault covers none of them); audit/apply return 423 unless verified; `deviceinfo` is the read-only enrichment (model/firmware/serial) and needs no verification |
| GET | `/api/syslog/jobs[/{id}]` | Run history / per-camera results |
| GET | `/api/vault?subnet=…` | Saved cameras: ip, username, timestamps — the password is never returned |
| GET | `/api/vault/coverage?subnet=…` | How many of a subnet's selected cameras the vault can serve |
| PUT | `/api/vault` | `{"ips": [...], "username", "password"}` — one account for a camera or a whole batch (interactive login only, encrypted at rest, audited) |
| DELETE | `/api/vault/{ip}` | Forget one camera's saved account (interactive login only) |
| GET/PUT/DELETE | `/api/ntp/endpoint?subnet=…` | Read / set / remove the subnet's NTP server + enforced timezones (POSIX for Hik, IANA for Axis; any change re-locks its gate) |
| POST | `/api/ntp/test` | `{"subnet"}` — one SNTP query; the gate opens only on an answered query |
| POST | `/api/ntp/jobs` | `{"subnet", "mode": "audit|apply", "confirm": "APPLY", "camera_username"?, "camera_password"?, "save_credentials"?}` — credentials optional (vault per camera); 423 unless that subnet's NTP server answered a test |
| GET | `/api/ntp/jobs[/{id}]` | NTP run history / per-camera results |
| POST/GET/DELETE | `/api/tokens[/{id}]` | Mint (shown once) / list / revoke scoped API tokens |

## Security notes

- **Camera credentials** live in the per-camera vault as Fernet ciphertext keyed by `VAULT_KEY`;
  plaintext exists only in the browser that submits it and in the worker process while it talks
  to that one camera. No API returns a password, the audit ledger stores usernames only, and
  vault-backed runs carry no password through the Redis queue (the worker decrypts at pickup).
  Inline credentials (agents/tokens) still travel as task args — Redis is internal to the
  compose network; do not publish it. Losing `VAULT_KEY` makes saved rows unrecoverable by
  design: re-enter the accounts.
- **Vault writes are human-only** (same policy as endpoint changes and gate confirmations) and
  audited as `vault.set` / `vault.delete`; API tokens may read the vault list and coverage but
  cannot add, change or remove entries.
- **The gate is authoritative in the API**, twice: the endpoint must be `verified` when the job
  is created *and* when the worker picks it up.
- **API tokens** are shown once, stored as SHA-256, and scope-limited; the syslog gate applies
  to tokens exactly as to humans (endpoint changes/token confirmations require an interactive login).
- **Audit ledger**: endpoint changes, tests, (failed) confirmations, scans, audits/applies and
  token lifecycle land in `action_audit`. Never any secrets.
- The ISAPI engine never bypasses TLS certificate validation and never touches reboot,
  firmware, IP, password or video settings.

## Notes & limitations

- **Not a vendor-tool replacement** (see [Positioning](#positioning-supplements-vendor-tools-does-not-replace-them)):
  firmware, video/stream settings, ONVIF users and device-level remediation belong in the
  vendor's tooling. UCAM writes **one** setting group — the syslog destination — and audits the
  rest.
- **Docker Desktop for Windows:** raw sockets are limited; discovery falls back to TCP connect
  (and `-O` is skipped). Deploy on a Linux host for real /16 discovery.
- **Engines follow your explicit choice, never a guess:** an asset with no vendor selected
  is only ever *suggested* in the UI — no vendor request is ever sent to it. Live engines:
  **Hikvision** (ISAPI) and **Axis** (VAPIX); each is chosen per asset, and an engine only ever
  touches assets explicitly classified for it. Bosch and Panasonic are registered as **planned**
  vendors: they appear in the classification dropdown (disabled) and in the schema vocabulary,
  awaiting their own engines — that's the next investigation phase. Each vendor engine owns
  every credentialed operation for its cameras: syslog and NTP time sync are live.
- **Axis NTP needs AXIS OS 11.8+** (the REST `network-time-sync`/`time` config APIs). Older Axis
  firmware is still enriched and syslog-configurable, but its NTP audit reports `Failed` rather
  than the engine guessing at parameters it can't verify. VAPIX Digest auth is supported; on
  HTTPS the device may prefer Basic — both handlers are wired.
- Syslog *transport* is not switched (validated camera schemas have no such field — same
  finding as the original PowerShell tool); cameras set to UDP keep their transport selector.
- The NTP readiness test needs **outbound UDP/123 (or the configured port)** from the worker
  container to the NTP server. Strict by design: if the worker cannot see an answer, the
  subnet's cameras are not reconfigured — even if the cameras themselves could reach it.
- Single-admin auth + scoped tokens; no multi-user RBAC yet.

## Development

```bash
docker compose up -d db redis
pip install -r api/requirements.txt -r worker/requirements.txt
uvicorn app.main:app --app-dir api --reload            # API on :8000
celery -A app.celery_app worker -c 1 --app-dir worker  # needs nmap locally
```

-- UCAM core schema (applied automatically on first PostgreSQL boot)
-- Column/table COMMENTs are deliberate: they are the vocabulary an ontology
-- compiler (e.g. NVIDIA Auto Ontology) or an LLM agent harvests to understand
-- what every field means without external documentation. See docs/AGENTICS.md.

CREATE TABLE IF NOT EXISTS users (
    id            BIGSERIAL PRIMARY KEY,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
COMMENT ON TABLE users IS 'Interactive human operators. API agents authenticate via api_tokens, not users.';

-- One scan request, e.g. "10.0.0.0/16", expanded into per-/24 tasks.
CREATE TABLE IF NOT EXISTS scan_jobs (
    id                BIGSERIAL PRIMARY KEY,
    target_cidr       CIDR NOT NULL,
    status            TEXT NOT NULL DEFAULT 'pending'
                      CHECK (status IN ('pending','running','completed','failed','cancelled')),
    total_subnets     INT NOT NULL DEFAULT 0,
    completed_subnets INT NOT NULL DEFAULT 0,
    failed_subnets    INT NOT NULL DEFAULT 0,
    created_by        BIGINT REFERENCES users(id),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at        TIMESTAMPTZ,
    finished_at       TIMESTAMPTZ
);
COMMENT ON TABLE scan_jobs IS 'A network discovery request (Nmap), expanded into one subnet_task per /24.';
COMMENT ON COLUMN scan_jobs.target_cidr IS 'IPv4 network to discover; at most /16.';
COMMENT ON COLUMN scan_jobs.status IS 'pending|running|completed|failed|cancelled';

-- One unit of work: the scanner always handles exactly one /24 per task.
CREATE TABLE IF NOT EXISTS subnet_tasks (
    id         BIGSERIAL PRIMARY KEY,
    job_id     BIGINT NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    subnet     CIDR NOT NULL,
    status     TEXT NOT NULL DEFAULT 'pending'
               CHECK (status IN ('pending','running','done','failed','skipped')),
    live_hosts INT,
    error      TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    UNIQUE (job_id, subnet)
);
CREATE INDEX IF NOT EXISTS subnet_tasks_job_status_idx ON subnet_tasks (job_id, status);
COMMENT ON TABLE subnet_tasks IS 'One /24 discovered by exactly one worker task; the scan unit of work.';

-- The inventory: what is on the network.
CREATE TABLE IF NOT EXISTS ip_assets (
    id               BIGSERIAL PRIMARY KEY,
    ip               INET NOT NULL UNIQUE,
    mac              TEXT,
    vendor           TEXT,
    hostname         TEXT,
    os_guess         TEXT,
    alive            BOOLEAN NOT NULL DEFAULT TRUE,
    first_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_job_id      BIGINT,
    syslog_status    TEXT CHECK (syslog_status IN ('configured','would_change','needs_review','failed','not_hikvision','not_axis')),
    syslog_server    TEXT,
    syslog_checked_at TIMESTAMPTZ,
    -- Optional credentialed ISAPI enrichment (read-only deviceInfo pull)
    device_model     TEXT,
    firmware_version TEXT,
    firmware_release_date TEXT,
    serial_number    TEXT,
    hardware_version TEXT,
    device_type      TEXT,
    device_checked_at TIMESTAMPTZ,
    camera_vendor    TEXT CHECK (camera_vendor IN ('hikvision','axis','bosch','panasonic','none'))
);
CREATE INDEX IF NOT EXISTS ip_assets_last_seen_idx ON ip_assets (last_seen DESC);
COMMENT ON TABLE ip_assets IS 'One row per IPv4 address ever observed: the authoritative network inventory.';
COMMENT ON COLUMN ip_assets.alive IS 'Seen during the most recent reliable sweep of its /24.';
COMMENT ON COLUMN ip_assets.os_guess IS 'Nmap -O TCP/IP fingerprint, accuracy-gated; not a proven OS.';
COMMENT ON COLUMN ip_assets.syslog_status IS 'Syslog state after the last audit/apply job by the selected vendor engine: configured|would_change|needs_review|failed|not_hikvision|not_axis; NULL = never checked.';
COMMENT ON COLUMN ip_assets.syslog_server IS 'Syslog receiver the camera was last confirmed (or attempted) to send to, as host:port.';
COMMENT ON COLUMN ip_assets.device_model IS 'Exact camera model from credentialed ISAPI deviceInfo (e.g. DS-2CD2132F-IS); NULL = never enriched.';
COMMENT ON COLUMN ip_assets.firmware_version IS 'Firmware version from ISAPI deviceInfo, e.g. V5.7.10 build 250417; firmware currency audits start here.';
COMMENT ON COLUMN ip_assets.serial_number IS 'Serial number from ISAPI deviceInfo; for warranty/asset-register reconciliation.';
COMMENT ON COLUMN ip_assets.device_checked_at IS 'When the credentialed read-only deviceInfo enrichment last succeeded.';
COMMENT ON COLUMN ip_assets.camera_vendor IS 'Manual camera-vendor classification, chosen by the operator in the asset dropdown: hikvision|bosch|panasonic|none (=not a camera); NULL = not yet chosen (suggestions shown, but no ISAPI engine runs). UCAM never probes a camera with a vendor engine it has not been told to use. Persists across re-scans.';

-- Controlled vocabulary for the per-asset vendor classification dropdown.
-- The UI renders its options from this table, so onboarding a new vendor is
-- one row plus an engine module in the worker, not a code change everywhere.
-- An engine module owns every credentialed operation for its vendor: syslog
-- configuration/audit and NTP time sync. Hikvision speaks ISAPI (XML); Axis
-- speaks VAPIX (JSON CGIs + REST). Same trust model regardless of protocol.
CREATE TABLE IF NOT EXISTS camera_vendor_registry (
    code              TEXT PRIMARY KEY,
    display_name      TEXT NOT NULL,
    engine            TEXT,
    supports_enrich   BOOLEAN NOT NULL DEFAULT FALSE,
    supports_syslog   BOOLEAN NOT NULL DEFAULT FALSE,
    sort              INT NOT NULL DEFAULT 0
);
COMMENT ON TABLE camera_vendor_registry IS 'Known camera vendors. engine = worker module implementing ISAPI/ONVIF handling; NULL = planned, shown disabled in the UI and never probed.';
COMMENT ON COLUMN camera_vendor_registry.engine IS 'Worker engine module for this vendor (hik_isapi); NULL means no engine yet: classification is possible only once an engine ships.';

INSERT INTO camera_vendor_registry (code, display_name, engine, supports_enrich, supports_syslog, sort) VALUES
    ('hikvision', 'Hikvision',  'hik_isapi', TRUE,  TRUE,  1),
    ('bosch',     'Bosch',      NULL,        FALSE, FALSE, 2),
    ('panasonic', 'Panasonic',  NULL,        FALSE, FALSE, 3)
ON CONFLICT (code) DO NOTHING;

-- Open ports / services per asset.
CREATE TABLE IF NOT EXISTS asset_ports (
    id         BIGSERIAL PRIMARY KEY,
    asset_id   BIGINT NOT NULL REFERENCES ip_assets(id) ON DELETE CASCADE,
    port       INT NOT NULL,
    protocol   TEXT NOT NULL DEFAULT 'tcp',
    state      TEXT,
    service    TEXT,
    product    TEXT,
    version    TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (asset_id, port, protocol)
);
CREATE INDEX IF NOT EXISTS asset_ports_asset_idx ON asset_ports (asset_id);
COMMENT ON TABLE asset_ports IS 'Ports observed open on an asset; superseded rows are updated in place.';

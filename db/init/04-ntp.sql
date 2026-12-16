-- UCAM NTP schema: per-subnet NTP server + verification gate, time sync jobs.
-- Same trust model as the syslog gate, adapted to NTP: before UCAM pushes an
-- NTP server to any camera, it must SEE that server answer a real SNTP query
-- (RFC 4330). No answer -> the subnet's Apply gate stays locked (HTTP 423).

-- One NTP server per subnet, with its own verification lifecycle. Each /24
-- asks for its own address so sites with local NTP servers configure naturally.
CREATE TABLE IF NOT EXISTS ntp_endpoints (
    id          BIGSERIAL PRIMARY KEY,
    subnet      CIDR NOT NULL UNIQUE,
    host        INET NOT NULL,
    port        INT NOT NULL DEFAULT 123 CHECK (port BETWEEN 1 AND 65535),
    timezone    TEXT NOT NULL DEFAULT 'SGT-8:00:00',
    status      TEXT NOT NULL DEFAULT 'unverified'
                CHECK (status IN ('unverified','verified','failed')),
    test_error  TEXT,
    test_result JSONB,
    tested_at   TIMESTAMPTZ,
    verified_at TIMESTAMPTZ,
    verified_by BIGINT REFERENCES users(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
COMMENT ON TABLE ntp_endpoints IS 'Per-subnet NTP server and its readiness gate. Gate: unverified -> (SNTP test answered) verified, or failed. Changing host/port/timezone or aging past NTP_VERIFY_TTL_HOURS re-locks. Audit/Apply jobs are rejected with HTTP 423 unless verified.';
COMMENT ON COLUMN ntp_endpoints.timezone IS 'POSIX-style timezone UCAM enforces on the subnet cameras (Hikvision format, e.g. SGT-8:00:00) so syslog timestamps are estate-consistent. Part of the desired state: changing it invalidates the gate.';
COMMENT ON COLUMN ntp_endpoints.test_result IS 'Evidence from the last successful SNTP query: stratum, reference id, root delay, server time, clock offset in ms. The operator sees this before applying.';

ALTER TABLE ip_assets
    ADD COLUMN IF NOT EXISTS ntp_status TEXT
        CHECK (ntp_status IN ('configured','would_change','needs_review','failed','not_hikvision','not_axis')),
    ADD COLUMN IF NOT EXISTS ntp_server TEXT,
    ADD COLUMN IF NOT EXISTS ntp_checked_at TIMESTAMPTZ;
COMMENT ON COLUMN ip_assets.ntp_status IS 'Time-sync state after the last NTP audit/apply run: configured|would_change|needs_review|failed|not_hikvision; NULL = never checked.';
COMMENT ON COLUMN ip_assets.ntp_server IS 'NTP server the camera was last confirmed (or attempted) to point at, as host (tz).';

-- One NTP audit or apply run against one /24 (mirrors hik_apply_jobs).
CREATE TABLE IF NOT EXISTS ntp_jobs (
    id           BIGSERIAL PRIMARY KEY,
    endpoint_id  BIGINT REFERENCES ntp_endpoints(id) ON DELETE SET NULL,
    subnet       CIDR NOT NULL,
    mode         TEXT NOT NULL CHECK (mode IN ('audit','apply')),
    status       TEXT NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending','running','completed','aborted','failed')),
    total        INT NOT NULL DEFAULT 0,
    done         INT NOT NULL DEFAULT 0,
    configured   INT NOT NULL DEFAULT 0,
    would_change INT NOT NULL DEFAULT 0,
    failed       INT NOT NULL DEFAULT 0,
    auth_failed  INT NOT NULL DEFAULT 0,
    error        TEXT,
    created_by   BIGINT REFERENCES users(id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ
);
COMMENT ON TABLE ntp_jobs IS 'An NTP run over the explicitly-classified cameras of one /24: audit (read-only /ISAPI/System/time assessment) or apply (writes timeMode=NTP + server + timezone with read-back verification). Requires that subnet''s verified NTP test plus typed APPLY confirmation.';

CREATE TABLE IF NOT EXISTS ntp_camera_results (
    id                  BIGSERIAL PRIMARY KEY,
    job_id              BIGINT NOT NULL REFERENCES ntp_jobs(id) ON DELETE CASCADE,
    ip                  INET NOT NULL,
    model               TEXT,
    previous_ntp_server TEXT,
    previous_timezone   TEXT,
    status              TEXT NOT NULL,
    detail              TEXT,
    before_xml          TEXT,
    checked_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (job_id, ip)
);
COMMENT ON TABLE ntp_camera_results IS 'Outcome per camera of an ntp_jobs run. Statuses: AlreadyConfigured|WouldChange|ConfiguredVerified|AuthenticationFailed|Timeout|Failed|WriteNeedsReview|NotHikvision.';
COMMENT ON COLUMN ntp_camera_results.before_xml IS 'Time settings document read before any write; PUT back to /ISAPI/System/time to roll the camera back.';

-- The agent views in 03-agent.sql predate NTP; recreate them with the new columns.
DROP VIEW IF EXISTS v_assets;
CREATE VIEW v_assets AS
SELECT host(a.ip) AS ip_address, a.mac AS mac_address, a.vendor AS hardware_vendor,
       a.hostname, a.os_guess AS os_fingerprint, a.alive AS is_alive,
       a.camera_vendor AS camera_vendor_override,
       a.device_model AS camera_model, a.firmware_version, a.serial_number,
       a.syslog_status, a.syslog_server, a.ntp_status, a.ntp_server,
       a.first_seen AS first_observed_at, a.last_seen AS last_observed_at
FROM ip_assets a;
COMMENT ON VIEW v_assets IS 'Network asset inventory: one row per known IPv4 address with lifecycle timestamps, optional ISAPI-enriched camera identity, Hikvision syslog state and per-subnet NTP/time-sync state.';

DROP VIEW IF EXISTS v_subnets;
CREATE VIEW v_subnets AS
SELECT concat(split_part(host(a.ip),'.',1),'.',split_part(host(a.ip),'.',2),'.',split_part(host(a.ip),'.',3),'.0/24') AS subnet,
       count(*) AS asset_count,
       count(*) FILTER (WHERE a.alive) AS alive_count,
       count(*) FILTER (WHERE a.syslog_status = 'configured') AS syslog_configured_count,
       count(*) FILTER (WHERE a.ntp_status = 'configured') AS ntp_configured_count,
       max(a.last_seen) AS last_observed_at
FROM ip_assets a
GROUP BY 1;
COMMENT ON VIEW v_subnets IS 'Per-/24 rollup: asset count, alive count, syslog- and NTP-configured counts, last observation.';

CREATE OR REPLACE VIEW v_ntp_endpoints AS
SELECT n.subnet::text AS subnet, host(n.host) AS ntp_host, n.port, n.timezone, n.status,
       (n.status = 'verified') AS is_verified, n.test_result, n.tested_at, n.verified_at
FROM ntp_endpoints n;
COMMENT ON VIEW v_ntp_endpoints IS 'Per-subnet NTP servers, enforced timezones and their SNTP-proven gate state.';

CREATE OR REPLACE VIEW v_camera_ntp_state AS
SELECT j.subnet::text AS subnet, j.mode, host(c.ip) AS ip_address, c.model AS camera_model,
       c.previous_ntp_server, c.previous_timezone, c.status, c.detail, c.checked_at
FROM ntp_camera_results c
JOIN ntp_jobs j ON j.id = c.job_id;
COMMENT ON VIEW v_camera_ntp_state IS 'Every camera time-sync observation per NTP audit/apply run: model, prior NTP server/timezone, outcome.';

-- DROP/CREATE loses grants: re-expose every curated view to the read-only role.
GRANT SELECT ON v_assets, v_subnets, v_ntp_endpoints, v_camera_ntp_state TO ucam_agent;

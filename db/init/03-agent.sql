-- UCAM agent-ready surface: curated read-only views + a role for future
-- analytics agents / ontology compilers. Nothing writes through this path.
-- See docs/AGENTICS.md for the adoption playbook (e.g. NVIDIA Auto Ontology).

CREATE OR REPLACE VIEW v_assets AS
SELECT host(a.ip) AS ip_address, a.mac AS mac_address, a.vendor AS hardware_vendor,
       a.hostname, a.os_guess AS os_fingerprint, a.alive AS is_alive,
       a.camera_vendor AS camera_vendor_override,
       a.device_model AS camera_model, a.firmware_version, a.serial_number,
       a.syslog_status, a.syslog_server,
       a.first_seen AS first_observed_at, a.last_seen AS last_observed_at
FROM ip_assets a;
COMMENT ON VIEW v_assets IS 'Network asset inventory: one row per known IPv4 address with lifecycle timestamps, optional ISAPI-enriched camera identity (model/firmware/serial) and Hikvision syslog state.';

CREATE OR REPLACE VIEW v_subnets AS
SELECT concat(split_part(host(a.ip),'.',1),'.',split_part(host(a.ip),'.',2),'.',split_part(host(a.ip),'.',3),'.0/24') AS subnet,
       count(*) AS asset_count,
       count(*) FILTER (WHERE a.alive) AS alive_count,
       count(*) FILTER (WHERE a.syslog_status = 'configured') AS syslog_configured_count,
       max(a.last_seen) AS last_observed_at
FROM ip_assets a
GROUP BY 1;
COMMENT ON VIEW v_subnets IS 'Per-/24 rollup of the inventory: asset count, alive count, syslog-configured count, last observation.';

CREATE OR REPLACE VIEW v_camera_syslog_state AS
SELECT j.subnet::text AS subnet, j.mode, host(c.ip) AS ip_address, c.model AS camera_model,
       c.previous_server, c.previous_port, c.status, c.detail, c.checked_at
FROM hik_camera_results c
JOIN hik_apply_jobs j ON j.id = c.job_id;
COMMENT ON VIEW v_camera_syslog_state IS 'Every Hikvision camera observation per audit/apply run: model, prior syslog target, outcome.';

CREATE OR REPLACE VIEW v_scan_jobs AS
SELECT id AS scan_job_id, target_cidr::text AS target, status, total_subnets,
       completed_subnets, failed_subnets, created_at, started_at, finished_at
FROM scan_jobs;
COMMENT ON VIEW v_scan_jobs IS 'Network discovery runs and their /24 progress.';

CREATE OR REPLACE VIEW v_syslog_endpoints AS
SELECT id, host(host) AS syslog_host, port AS syslog_port, status,
       tested_at, verified_at,
       (status = 'verified') AS is_verified, confirmed_by
FROM syslog_endpoints;
COMMENT ON VIEW v_syslog_endpoints IS 'Syslog receivers and their verification gate state.';

-- Read-only role. Left without a password on purpose: an agent deployment
-- assigns one (ALTER ROLE ucam_agent PASSWORD ...) and wires it to its
-- runtime, so no credential ever ships in Git.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ucam_agent') THEN
        CREATE ROLE ucam_agent NOLOGIN;
    END IF;
END
$$;
GRANT USAGE ON SCHEMA public TO ucam_agent;
GRANT SELECT ON v_assets, v_subnets, v_camera_syslog_state, v_scan_jobs, v_syslog_endpoints TO ucam_agent;
COMMENT ON ROLE ucam_agent IS 'Read-only analytics/agent role. Grant SELECT is limited to the curated v_* views.';

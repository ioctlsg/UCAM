-- UCAM Axis VAPIX engine: registry row, per-vendor timezone vocabulary, and the
-- wider status vocabulary the axis engine reports (NotAxis / not_axis).
-- Idempotent: safe to run on databases created before the Axis engine existed.

-- 1) The Axis engine ships: selectable in the dropdown, engines may act on it.
INSERT INTO camera_vendor_registry (code, display_name, engine, supports_enrich, supports_syslog, sort)
VALUES ('axis', 'Axis', 'axis_vapix', TRUE, TRUE, 2)
ON CONFLICT (code) DO UPDATE
    SET engine = EXCLUDED.engine, supports_enrich = TRUE, supports_syslog = TRUE;
UPDATE camera_vendor_registry SET sort = 3 WHERE code = 'bosch';
UPDATE camera_vendor_registry SET sort = 4 WHERE code = 'panasonic';
COMMENT ON COLUMN camera_vendor_registry.engine IS 'Worker engine module for this vendor (hik_isapi, axis_vapix); NULL means no engine yet: classification is possible only once an engine ships.';

-- 2) Vendors speak different timezone vocabularies: Hik wants POSIX strings
--    (SGT-8:00:00), Axis wants IANA names (Asia/Singapore). One subnet can hold
--    both brands, so the endpoint carries both; each engine applies its own.
ALTER TABLE ntp_endpoints
    ADD COLUMN IF NOT EXISTS timezone_iana TEXT;
COMMENT ON COLUMN ntp_endpoints.timezone IS 'POSIX-style timezone UCAM enforces on Hikvision cameras of this subnet (e.g. SGT-8:00:00). Part of the desired state: changing it invalidates the gate.';
COMMENT ON COLUMN ntp_endpoints.timezone_iana IS 'IANA timezone UCAM enforces on Axis cameras of this subnet (e.g. Asia/Singapore). NULL = no Axis timezone yet: Axis cameras of this subnet report Failed for NTP instead of being guessed at. Changing it invalidates the gate.';

-- 3) The axis engine reports its own "not my vendor" verdict.
-- The classification vocabulary must accept the axis code.
ALTER TABLE ip_assets DROP CONSTRAINT IF EXISTS ip_assets_camera_vendor_check;
ALTER TABLE ip_assets ADD CONSTRAINT ip_assets_camera_vendor_check
    CHECK (camera_vendor IN ('hikvision','axis','bosch','panasonic','none'));
ALTER TABLE ip_assets DROP CONSTRAINT IF EXISTS ip_assets_syslog_status_check;
ALTER TABLE ip_assets ADD CONSTRAINT ip_assets_syslog_status_check
    CHECK (syslog_status IN ('configured','would_change','needs_review','failed','not_hikvision','not_axis'));
ALTER TABLE ip_assets DROP CONSTRAINT IF EXISTS ip_assets_ntp_status_check;
ALTER TABLE ip_assets ADD CONSTRAINT ip_assets_ntp_status_check
    CHECK (ntp_status IN ('configured','would_change','needs_review','failed','not_hikvision','not_axis'));
COMMENT ON COLUMN ip_assets.syslog_status IS 'Syslog state after the last audit/apply run by the selected vendor engine: configured|would_change|needs_review|failed|not_hikvision|not_axis; NULL = never checked.';
COMMENT ON COLUMN ip_assets.ntp_status IS 'Time-sync state after the last NTP audit/apply run: configured|would_change|needs_review|failed|not_hikvision|not_axis; NULL = never checked.';

-- 4) Agent view for NTP endpoints gains the Axis timezone column.
-- (DROP+CREATE: CREATE OR REPLACE cannot insert a column mid-position;
-- the grants below re-expose it.)
DROP VIEW IF EXISTS v_ntp_endpoints;
CREATE VIEW v_ntp_endpoints AS
SELECT n.subnet::text AS subnet, host(n.host) AS ntp_host, n.port, n.timezone, n.timezone_iana,
       n.status,
       (n.status = 'verified') AS is_verified, n.test_result, n.tested_at, n.verified_at
FROM ntp_endpoints n;
COMMENT ON VIEW v_ntp_endpoints IS 'Per-subnet NTP servers, enforced timezones (POSIX for Hikvision, IANA for Axis) and their SNTP-proven gate state.';

GRANT SELECT ON v_assets, v_subnets, v_ntp_endpoints, v_camera_ntp_state TO ucam_agent;

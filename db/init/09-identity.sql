-- UCAM: scan depth per job + self-reported service identity.
--
-- scan_jobs.depth is the operator's accuracy/speed dial, chosen per scan:
--   quick    - top-100 ports          (fast sweeps of known-good ranges)
--   standard - top-1000 ports         (Zenmap "-A" parity; the default)
--   full     - ports 1-65535          (forensic; slow but exhaustive)
-- Only hosts that ANSWERED discovery are port-scanned, so standard costs
-- seconds per live host, not the hours a version-probed filtered /24 used to.
-- Richer port state also feeds -O: OS fingerprinting gets more open/closed
-- signal and stops inventing "Windows Server" for single-open-port routers.

ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS depth TEXT NOT NULL DEFAULT 'standard'
    CHECK (depth IN ('quick', 'standard', 'full'));
COMMENT ON COLUMN scan_jobs.depth IS 'Port-scan breadth for this job: quick = top-100, standard = top-1000 (nmap -A parity, default), full = 1-65535. Applies to hosts that passed discovery only.';

-- Self-reported identity from nmap's default scripts (-sC): the HTTP page
-- title, the SSL certificate CN, the SSH banner... What the device SAYS it is.
-- Ranked above os_guess in the UI: for network gear a banner beats a
-- fingerprint every time (a Cisco router's http-title out-truths an 84%
-- "Windows" match extrapolated from a partial probe set).
ALTER TABLE asset_ports ADD COLUMN IF NOT EXISTS banner TEXT;
COMMENT ON COLUMN asset_ports.banner IS 'Self-reported identity harvested from nmap default scripts: http-title, ssl-cert commonName, or a naming version banner. Ontology: ucam:selfReportedIdentity - what the service claims, versus ucam:osFingerprint which is our inference.';

-- Agent view grows the depth property. DROP first: CREATE OR REPLACE VIEW
-- refuses column-name changes at existing positions.
DROP VIEW IF EXISTS v_scan_jobs;
CREATE VIEW v_scan_jobs AS
SELECT id AS scan_job_id, target_cidr::text AS target, depth AS port_depth,
       status, total_subnets,
       completed_subnets, failed_subnets, created_at, started_at, finished_at
FROM scan_jobs;
COMMENT ON VIEW v_scan_jobs IS 'Network discovery runs: target, port-scan depth (quick/standard/full), /24 progress and lifecycle timestamps.';

GRANT SELECT ON v_scan_jobs TO ucam_agent;

-- UCAM: per-subnet scan telemetry (phase + stats).
--
-- Why a subnet scan failed used to be a tooltip-sized mystery. subnet_tasks
-- now records WHERE a task is (phase) and WHAT it saw (stats JSONB), so the
-- Details modal can answer "why did .254 take 3 minutes" or "did we lose
-- hosts to the trust filter, and how many" without reading worker logs.
--
-- stats keys (written by worker/app/tasks.py, may grow additively):
--   mode                  "raw (ARP+SYN+ICMP)" | "tcp-connect fallback ..."
--   depth                 requested port breadth (top-100/top-1000/1-65535)
--   sweep_s / phase2_s    wall seconds per phase
--   nmap_elapsed_s        nmap's own runstats number
--   hosts_reported_up     nmap's up count before the trust filter
--   dropped_by_trust_filter  {reason: count} middlebox answers ignored
--   version_batches       how many -sV runs it took
--   skipped_hosts         addresses that timed out even alone (partial results!)

ALTER TABLE subnet_tasks ADD COLUMN IF NOT EXISTS phase TEXT;
ALTER TABLE subnet_tasks ADD COLUMN IF NOT EXISTS stats JSONB;
COMMENT ON COLUMN subnet_tasks.phase IS 'Last phase reached: discovering | port_scan | done. Failure + phase answers "where did it die" at a glance.';
COMMENT ON COLUMN subnet_tasks.stats IS 'Scan telemetry JSON: discovery mode (raw vs connect fallback), per-phase seconds, hosts up before/after the middlebox trust filter (dropped_by_trust_filter), version batches, and hosts skipped after surviving every timeout retry.';

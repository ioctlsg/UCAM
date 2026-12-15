-- UCAM syslog integration schema: Hikvision camera syslog enrolment.

-- The syslog receiver (e.g. Kiwi Syslog Server) plus its verification gate.
-- The gate is authoritative for the UI AND the API: apply/audit jobs are
-- rejected unless the endpoint is in state 'verified'.
CREATE TABLE IF NOT EXISTS syslog_endpoints (
    id           BIGSERIAL PRIMARY KEY,
    host         INET NOT NULL,
    port         INT NOT NULL CHECK (port BETWEEN 1 AND 65535),
    status       TEXT NOT NULL DEFAULT 'unverified'
                 CHECK (status IN ('unverified','pending_confirm','verified','failed')),
    test_token   TEXT,
    test_error   TEXT,
    tested_at    TIMESTAMPTZ,
    verified_at  TIMESTAMPTZ,
    confirmed_by BIGINT REFERENCES users(id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    activated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (host, port)
);
COMMENT ON TABLE syslog_endpoints IS 'Syslog receivers; the row with the newest activated_at is the active endpoint. Gate lifecycle: unverified -> pending_confirm (test message sent) -> verified (operator confirmed receipt) or failed.';
COMMENT ON COLUMN syslog_endpoints.test_token IS 'Random token embedded in the test syslog message; the operator proves receipt by repeating it.';
COMMENT ON COLUMN syslog_endpoints.verified_at IS 'Verification timestamp; re-verification required after SYSLOG_VERIFY_TTL_HOURS.';

-- One audit or apply run against a single /24, using one credential set.
CREATE TABLE IF NOT EXISTS hik_apply_jobs (
    id           BIGSERIAL PRIMARY KEY,
    endpoint_id  BIGINT REFERENCES syslog_endpoints(id),
    subnet       CIDR NOT NULL,
    mode         TEXT NOT NULL CHECK (mode IN ('audit','apply','deviceinfo')),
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
COMMENT ON TABLE hik_apply_jobs IS 'A Hikvision ISAPI run over the alive assets of one /24: audit (read-only syslog assessment), apply (writes syslog settings) or deviceinfo (read-only enrichment: model/firmware/serial).';
COMMENT ON COLUMN hik_apply_jobs.mode IS 'audit = read-only syslog assessment; apply = write syslog settings with read-back verification (requires a verified endpoint plus typed operator confirmation); deviceinfo = read-only enrichment pull (model/firmware/serial), no syslog gate needed.';
COMMENT ON COLUMN hik_apply_jobs.status IS 'aborted = a WriteNeedsReview outcome stopped the run before completion; inspect that camera before rerunning.';

-- Per-camera result rows; before_xml enables rollback by PUT-ing it back.
CREATE TABLE IF NOT EXISTS hik_camera_results (
    id              BIGSERIAL PRIMARY KEY,
    job_id          BIGINT NOT NULL REFERENCES hik_apply_jobs(id) ON DELETE CASCADE,
    ip              INET NOT NULL,
    model           TEXT,
    previous_server TEXT,
    previous_port   TEXT,
    status          TEXT NOT NULL,
    detail          TEXT,
    before_xml      TEXT,
    checked_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (job_id, ip)
);
COMMENT ON TABLE hik_camera_results IS 'Outcome per address of a hik_apply_jobs run. Statuses: AlreadyConfigured|WouldChange|ConfiguredVerified|AuthenticationFailed|Timeout|Failed|WriteNeedsReview|NotHikvision.';
COMMENT ON COLUMN hik_camera_results.before_xml IS 'logServer configuration read before any write; PUT back to the same camera /ISAPI/System/logServer to roll back.';

-- Audit ledger: every consequential action, human or machine.
CREATE TABLE IF NOT EXISTS action_audit (
    id     BIGSERIAL PRIMARY KEY,
    actor  TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    detail TEXT,
    at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS action_audit_at_idx ON action_audit (at DESC);
COMMENT ON TABLE action_audit IS 'Append-only audit trail. actor is a username, "token:<name>" for API tokens, or "worker". No secrets are ever stored in detail.';
COMMENT ON COLUMN action_audit.action IS 'Dotted action name: scan.create, scan.cancel, syslog.endpoint.set, syslog.test, syslog.confirm, hik.audit, hik.apply, ntp.endpoint.set, ntp.test, ntp.audit, ntp.apply, token.create, token.revoke.';

-- Scoped API tokens for automation and future agents.
CREATE TABLE IF NOT EXISTS api_tokens (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT UNIQUE NOT NULL,
    token_hash   TEXT NOT NULL,
    scopes       TEXT[] NOT NULL DEFAULT '{read}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ
);
COMMENT ON TABLE api_tokens IS 'Bearer tokens (prefix ucam_) shown once and stored as SHA-256. Scopes: read, scan, syslog_apply.';

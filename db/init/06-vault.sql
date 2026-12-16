-- UCAM camera credential vault.
--
-- Brown-field installations arrive in batches, so a /24 mixes account sets:
-- credentials are stored PER CAMERA (per IP), never per subnet. Passwords are
-- Fernet-encrypted (AES-128-CBC + HMAC) with the VAULT_KEY env secret before
-- they reach this table; the plaintext never touches Postgres, the queue, the
-- ledger or any API response. Cameras with no vault row simply surface a
-- visible 'NoCredentials' outcome instead of failing silently.

CREATE TABLE IF NOT EXISTS camera_credentials (
    ip                 INET PRIMARY KEY,
    username           TEXT NOT NULL,
    password_encrypted TEXT NOT NULL,
    created_by         BIGINT REFERENCES users(id),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
COMMENT ON TABLE camera_credentials IS 'Per-camera operator account for ISAPI/VAPIX access. password_encrypted is Fernet ciphertext keyed by VAULT_KEY; no API ever returns it. Removing a row makes the next run ask again.';
COMMENT ON COLUMN camera_credentials.ip IS 'Camera address; the worker resolves one row per target camera, so mixed-batch subnets work.';

-- 'no_credentials' becomes a visible audit outcome, distinct from a failed login.
ALTER TABLE ip_assets DROP CONSTRAINT IF EXISTS ip_assets_syslog_status_check;
ALTER TABLE ip_assets ADD CONSTRAINT ip_assets_syslog_status_check
    CHECK (syslog_status IN ('configured','would_change','needs_review','failed','not_hikvision','not_axis','no_credentials'));
ALTER TABLE ip_assets DROP CONSTRAINT IF EXISTS ip_assets_ntp_status_check;
ALTER TABLE ip_assets ADD CONSTRAINT ip_assets_ntp_status_check
    CHECK (ntp_status IN ('configured','would_change','needs_review','failed','not_hikvision','not_axis','no_credentials'));
COMMENT ON COLUMN ip_assets.syslog_status IS 'Syslog state after the last audit/apply run by the selected vendor engine: configured|would_change|needs_review|failed|not_hikvision|not_axis|no_credentials; NULL = never checked.';
COMMENT ON COLUMN ip_assets.ntp_status IS 'Time-sync state after the last NTP audit/apply run: configured|would_change|needs_review|failed|not_hikvision|not_axis|no_credentials; NULL = never checked.';

-- UCAM asset metadata: geolocation, operator description, virtual-device host tag.
--
-- Ontology vocabulary, deliberately explicit (these columns are the properties
-- a later triples view maps directly onto: ucam:lat / ucam:lng / rdfs:comment /
-- prov:wasInformedBy... more practically, ucam:runsOn as a transitive object
-- property from a virtual device to the physical (or hosting) asset it runs on.
--
-- Everything here is operator-entered metadata: the scanner never writes it, so
-- re-scans never overwrite it. is_virtual is only ever set by a human; the MAC
-- heuristics merely SUGGEST (see virtual_suggested in the assets API).

ALTER TABLE ip_assets ADD COLUMN IF NOT EXISTS description TEXT;
ALTER TABLE ip_assets ADD COLUMN IF NOT EXISTS lat NUMERIC(9,6);
ALTER TABLE ip_assets ADD COLUMN IF NOT EXISTS lng NUMERIC(10,6);
ALTER TABLE ip_assets ADD COLUMN IF NOT EXISTS is_virtual BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE ip_assets ADD COLUMN IF NOT EXISTS runs_on_id BIGINT REFERENCES ip_assets(id) ON DELETE SET NULL;

-- Coordinates: sane ranges, and only ever as a pair (an orphan latitude is a
-- data-quality bug an ontology consumer would otherwise inherit).
ALTER TABLE ip_assets DROP CONSTRAINT IF EXISTS ip_assets_lat_range;
ALTER TABLE ip_assets ADD CONSTRAINT ip_assets_lat_range CHECK (lat IS NULL OR (lat BETWEEN -90 AND 90));
ALTER TABLE ip_assets DROP CONSTRAINT IF EXISTS ip_assets_lng_range;
ALTER TABLE ip_assets ADD CONSTRAINT ip_assets_lng_range CHECK (lng IS NULL OR (lng BETWEEN -180 AND 180));
ALTER TABLE ip_assets DROP CONSTRAINT IF EXISTS ip_assets_geo_pair;
ALTER TABLE ip_assets ADD CONSTRAINT ip_assets_geo_pair CHECK ((lat IS NULL) = (lng IS NULL));

COMMENT ON COLUMN ip_assets.description IS 'Free-text operator note (what this device is, where it physically sits, why it matters). Never written by the scanner. Ontology: rdfs:comment.';
COMMENT ON COLUMN ip_assets.lat IS 'WGS84 latitude, operator-entered (-90..90). Set only together with lng. Ontology: geo:lat.';
COMMENT ON COLUMN ip_assets.lng IS 'WGS84 longitude, operator-entered (-180..180). Set only together with lat. Ontology: geo:long.';
COMMENT ON COLUMN ip_assets.is_virtual IS 'TRUE = this address is a virtual device (VM/container). Set by the operator only; scan heuristics merely suggest. Ontology: ucam:VirtualDevice.';
COMMENT ON COLUMN ip_assets.runs_on_id IS 'Host asset this virtual device runs on (inventory-only reference, self-reference and cycles rejected in the API; cleared when the host is deleted). NULL while is_virtual = FALSE. Ontology: ucam:runsOn, transitive.';
CREATE INDEX IF NOT EXISTS ip_assets_runs_on_idx ON ip_assets (runs_on_id) WHERE runs_on_id IS NOT NULL;

-- The agent view grows the new properties (DROP+CREATE: columns are added
-- mid-position; the grant below re-exposes it).
DROP VIEW IF EXISTS v_assets;
CREATE VIEW v_assets AS
SELECT host(a.ip) AS ip_address, a.mac AS mac_address, a.vendor AS hardware_vendor,
       a.hostname, a.os_guess AS os_fingerprint, a.alive AS is_alive,
       a.camera_vendor AS camera_vendor_override,
       a.device_model AS camera_model, a.firmware_version, a.serial_number,
       a.syslog_status, a.syslog_server, a.ntp_status, a.ntp_server,
       a.description, a.lat AS latitude, a.lng AS longitude,
       a.is_virtual AS is_virtual_device, host(h.ip) AS runs_on_ip,
       a.first_seen AS first_observed_at, a.last_seen AS last_observed_at
FROM ip_assets a
LEFT JOIN ip_assets h ON h.id = a.runs_on_id;
COMMENT ON VIEW v_assets IS 'Network asset inventory: one row per known IPv4 address with lifecycle timestamps, operator metadata (description, WGS84 position, virtual-device host link), optional ISAPI-enriched camera identity, Hikvision syslog state and per-subnet NTP/time-sync state.';

GRANT SELECT ON v_assets, v_subnets, v_ntp_endpoints, v_camera_ntp_state TO ucam_agent;

# Regenerate db/init/08-camera-hints.sql from the IEEE OUI registry:
#   1. download https://standards-oui.ieee.org/oui/oui.txt
#   2. python tools/gen_oui.py [path-to-oui.txt] [output.sql]
# The committed SQL stays deployable offline; only regeneration needs the file.
import io
import os
import re
import sys

_here = os.path.dirname(os.path.abspath(__file__))
SRC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(_here, "oui.txt")
OUT = (sys.argv[2] if len(sys.argv) > 2
       else os.path.join(_here, "..", "db", "init", "08-camera-hints.sql"))

# Vendor-name patterns that make an OUI holder a CCTV / video-surveillance
# maker (uppercase substring of the IEEE registrant name). Extend freely:
# INSERT INTO oui_vendors ... works too, no redeploy needed for new rows.
CAMERA_PATTERNS = [
    "HIKVISION", "DAHUA", "AXIS COMMUNICATIONS", "HANWHA", "WISENET",
    "UNIVIEW", "GEOVISION", "ARECONT", "TIANDY", "VIVOTEK", "MOBOTIX",
    "AVTECH", "DIGITAL PLUS", "INTELLIAN", "TECHWIN", "SAMSUNG ELECTRO-MECHANICS",
    "SNS VOC", "PELCO", "BQTECH", "MINRAY", "QVIS", "TRUVIS",
    "SUNELL", "GSD TECHNOLOGY", "DALLMEHIE", "FACE SYSTEMS",
    "SECURITAS INDITRON", "OPTELECOM DIGITAL", "INTERLUBE",
]
# Hypervisor / virtualisation vendors (device_class only; the virtual-device
# SUGGESTION additionally uses the explicit prefixes + local-bit rule).
HYPER_PATTERNS = ["VMWARE", "PARALLELS", "INNOTEK", "XEN", "PROXMOX"]
# Explicit prefix overrides (kept from UCAM's original hand table, plus the
# classic Axis range that predates name registration consistency).
OVERRIDES = {
    "00:0C:29": ("VMware", "hypervisor"),
    "00:05:69": ("VMware", "hypervisor"),
    "00:15:5D": ("Microsoft Hyper-V", "hypervisor"),
    "00:50:56": ("VMware", "hypervisor"),
    "00:1C:42": ("Parallels", "hypervisor"),
    "08:00:27": ("VirtualBox", "hypervisor"),
    "00:16:3E": ("Xen", "hypervisor"),
    "00:0D:3A": ("Microsoft Hyper-V", "hypervisor"),
    "00:40:8C": ("Axis Communications", "camera"),
    "E8:72:CB": ("Magni Systems", "camera"),  # common on Axis-based cameras
}

line_re = re.compile(r"^([0-9A-F]{2}[:-][0-9A-F]{2}[:-][0-9A-F]{2})\s+\(hex\)\s+(.+?)\s*$", re.IGNORECASE)

entries: dict[str, str] = {}
with io.open(SRC, "r", encoding="utf-8", errors="replace") as f:
    for ln in f:
        m = line_re.match(ln)
        if m:
            pfx = m.group(1).upper().replace("-", ":")
            if pfx not in entries:  # first registrant wins on duplicates
                entries[pfx] = m.group(2).strip()

for pfx, (v, _cls) in OVERRIDES.items():
    entries[pfx] = v

def classify(prefix: str, vendor: str) -> str:
    if prefix in OVERRIDES:
        return OVERRIDES[prefix][1]
    name = vendor.upper()
    if any(re.search(r"\b" + p + r"\b", name) for p in CAMERA_PATTERNS):
        return "camera"
    if any(re.search(r"\b" + p + r"\b", name) for p in HYPER_PATTERNS):
        return "hypervisor"
    return "other"

cameras = sum(1 for p, v in entries.items() if classify(p, v) == "camera")
hypers = sum(1 for p, v in entries.items() if classify(p, v) == "hypervisor")
print(f"OUIs: {len(entries)}  camera-class: {cameras}  hypervisor-class: {hypers}")

def esc(s: str) -> str:
    return s.replace("'", "''")

buf = io.StringIO()
buf.write("""-- UCAM: MAC-vendor registry + scan-time camera suggestions.
--
-- oui_vendors is the IEEE OUI registry (generated from standards-oui.ieee.org
-- oui.txt), stamped with a coarse device_class. device_class='camera' comes
-- from a curated vendor-name pattern list: a MAC from such a range is strong
-- evidence of a CCTV device. device_class='hypervisor' marks virtualisation
-- vendors (feeds the "likely virtual" suggestion together with the
-- locally-administered-bit rule).
--
-- camera_suggested / camera_suggested_reason on ip_assets are the SCANNER'S
-- OPINION, recomputed on every scan from correlated evidence (OUI class, open
-- RTSP/554, Dahua 37777, Hikvision 8000, service banners). They NEVER enable
-- a vendor engine - operator classification in the dropdown remains the only
-- thing that activates one. Ontology: ucam:cameraSuggested with
-- ucam:suggestionEvidence (the reason string doubles as provenance).
--
-- NOTE: re-running this file re-seeds oui_vendors from the IEEE snapshot and
-- discards manual rows; add your own rows after the last load, and keep a
-- copy of manual INSERTs (they are cheap to replay).

CREATE TABLE IF NOT EXISTS oui_vendors (
    prefix       TEXT PRIMARY KEY,
    vendor       TEXT NOT NULL,
    device_class TEXT NOT NULL DEFAULT 'other'
                 CHECK (device_class IN ('camera','hypervisor','other'))
);
COMMENT ON TABLE oui_vendors IS 'IEEE OUI registry: MAC prefix -> registrant, stamped camera/hypervisor/other. device_class=camera makes a MAC a strong CCTV indicator; extend with INSERTs on unknown prefixes.';
COMMENT ON COLUMN oui_vendors.prefix IS 'Upper-case first three octets of a MAC, e.g. ''00:40:8C''.';
COMMENT ON COLUMN oui_vendors.vendor IS 'IEEE registrant name (the organisation that bought the MAC range).';
COMMENT ON COLUMN oui_vendors.device_class IS '''camera'': maker primarily builds surveillance gear; ''hypervisor'': virtualisation software; ''other'': everything else.';

TRUNCATE oui_vendors;
COPY oui_vendors (prefix, vendor, device_class) FROM STDIN;
""")
for pfx in sorted(entries):
    v = entries[pfx]
    buf.write(f"{pfx}\t{esc(v)}\t{classify(pfx, v)}\n")
buf.write("\\.\n")

buf.write("""
ALTER TABLE ip_assets ADD COLUMN IF NOT EXISTS camera_suggested BOOLEAN;
ALTER TABLE ip_assets ADD COLUMN IF NOT EXISTS camera_suggested_reason TEXT;
COMMENT ON COLUMN ip_assets.camera_suggested IS 'Scanner opinion: this address shows CCTV evidence (OUI of a camera maker, open RTSP/554, Dahua 37777, Hikvision 8000 or a surveillance service banner). NULL = never scanned with the camera heuristics. Never activates an engine - operator classification stays authoritative. Ontology: ucam:cameraSuggested.';
COMMENT ON COLUMN ip_assets.camera_suggested_reason IS 'Human-readable evidence behind camera_suggested, e.g. ''MAC 68:A9:DE (Hikvision); RTSP/554; banner Hikvision ISAPI''. Empty when no evidence. Ontology: ucam:suggestionEvidence.';

-- Agent view grows the camera-opinion properties.
DROP VIEW IF EXISTS v_assets;
CREATE VIEW v_assets AS
SELECT host(a.ip) AS ip_address, a.mac AS mac_address, a.vendor AS hardware_vendor,
       a.hostname, a.os_guess AS os_fingerprint, a.alive AS is_alive,
       a.camera_vendor AS camera_vendor_override,
       a.camera_suggested AS camera_suggested,
       a.camera_suggested_reason AS camera_suggested_evidence,
       a.device_model AS camera_model, a.firmware_version, a.serial_number,
       a.syslog_status, a.syslog_server, a.ntp_status, a.ntp_server,
       a.description, a.lat AS latitude, a.lng AS longitude,
       a.is_virtual AS is_virtual_device, host(h.ip) AS runs_on_ip,
       a.first_seen AS first_observed_at, a.last_seen AS last_observed_at
FROM ip_assets a
LEFT JOIN ip_assets h ON h.id = a.runs_on_id;
COMMENT ON VIEW v_assets IS 'Network asset inventory: one row per known IPv4 address with lifecycle timestamps, operator metadata (description, WGS84 position, virtual-device host link), scanner camera suggestion + evidence, optional ISAPI-enriched camera identity, Hikvision syslog state and per-subnet NTP/time-sync state.';

GRANT SELECT ON v_assets, v_subnets, v_ntp_endpoints, v_camera_ntp_state TO ucam_agent;
GRANT SELECT ON oui_vendors TO ucam_agent;
""")

with io.open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(buf.getvalue())
print("written", OUT)

"""Hikvision ISAPI syslog audit/apply — Python port of Set-HikvisionSyslog.ps1 v1.1.

Safety rules preserved from the PowerShell original:
  * identify the device first: only DS-2* / iDS-2* / DS-QACAM models are touched
  * read + validate logServer capabilities before any write
  * never bypass TLS certificate validation; Digest auth; 8 s timeouts
  * preserve every unrelated field of the logServer document (incl. transport)
  * apply: save before-XML, PUT, read back and verify, else WriteNeedsReview
  * auth failures are recorded and skipped, never retried with the same account
"""

import re
import xml.etree.ElementTree as ET
from urllib import error, request

TIMEOUT_SECONDS = 8
MODEL_RE = re.compile(r"^(DS-2|iDS-2|DS-QACAM)")
FIELDS = ("enabled", "addressingFormatType", "ipAddress", "portNo", "transmissionEncryption")

# outcome statuses (mirror the PowerShell tool's results.csv vocabulary)
ALREADY = "AlreadyConfigured"
WOULD_CHANGE = "WouldChange"
VERIFIED = "ConfiguredVerified"
AUTH_FAILED = "AuthenticationFailed"
TIMEOUT = "Timeout"
FAILED = "Failed"
WRITE_REVIEW = "WriteNeedsReview"
NOT_HIK = "NotHikvision"


class HikError(Exception):
    """kind maps to an outcome status; abort=True stops the whole job."""

    def __init__(self, kind: str, message: str, abort: bool = False):
        super().__init__(message)
        self.kind = kind
        self.abort = abort


ENRICHED = "Enriched"

# deviceInfo fields worth persisting into the inventory
DEVICE_FIELDS = {
    "model": "device_model",
    "firmwareVersion": "firmware_version",
    "firmwareReleasedDate": "firmware_release_date",
    "serialNumber": "serial_number",
    "hardwareVersion": "hardware_version",
    "deviceType": "device_type",
}


def enrich_address(ip: str, username: str, password: str,
                   scheme: str = "http", web_port: int = 80) -> dict:
    """Read-only enrichment: pull the full deviceInfo identity of a camera.

    Works for ANY ISAPI device (Hikvision, HiWatch, some Uniview-rebranded units),
    not only the DS-2 models the syslog writer accepts — knowing the firmware of a
    non-DS-2 camera is still valuable inventory data. No writes are ever issued.
    """
    out = {"ip": ip, "status": FAILED, "detail": "", "fields": {}, "model": None}
    client = HikClient(ip, scheme, web_port, username, password)
    device = client.get_xml("ISAPI/System/deviceInfo")
    if _ln(device) != "DeviceInfo":
        out["detail"] = "unexpected deviceInfo response"
        return out
    fields = {}
    for src, dst in DEVICE_FIELDS.items():
        val = _value(device, src)
        if val:
            fields[dst] = val[:120]
    out["model"] = fields.get("device_model")
    if not fields:
        out["detail"] = "deviceInfo contained no recognizable fields"
        return out
    out["fields"] = fields
    out["status"] = ENRICHED
    out["detail"] = f"{fields.get('device_model', '?')} fw {fields.get('firmware_version', '?')}"
    return out


def _ln(el) -> str:
    return el.tag.split("}")[-1]


def _child(root, name):
    for el in root:
        if _ln(el) == name:
            return el
    return None


def _value(root, name) -> str:
    el = _child(root, name)
    return (el.text or "").strip() if el is not None else ""


def _set_value(root, name: str, text: str) -> None:
    ns = root.tag[: root.tag.index("}") + 1] if root.tag.startswith("{") else ""
    el = _child(root, name)
    if el is None:
        el = ET.SubElement(root, f"{ns}{name}")
    el.text = text


class HikClient:
    def __init__(self, ip: str, scheme: str, port: int, username: str, password: str):
        self.base = f"{scheme}://{ip}:{port}/"
        mgr = request.HTTPPasswordMgrWithDefaultRealm()
        mgr.add_password(None, self.base, username, password)
        # Digest first, Basic fallback — mirrors what camera firmware challenges with.
        self.opener = request.build_opener(
            request.HTTPDigestAuthHandler(mgr),
            request.HTTPBasicAuthHandler(mgr),
        )

    def _do(self, method: str, path: str, body: str | None = None) -> str:
        req = request.Request(
            self.base + path,
            data=body.encode("utf-8") if body is not None else None,
            method=method,
            headers={"Content-Type": "application/xml"} if body is not None else {},
        )
        try:
            with self.opener.open(req, timeout=TIMEOUT_SECONDS) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except error.HTTPError as e:
            if e.code in (401, 403):
                raise HikError(AUTH_FAILED, f"HTTP {e.code}")
            raise HikError(FAILED, f"HTTP {e.code}: {method} {path}")
        except (error.URLError, TimeoutError, OSError) as e:
            raise HikError(TIMEOUT, f"timeout/unreachable: {e}")

    def get_xml(self, path: str) -> ET.Element:
        root = ET.fromstring(self._do("GET", path))
        return root

    def put_xml(self, path: str, body: str) -> ET.Element:
        return ET.fromstring(self._do("PUT", path, body))


def _matches(root: ET.Element, server: str, port: int) -> bool:
    return (
        _value(root, "enabled") == "true"
        and _value(root, "addressingFormatType") == "ipaddress"
        and _value(root, "ipAddress") == server
        and _value(root, "portNo") == str(port)
        and _value(root, "transmissionEncryption") == "false"
    )


def process_address(ip: str, endpoint_host: str, endpoint_port: int,
                    username: str, password: str, mode: str,
                    scheme: str = "http", web_port: int = 80) -> dict:
    """Audit or apply one address. Returns a hik_camera_results-shaped dict.

    Raises HikError(kind=WRITE_REVIEW, abort=True) when a write's outcome is
    uncertain — the caller must stop the job.
    """
    out = {"ip": ip, "model": None, "previous_server": None, "previous_port": None,
           "status": FAILED, "detail": "", "before_xml": None}
    client = HikClient(ip, scheme, web_port, username, password)

    device = client.get_xml("ISAPI/System/deviceInfo")
    model = _value(device, "model")
    out["model"] = model
    if _ln(device) != "DeviceInfo" or not MODEL_RE.match(model or ""):
        out["status"] = NOT_HIK
        out["detail"] = f"not a recognized Hikvision camera model ({model or 'unknown'})"
        return out

    raw = client._do("GET", "ISAPI/System/logServer")
    current = ET.fromstring(raw)
    if _ln(current) != "LogServer":
        out["detail"] = "unexpected logServer response"
        return out
    out["before_xml"] = raw
    out["previous_server"] = _value(current, "ipAddress") or _value(current, "hostName")
    out["previous_port"] = _value(current, "portNo")

    cap = client.get_xml("ISAPI/System/logServer/capabilities")
    if _ln(cap) != "LogServerCap":
        out["detail"] = "unexpected capabilities response"
        return out
    for field in FIELDS:
        if _child(cap, field) is None:
            out["detail"] = f"unsupported capability: {field}"
            return out
    def opts(name: str) -> list[str]:
        """Option list for a capability field: <field><opt>a,b</opt></field>,
        falling back to an opt attribute on the field element itself."""
        el = _child(cap, name)
        raw = ""
        if el is not None:
            inner = _child(el, "opt")
            raw = (inner.text or "") if inner is not None else (el.get("opt") or "")
        return [v for v in raw.split(",") if v]

    if "ipaddress" not in opts("addressingFormatType"):
        out["detail"] = "ip address mode not supported"
        return out
    for name, want in (("enabled", "true"), ("transmissionEncryption", "false")):
        o = opts(name)
        if o and want not in o:
            out["detail"] = f"unsupported requested value: {name}={want}"
            return out
    port_el = _child(cap, "portNo")

    def num_bound(name: str) -> int | None:
        """min/max may be attributes of <portNo> or child elements."""
        if port_el is None:
            return None
        raw = (port_el.get(name) or "").strip()
        if not raw:
            inner = _child(port_el, name)
            raw = (inner.text or "").strip() if inner is not None else ""
        return int(raw) if raw.isdigit() else None

    pmin, pmax = num_bound("min"), num_bound("max")
    if pmin is not None and endpoint_port < pmin:
        out["detail"] = "port below device minimum"
        return out
    if pmax is not None and endpoint_port > pmax:
        out["detail"] = "port above device maximum"
        return out
    transport = _value(current, "protocolType")
    if transport and transport != "tcp":
        out["detail"] = f"explicit transport '{transport}'; skipped for separate validation"
        return out

    if _matches(current, endpoint_host, endpoint_port):
        out["status"] = ALREADY
        out["detail"] = "configuration only; confirm message arrival on the receiver separately"
        return out
    if mode == "audit":
        out["status"] = WOULD_CHANGE
        return out

    # apply: write with read-back verification
    _set_value(current, "enabled", "true")
    _set_value(current, "addressingFormatType", "ipaddress")
    _set_value(current, "ipAddress", endpoint_host)
    _set_value(current, "portNo", str(endpoint_port))
    _set_value(current, "transmissionEncryption", "false")
    try:
        reply = client.put_xml("ISAPI/System/logServer", ET.tostring(current, encoding="unicode"))
    except HikError as e:
        # The write may have landed before the error surfaced.
        raise HikError(WRITE_REVIEW, f"write outcome uncertain: {e}", abort=True)
    if _value(reply, "statusCode") != "1":
        out["detail"] = f"device rejected update: {_value(reply, 'statusString')}/{_value(reply, 'subStatusCode')}"
        return out
    after = client.get_xml("ISAPI/System/logServer")
    if not _matches(after, endpoint_host, endpoint_port):
        raise HikError(WRITE_REVIEW, "read-back mismatch; inspect before_xml and re-audit", abort=True)
    out["status"] = VERIFIED
    out["detail"] = "read-back verified; confirm message arrival on the receiver separately"
    return out


# ---------- time / NTP (ISAPI /ISAPI/System/time) ----------

TIME_FIELDS = ("timeMode", "timeZone", "enabledDST", "primaryNTPServer")


def _time_matches(root: ET.Element, ntp_host: str, timezone: str) -> bool:
    return (
        _value(root, "timeMode").upper() == "NTP"
        and _value(root, "primaryNTPServer") == ntp_host
        and _value(root, "timeZone") == timezone
        and _value(root, "enabledDST") == "false"
    )


def process_address_ntp(ip: str, ntp_host: str, timezone: str,
                        username: str, password: str, mode: str,
                        scheme: str = "http", web_port: int = 80) -> dict:
    """Audit or apply time settings on one address. Returns an ntp_camera_results-shaped dict.

    Desired state (everything else in the Time document is preserved verbatim):
    timeMode=NTP, primaryNTPServer=<subnet's NTP server>, timeZone=<enforced>,
    enabledDST=false — so syslog timestamps are comparable across the estate.
    Same safety rules as the syslog engine: DS-2*/iDS-2* models only, read-back
    verification, write-outcome uncertainty aborts the run.
    """
    out = {"ip": ip, "model": None, "previous_ntp_server": None, "previous_timezone": None,
           "status": FAILED, "detail": "", "before_xml": None}
    client = HikClient(ip, scheme, web_port, username, password)

    device = client.get_xml("ISAPI/System/deviceInfo")
    model = _value(device, "model")
    out["model"] = model
    if _ln(device) != "DeviceInfo" or not MODEL_RE.match(model or ""):
        out["status"] = NOT_HIK
        out["detail"] = f"not a recognized Hikvision camera model ({model or 'unknown'})"
        return out

    raw = client._do("GET", "ISAPI/System/time")
    current = ET.fromstring(raw)
    if _ln(current) != "Time":
        out["detail"] = "unexpected /ISAPI/System/time response"
        return out
    out["before_xml"] = raw
    out["previous_ntp_server"] = _value(current, "primaryNTPServer") or None
    out["previous_timezone"] = _value(current, "timeZone") or None

    # capabilities when the firmware offers them: refuse to write fields it does not declare
    try:
        cap = client.get_xml("ISAPI/System/time/capabilities")
    except HikError as e:
        cap = None
        if e.kind == AUTH_FAILED:
            raise
    if cap is not None:
        missing = [f for f in TIME_FIELDS if _child(cap, f) is None]
        if missing:
            out["detail"] = f"time settings not writable on this firmware (no capability for {', '.join(missing)})"
            return out
        cap_mode = _child(cap, "timeMode")
        if cap_mode is not None:
            inner = _child(cap_mode, "opt")
            opts = (inner.text or "") if inner is not None else (cap_mode.get("opt") or "")
            vals = [v.strip().upper() for v in opts.split(",") if v.strip()]
            if vals and "NTP" not in vals:
                out["detail"] = "firmware does not offer NTP time mode"
                return out

    if _time_matches(current, ntp_host, timezone):
        out["status"] = ALREADY
        out["detail"] = f"already NTP-synced to {ntp_host} ({timezone})"
        return out
    if mode == "audit":
        out["status"] = WOULD_CHANGE
        was = out["previous_ntp_server"] or out["previous_timezone"] or "manual time"
        out["detail"] = f"currently '{was}' -> NTP {ntp_host}, {timezone}"
        return out

    # apply: write with read-back verification
    _set_value(current, "timeMode", "NTP")
    _set_value(current, "primaryNTPServer", ntp_host)
    _set_value(current, "timeZone", timezone)
    _set_value(current, "enabledDST", "false")
    try:
        reply = client.put_xml("ISAPI/System/time", ET.tostring(current, encoding="unicode"))
    except HikError as e:
        raise HikError(WRITE_REVIEW, f"write outcome uncertain: {e}", abort=True)
    if _value(reply, "statusCode") != "1":
        out["detail"] = f"device rejected update: {_value(reply, 'statusString')}/{_value(reply, 'subStatusCode')}"
        return out
    after = client.get_xml("ISAPI/System/time")
    if not _time_matches(after, ntp_host, timezone):
        raise HikError(WRITE_REVIEW, "read-back mismatch; inspect before_xml and re-audit", abort=True)
    out["status"] = VERIFIED
    out["detail"] = f"read-back verified: NTP {ntp_host}, {timezone}"
    return out

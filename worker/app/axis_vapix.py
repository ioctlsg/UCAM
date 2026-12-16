"""Axis VAPIX syslog + NTP audit/apply engine.

Same trust model as the Hikvision ISAPI engine, different protocol:
  * VAPIX auth per Axis docs: probe unauthenticated -> 401 + WWW-Authenticate
    -> retry. Digest for HTTP (Basic for HTTPS); both handlers are wired so
    whichever the device offers, it works. Writes need an Administrator account.
  * identify the device first (Properties.BRAND = Axis Communications): a
    device that does not speak VAPIX, or speaks it under another brand, is
    declined as NotAxis — never written to.
  * syslog via /axis-cgi/remotesyslog.cgi (status/setup/enable), NTP + timezone
    via the AXIS OS 11.8+ REST config APIs (network-time-sync.v2, time.v2).
  * every write is followed by a fresh read-back; an uncertain write outcome
    aborts the whole job (WriteNeedsReview, abort=True) exactly like ISAPI.
  * Axis quirk respected: changing remotesyslog server parameters flips
    Enabled back to false, so apply is setup -> enable -> status.
  * auth failures are recorded and skipped, never retried with the same account.

Timezone vocabulary differs by vendor: Axis wants IANA names (Asia/Singapore,
DST rules come from the device's tz database), not Hik-style POSIX strings.
The subnet's ntp endpoint carries both; the API/task layer hands this engine
only its own value.
"""

import json
from urllib import error, request

TIMEOUT_SECONDS = 8

# outcome statuses — the shared vocabulary (see hik_isapi for definitions)
ALREADY = "AlreadyConfigured"
WOULD_CHANGE = "WouldChange"
VERIFIED = "ConfiguredVerified"
AUTH_FAILED = "AuthenticationFailed"
TIMEOUT = "Timeout"
FAILED = "Failed"
WRITE_REVIEW = "WriteNeedsReview"
NOT_AXIS = "NotAxis"
ENRICHED = "Enriched"

TIME_SYNC_API = "config/rest/network-time-sync/v2/ntp/client"
TIME_API_TZ = "config/rest/time/v2/timeZone"


class AxisError(Exception):
    """kind maps to an outcome status; abort=True stops the whole job."""

    def __init__(self, kind: str, message: str, abort: bool = False):
        super().__init__(message)
        self.kind = kind
        self.abort = abort


class AxisClient:
    def __init__(self, ip: str, scheme: str, port: int, username: str, password: str):
        self.base = f"{scheme}://{ip}:{port}/"
        mgr = request.HTTPPasswordMgrWithDefaultRealm()
        mgr.add_password(None, self.base, username, password)
        # Axis offers Digest on HTTP and Basic on HTTPS; answer whichever challenge arrives.
        self.opener = request.build_opener(
            request.HTTPDigestAuthHandler(mgr),
            request.HTTPBasicAuthHandler(mgr),
        )

    def _do(self, method: str, path: str, body: str | None = None,
            content_type: str = "application/json") -> str:
        req = request.Request(
            self.base + path,
            data=body.encode("utf-8") if body is not None else None,
            method=method,
            headers={"Content-Type": content_type} if body is not None else {},
        )
        try:
            with self.opener.open(req, timeout=TIMEOUT_SECONDS) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except error.HTTPError as e:
            if e.code in (401, 403):
                raise AxisError(AUTH_FAILED, f"HTTP {e.code}")
            raise AxisError(FAILED, f"HTTP {e.code}: {method} {path}")
        except (error.URLError, TimeoutError, OSError) as e:
            raise AxisError(TIMEOUT, f"timeout/unreachable: {e}")

    def get_text(self, path: str) -> str:
        return self._do("GET", path)

    def get_json(self, path: str) -> dict:
        return json.loads(self._do("GET", path))

    def post_json(self, path: str, payload: dict) -> dict:
        return json.loads(self._do("POST", path, json.dumps(payload)))

    def patch_json(self, path: str, payload: dict) -> dict:
        return json.loads(self._do("PATCH", path, json.dumps(payload)))


def _device_properties(client: AxisClient) -> dict:
    """Flat {suffix_lower: value} of the Axis Properties bag.

    Primary source is param.cgi (works across AXIS OS generations); the JSON
    basicdeviceinfo.cgi is the fallback for firmware without param.cgi.
    """
    props: dict[str, str] = {}
    try:
        text = client.get_text("axis-cgi/param.cgi?action=list&group=Properties")
        for line in text.splitlines():
            if "=" in line:
                key, _, val = line.partition("=")
                props[key.strip().split(".")[-1].lower()] = val.strip()
    except AxisError as e:
        if e.kind not in (FAILED, TIMEOUT):
            raise
    if props:
        return props
    try:
        resp = client.post_json(
            "axis-cgi/basicdeviceinfo.cgi",
            {"apiVersion": "1.0", "context": "ucam", "method": "getAllProperties"},
        )
    except AxisError as e:
        if e.kind == FAILED:  # 404: no VAPIX here at all
            return {}
        raise
    for key, val in (resp.get("data") or {}).get("Params", {}).items():
        props[key.split(".")[-1].lower()] = str(val)
    return props


def _identity(props: dict) -> tuple[str | None, str | None, str | None, str | None]:
    """(model, firmware, serial, product_type) from a Properties bag."""
    return (
        props.get("productnumber") or props.get("productname") or None,
        props.get("version") or None,
        props.get("serialnumber") or None,
        props.get("producttype") or None,
    )


def _is_axis(props: dict) -> bool:
    return "axis" in (props.get("brand") or "").lower()


def enrich_address(ip: str, username: str, password: str,
                   scheme: str = "http", web_port: int = 80) -> dict:
    """Read-only enrichment: model/firmware/serial over VAPIX. Never writes."""
    out = {"ip": ip, "status": FAILED, "detail": "", "fields": {}, "model": None}
    client = AxisClient(ip, scheme, web_port, username, password)
    props = _device_properties(client)
    if not props:
        out["detail"] = "no VAPIX Properties on this device"
        return out
    model, firmware, serial, ptype = _identity(props)
    out["model"] = model
    fields = {}
    if model:
        fields["device_model"] = model[:120]
    if firmware:
        fields["firmware_version"] = firmware[:120]
    if serial:
        fields["serial_number"] = serial[:120]
    if ptype:
        fields["device_type"] = ptype[:120]
    if not fields:
        out["detail"] = "Properties contained no recognizable fields"
        return out
    if not _is_axis(props):
        # readable, but not an Axis: inventory it anyway, flagged in the detail
        out["detail"] = f"brand '{props.get('brand')}' — inventory only, Axis engines will decline it"
    out["fields"] = fields
    out["status"] = ENRICHED
    out["detail"] = f"{fields.get('device_model', '?')} fw {fields.get('firmware_version', '?')}"
    return out


# ---------- remote syslog (/axis-cgi/remotesyslog.cgi) ----------

def _api_call(client: AxisClient, method: str, params: dict | None = None) -> dict:
    """POST one remotesyslog.cgi method; VAPIX answers 200 even for errors."""
    payload = {"apiVersion": "1.1", "context": "ucam", "method": method}
    if params:
        payload["params"] = params
    resp = client.post_json("axis-cgi/remotesyslog.cgi", payload)
    if "error" in resp:
        err = resp["error"]
        raise AxisError(FAILED, f"remotesyslog {method} error {err.get('code')}: {err.get('message')}")
    return resp.get("data") or {}


def _server_matches(server: dict, host: str, port: int) -> bool:
    return (
        str(server.get("address", "")) == host
        and int(server.get("port") or 0) == port
        and str(server.get("protocol", "")).upper() == "TCP"
    )


def _server_slot_taken(server: dict, host: str, port: int) -> bool:
    """Address+port in use under any protocol: that slot must be rewritten, not duplicated."""
    return str(server.get("address", "")) == host and int(server.get("port") or 0) == port


def process_address(ip: str, endpoint_host: str, endpoint_port: int,
                    username: str, password: str, mode: str,
                    scheme: str = "http", web_port: int = 80) -> dict:
    """Audit or apply remote syslog on one Axis address. Remotesyslog-shaped dict.

    Raises AxisError(kind=WRITE_REVIEW, abort=True) when a write's outcome is
    uncertain — the caller must stop the job.
    """
    out = {"ip": ip, "model": None, "previous_server": None, "previous_port": None,
           "status": FAILED, "detail": "", "before_xml": None}
    client = AxisClient(ip, scheme, web_port, username, password)

    props = _device_properties(client)
    model = _identity(props)[0]
    out["model"] = model
    if not props or not _is_axis(props):
        brand = (props.get("brand") or "no VAPIX").strip()
        out["status"] = NOT_AXIS
        out["detail"] = f"not a recognized Axis device (brand: {brand})"
        return out

    status = _api_call(client, "status")
    servers = status.get("servers") or []
    enabled = bool(status.get("enabled"))
    out["before_xml"] = json.dumps(status)
    if servers:
        out["previous_server"] = str(servers[0].get("address")) or None
        out["previous_port"] = str(servers[0].get("port")) if servers[0].get("port") else None

    match = next((s for s in servers if _server_matches(s, endpoint_host, endpoint_port)), None)
    if enabled and match:
        out["status"] = ALREADY
        out["detail"] = "configuration only; confirm message arrival on the receiver separately"
        return out
    if mode == "audit":
        out["status"] = WOULD_CHANGE
        was = ", ".join(f"{s.get('address')}:{s.get('port')}/{s.get('protocol')}" for s in servers) or "nothing"
        out["detail"] = f"currently '{was}' (enabled={enabled}) -> TCP {endpoint_host}:{endpoint_port}"
        return out

    # apply: setup -> enable -> status read-back (server edits auto-disable the feature,
    # so enable must follow setup; both replies are checked).
    target = {"address": endpoint_host, "port": endpoint_port, "protocol": "TCP",
              "syslogFormat": "RFC5424", "severity": "Informational", "type": "All"}
    keep = [s for s in servers if not _server_slot_taken(s, endpoint_host, endpoint_port)]
    if len(keep) >= 2:
        out["detail"] = "two unrelated syslog servers already configured; no free slot to overwrite"
        return out
    try:
        _api_call(client, "setup", {"servers": [target] + keep})
        _api_call(client, "enable")
    except AxisError as e:
        # the setup may have landed before the enable failed
        raise AxisError(WRITE_REVIEW, f"write outcome uncertain: {e}", abort=True)
    after = _api_call(client, "status")
    if not (after.get("enabled") and any(_server_matches(s, endpoint_host, endpoint_port)
                                         for s in after.get("servers") or [])):
        raise AxisError(WRITE_REVIEW, "read-back mismatch; inspect before_xml and re-audit", abort=True)
    out["status"] = VERIFIED
    out["detail"] = "read-back verified; confirm message arrival on the receiver separately"
    return out


# ---------- time / NTP (AXIS OS 11.8+ REST config APIs) ----------

def _rest_data(client: AxisClient, method: str, path: str, payload: dict | None = None) -> object:
    handler = client.patch_json if method == "PATCH" else client.get_json
    resp = handler(path, payload) if payload is not None else handler(path)
    state = str(resp.get("status", ""))
    if state == "error":
        err = resp.get("error") or {}
        code = str(err.get("code", ""))
        if code == "404" or "not found" in str(err.get("message", "")).lower():
            raise AxisError(FAILED, f"{path}: not available on this AXIS OS (needs 11.8+)")
        raise AxisError(FAILED, f"{path}: {code} {err.get('message')}")
    return resp.get("data")


def _ntp_state(client: AxisClient) -> tuple[dict, str | None]:
    """(ntp client entity, active timezone). Fails cleanly on pre-11.8 firmware."""
    try:
        client_data = _rest_data(client, "GET", TIME_SYNC_API)
        tz_data = _rest_data(client, "GET", TIME_API_TZ)
    except AxisError as e:
        if e.kind == FAILED and "404" in str(e):
            raise AxisError(FAILED, "no time/NTP REST API on this firmware (needs AXIS OS 11.8+)")
        raise
    active = ((tz_data or {}).get("timeZone") or {}).get("activeTimeZone")
    return (client_data or {}).get("ntp", {}).get("client") or client_data or {}, active


def _desired_ok(client_obj: dict, active_tz: str | None, ntp_host: str, timezone: str) -> bool:
    return (
        bool(client_obj.get("enabled"))
        and ntp_host in (client_obj.get("staticServers") or [])
        and active_tz == timezone
    )


def process_address_ntp(ip: str, ntp_host: str, timezone: str,
                        username: str, password: str, mode: str,
                        scheme: str = "http", web_port: int = 80) -> dict:
    """Audit or apply NTP + IANA timezone on one Axis address. ntp_results-shaped dict.

    Desired state: NTP client enabled, static server = the subnet's verified NTP
    server, IANA timezone enforced (DST comes from the tz database itself).
    Everything else on the device (poll intervals, DHCP flags it does not need)
    is preserved. Read-back verified; uncertain writes abort the run.
    """
    out = {"ip": ip, "model": None, "previous_ntp_server": None, "previous_timezone": None,
           "status": FAILED, "detail": "", "before_xml": None}
    client = AxisClient(ip, scheme, web_port, username, password)

    props = _device_properties(client)
    model = _identity(props)[0]
    out["model"] = model
    if not props or not _is_axis(props):
        brand = (props.get("brand") or "no VAPIX").strip()
        out["status"] = NOT_AXIS
        out["detail"] = f"not a recognized Axis device (brand: {brand})"
        return out

    client_obj, active_tz = _ntp_state(client)
    out["before_xml"] = json.dumps({"ntp_client": client_obj, "active_timezone": active_tz})
    statics = client_obj.get("staticServers") or []
    out["previous_ntp_server"] = (statics[0] if statics
                                  else f"servers from {client_obj.get('serversSource', 'unknown')}")
    out["previous_timezone"] = active_tz

    if _desired_ok(client_obj, active_tz, ntp_host, timezone):
        out["status"] = ALREADY
        out["detail"] = f"already NTP-synced to {ntp_host} ({timezone})"
        return out
    if mode == "audit":
        out["status"] = WOULD_CHANGE
        was = f"{out['previous_ntp_server']} ({active_tz or 'tz unknown'})"
        out["detail"] = f"currently '{was}' -> NTP {ntp_host}, {timezone}"
        return out

    # apply: static server list + enabled flag, then the IANA timezone; polls preserved.
    desired = {
        "enabled": True,
        "serversSource": "Manual",
        "staticServers": [ntp_host],
    }
    for keep in ("minimumPoll", "maximumPoll"):
        if isinstance(client_obj.get(keep), int):
            desired[keep] = client_obj[keep]
    try:
        _rest_data(client, "PATCH", TIME_SYNC_API, {"data": desired})
        _rest_data(client, "PATCH", f"{TIME_API_TZ}/iana/timeZone", {"data": timezone})
    except AxisError as e:
        raise AxisError(WRITE_REVIEW, f"write outcome uncertain: {e}", abort=True)
    after_client, after_tz = _ntp_state(client)
    if not _desired_ok(after_client, after_tz, ntp_host, timezone):
        raise AxisError(WRITE_REVIEW, "read-back mismatch; inspect before_xml and re-audit", abort=True)
    out["status"] = VERIFIED
    out["detail"] = f"read-back verified: NTP {ntp_host}, {timezone}"
    return out

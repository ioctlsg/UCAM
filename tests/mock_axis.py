"""Mock Axis VAPIX camera for UCAM end-to-end tests (no real hardware needed).

Speaks the protocols the axis_vapix engine uses, with digest authentication:
  GET  /axis-cgi/param.cgi?action=list&group=Properties
  POST /axis-cgi/basicdeviceinfo.cgi        (getAllProperties)
  POST /axis-cgi/remotesyslog.cgi           (status/setup/enable/disable/test/getSupportedVersions)
  GET/PATCH /config/rest/network-time-sync/v2/ntp/client
  GET  /config/rest/time/v2/timeZone
  PATCH /config/rest/time/v2/timeZone/iana/timeZone

Environment:
  MOCK_MODEL        product number (default M3106-L)
  MOCK_BRAND        Properties.BRAND — set to a non-Axis value to exercise the
                    NotAxis decline path
  MOCK_REJECT_AUTH  "1" -> every request gets HTTP 401 (AuthenticationFailed)
  MOCK_LEGACY       "1" -> no REST config APIs (404): the pre-11.8 firmware path

Digest auth is enforced for real: first request without credentials gets a
401 + WWW-Authenticate challenge, exactly like Axis firmware, and the response
hash is verified against MOCK_USER/MOCK_PASS.

State lives in memory; a container restart resets the camera.
"""

import hashlib
import json
import os
import re
import secrets

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

MODEL = os.environ.get("MOCK_MODEL", "M3106-L")
BRAND = os.environ.get("MOCK_BRAND", "Axis Communications")
REJECT_AUTH = os.environ.get("MOCK_REJECT_AUTH", "0") == "1"
LEGACY = os.environ.get("MOCK_LEGACY", "0") == "1"
USER = os.environ.get("MOCK_USER", "admin")
PASSWORD = os.environ.get("MOCK_PASS", "whatever")

app = FastAPI()

PARAMS = {
    "Properties.BRAND": BRAND,
    "Properties.ProductNumber": MODEL,
    "Properties.ProductType": "NetworkCamera",
    "Properties.Version": "10.16.3",           # AXIS OS build
    "Properties.SerialNumber": "AXIS-MOCK-0042",
    "Properties.WebPageVersion": "v45.89",
}

# factory state: no syslog server, DHCP-sourced NTP, a European timezone —
# so a fresh camera always starts as "WouldChange" for both engines.
syslog_state = {"enabled": False, "servers": []}
ntp_state = {
    "advertisedServers": [],
    "enabled": True,
    "maximumPoll": 10,
    "minimumPoll": 6,
    "serversSource": "DHCP",
    "staticServers": [],
    "synced": False,
    "timeOffset": 0,
    "timeToNextSync": 0,
}
timezone_state = {
    "activeTimeZone": "Europe/Stockholm",
    "dhcp": {"enabled": True, "timeZone": None},
    "iana": {"posixTimeZone": "CET-1CEST,M3.5.0,M10.5.0/3", "timeZone": "Europe/Stockholm"},
    "posix": {"dstEnabled": True, "timeZone": None},
}

NONCES: set[str] = set()


def challenge() -> Response:
    nonce = secrets.token_hex(16)
    NONCES.add(nonce)
    return Response(
        status_code=401,
        headers={"WWW-Authenticate": f'Digest realm="Axis testmock", qop="auth", nonce="{nonce}", algorithm=MD5'},
        content="Unauthorized",
    )


def authorized(request: Request) -> bool:
    if REJECT_AUTH:
        return False
    header = request.headers.get("Authorization", "")
    if not header.startswith("Digest "):
        return False
    fields = {m.group(1): (m.group(2) or m.group(3) or "").strip()
              for m in re.finditer(r'(\w+)=(?:"([^"]*)"|([^,]+))', header)}
    uri = fields.get("uri", "")
    method = request.method

    def h(s: str) -> str:
        return hashlib.md5(s.encode()).hexdigest()

    # Mirror exactly what urllib's HTTPDigestAuthHandler computes client-side.
    ha1 = h(f"{USER}:Axis testmock:{PASSWORD}")
    ha2 = h(f"{method}:{uri}")
    nonce, qop = fields.get("nonce", ""), fields.get("qop", "")
    if qop:
        expected = h(f"{ha1}:{nonce}:{fields.get('nc', '')}:{fields.get('cnonce', '')}:{qop}:{ha2}")
    else:
        expected = h(f"{ha1}:{nonce}:{ha2}")
    return fields.get("response") == expected and nonce in NONCES


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    if request.url.path == "/mock/state":
        return await call_next(request)
    if not authorized(request):
        return challenge()
    return await call_next(request)


@app.get("/axis-cgi/param.cgi")
def param_list(action: str = "", group: str = ""):
    if action != "list" or not group.startswith("Properties"):
        return Response(status_code=404, content="not supported")
    lines = "\r\n".join(f"{k}={v}" for k, v in PARAMS.items())
    return Response(content=lines + "\r\n", media_type="text/plain")


@app.post("/axis-cgi/basicdeviceinfo.cgi")
async def basic_device_info(request: Request):
    body = await request.json()
    if body.get("method") != "getAllProperties":
        return JSONResponse({"apiVersion": body.get("apiVersion", "1.0"),
                             "error": {"code": 2102, "message": "Method not supported"}})
    return {"apiVersion": body.get("apiVersion", "1.0"),
            "context": body.get("context", ""),
            "method": "getAllProperties",
            "data": {"Params": dict(PARAMS)}}


def _server_key(s: dict) -> tuple:
    return (str(s.get("address", "")), int(s.get("port") or 0), str(s.get("protocol", "")).upper())


@app.post("/axis-cgi/remotesyslog.cgi")
async def remote_syslog(request: Request):
    body = await request.json()
    ctx = {"apiVersion": body.get("apiVersion", "1.1"), "context": body.get("context", "")}

    def ok(data: dict) -> dict:
        return {**ctx, "method": body.get("method", ""), "data": data}

    def err(code: int, message: str) -> JSONResponse:
        return JSONResponse({**ctx, "method": body.get("method", ""),
                             "error": {"code": code, "message": message}})

    def state() -> dict:
        return {"enabled": syslog_state["enabled"], "servers": list(syslog_state["servers"])}

    method = body.get("method")
    if method == "getSupportedVersions":
        return {"context": ctx["context"], "method": method, "data": {"apiVersions": ["1.1"]}}
    if method == "status":
        return ok(state())
    if method == "setup":
        servers = ((body.get("params") or {}).get("servers")) or []
        if len(servers) > 2:
            return err(2203, "Too many servers specified")
        cleaned = []
        for s in servers:
            if not s.get("address"):
                return JSONResponse({**ctx, "method": "setup", "error": {
                    "code": 2103, "message": "Required parameter missing",
                    "details": {"propertyName": "address"}}})
            cleaned.append({
                "address": s["address"],
                "port": int(s.get("port") or {"UDP": 514, "TCP": 514, "TLS": 6514}[str(s.get("protocol") or "TCP").upper()]),
                "protocol": str(s.get("protocol") or "TLS").upper(),
                "syslogFormat": s.get("syslogFormat") or "RFC5424",
                "severity": s.get("severity") or "Warning",
                "type": s.get("type") or "All",
            })
        keys = [_server_key(s) for s in cleaned]
        if len(set(keys)) != len(keys):
            return err(2201, "Identical servers not allowed")
        syslog_state["servers"] = cleaned
        # Axis quirk the engine depends on: parameter edits auto-disable the feature
        syslog_state["enabled"] = False
        return ok(state())
    if method == "enable":
        if not syslog_state["servers"]:
            return err(2200, "No server configured")
        syslog_state["enabled"] = True
        return ok(state())
    if method == "disable":
        syslog_state["enabled"] = False
        return ok(state())
    if method == "test":
        if not syslog_state["enabled"]:
            return err(2202, "Remote syslog is disabled, send test message is not possible")
        return ok(state())
    return err(2102, "Method not supported")


# ---------- AXIS OS 11.8+ REST config APIs ----------


def rest_error() -> Response:
    """Pre-11.8 firmware: the REST config APIs simply do not exist."""
    return Response(status_code=404, content="not found")


@app.get("/config/rest/network-time-sync/v2/ntp/client")
def ntp_client_get():
    if LEGACY:
        return rest_error()
    return {"status": "success", "data": {"ntp": {"client": dict(ntp_state)}}}


@app.patch("/config/rest/network-time-sync/v2/ntp/client")
async def ntp_client_patch(request: Request):
    if LEGACY:
        return rest_error()
    data = (await request.json()).get("data") or {}
    if "enabled" in data:
        ntp_state["enabled"] = bool(data["enabled"])
    if "serversSource" in data:
        ntp_state["serversSource"] = str(data["serversSource"])
    if "staticServers" in data:
        ntp_state["staticServers"] = [str(s) for s in data["staticServers"]]
    for k in ("minimumPoll", "maximumPoll"):
        if isinstance(data.get(k), int):
            ntp_state[k] = data[k]
    if ntp_state["serversSource"] != "Manual":
        ntp_state["staticServers"] = []
    ntp_state["synced"] = bool(ntp_state["enabled"] and ntp_state["staticServers"])
    return {"status": "success"}


@app.get("/config/rest/time/v2/timeZone")
def time_zone_get():
    if LEGACY:
        return rest_error()
    return {"status": "success", "data": {"timeZone": dict(timezone_state)}}


@app.patch("/config/rest/time/v2/timeZone/iana/timeZone")
async def time_zone_patch(request: Request):
    if LEGACY:
        return rest_error()
    tz = (await request.json()).get("data")
    if not isinstance(tz, str) or "/" not in tz:
        return rest_error(2104, "Invalid parameter value specified")
    timezone_state["iana"]["timeZone"] = tz
    timezone_state["activeTimeZone"] = tz
    timezone_state["dhcp"]["enabled"] = False
    timezone_state["posix"]["timeZone"] = None
    return {"status": "success"}


@app.get("/mock/state")
def mock_state():
    """Test helper: inspect what this mock camera currently has configured."""
    return {
        "model": MODEL,
        "brand": BRAND,
        "syslog": dict(syslog_state),
        "ntp": dict(ntp_state),
        "timezone": dict(timezone_state),
    }

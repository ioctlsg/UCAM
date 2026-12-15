"""Mock Hikvision ISAPI camera for UCAM end-to-end tests (no real hardware needed).

Serves the endpoints the ISAPI engine uses:
  GET /ISAPI/System/deviceInfo
  GET /ISAPI/System/logServer
  GET /ISAPI/System/logServer/capabilities
  PUT /ISAPI/System/logServer
  GET /ISAPI/System/time
  GET /ISAPI/System/time/capabilities
  PUT /ISAPI/System/time

Environment:
  MOCK_MODEL        device model string (default DS-2CD2132F-IS; any value not
                    matching DS-2*/iDS-2*/DS-QACAM exercises the NotHikvision path)
  MOCK_REJECT_AUTH  "1" -> every request gets HTTP 401 (AuthenticationFailed path)

State lives in memory; a container restart resets the camera.
"""

import os
import re

from fastapi import FastAPI, Request, Response

MODEL = os.environ.get("MOCK_MODEL", "DS-2CD2132F-IS")
REJECT_AUTH = os.environ.get("MOCK_REJECT_AUTH", "0") == "1"
IS_HIK = MODEL.startswith(("DS-2", "iDS-2", "DS-QACAM"))

app = FastAPI()

# in-memory logServer state (starts "nothing configured", like a factory camera).
# No protocolType field on purpose — the validated camera schema has none
# (same finding as the original PowerShell tool).
state = {
    "enabled": "false",
    "addressingFormatType": "ipaddress",
    "ipAddress": "0.0.0.0",
    "portNo": "514",
    "transmissionEncryption": "false",
}

# in-memory time settings: factory state is manual time, UTC, no NTP — so a
# fresh camera always starts as "WouldChange" for the NTP engine.
time_state = {
    "timeMode": "manual",
    "timeZone": "GMT+0:00:00",
    "enabledDST": "false",
    "primaryNTPServer": "0.0.0.0",
    "secondaryNTPServer": "0.0.0.0",
    "NTPPort": "123",
}

FIELDS = list(state.keys())
TIME_FIELDS = list(time_state.keys())


def auth_gate(request: Request) -> Response | None:
    if REJECT_AUTH:
        return Response(status_code=401, content="Unauthorized")
    return None


def xml(body: str) -> Response:
    return Response(content=body, media_type="application/xml")


@app.get("/ISAPI/System/deviceInfo")
def device_info(request: Request):
    denied = auth_gate(request)
    if denied:
        return denied
    return xml(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<DeviceInfo xmlns="http://www.isapi.org/ver20/XMLSchema" version="2.0">'
        f"<model>{MODEL}</model><serialNumber>MOCK-0001</serialNumber>"
        "<firmwareVersion>V5.7.0</firmwareVersion></DeviceInfo>"
    )


CAPABILITIES = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<LogServerCap xmlns="http://www.isapi.org/ver20/XMLSchema" version="2.0">'
    '<enabled><type>bool</type></enabled>'
    '<addressingFormatType><type>string</type><opt>ipaddress,hostname</opt></addressingFormatType>'
    "<ipAddress><type>string</type></ipAddress>"
    "<portNo><type>int</type><min>1</min><max>65535</max></portNo>"
    "<transmissionEncryption><type>bool</type><opt>true,false</opt></transmissionEncryption>"
    "</LogServerCap>"
)


@app.get("/ISAPI/System/logServer/capabilities")
def log_server_caps(request: Request):
    denied = auth_gate(request)
    if denied:
        return denied
    return xml(CAPABILITIES)


@app.get("/ISAPI/System/logServer")
def log_server_get(request: Request):
    denied = auth_gate(request)
    if denied:
        return denied
    body = "".join(f"<{k}>{state[k]}</{k}>" for k in FIELDS)
    return xml(
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<LogServer xmlns="http://www.isapi.org/ver20/XMLSchema" version="2.0">{body}</LogServer>'
    )


@app.put("/ISAPI/System/logServer")
async def log_server_put(request: Request):
    denied = auth_gate(request)
    if denied:
        return denied
    raw = (await request.body()).decode("utf-8", errors="replace")
    # real ISAPI parsers are namespace-aware; strip prefixes so both
    # plain and ns-prefixed (as our engine PUTs) documents parse the same way
    raw = re.sub(r"<(/?)\s*[A-Za-z0-9_\-]+:", r"<\1", raw)
    updated = {}
    for k in FIELDS:
        tag = f"<{k}>"
        if tag in raw:
            updated[k] = raw.split(tag, 1)[1].split("</", 1)[0]
    state.update(updated)
    return xml(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<ResponseStatus xmlns="http://www.isapi.org/ver20/XMLSchema" version="2.0">'
        "<requestUrl>/ISAPI/System/logServer</requestUrl><statusCode>1</statusCode>"
        "<statusString>OK</statusString><subStatusCode>ok</subStatusCode></ResponseStatus>"
    )


TIME_CAPABILITIES = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<TimeCap xmlns="http://www.isapi.org/ver20/XMLSchema" version="2.0">'
    '<timeMode><type>string</type><opt>manual,NTP</opt></timeMode>'
    "<timeZone><type>string</type></timeZone>"
    "<enabledDST><type>bool</type><opt>true,false</opt></enabledDST>"
    "<primaryNTPServer><type>string</type></primaryNTPServer>"
    "<secondaryNTPServer><type>string</type></secondaryNTPServer>"
    "<NTPPort><type>int</type><min>1</min><max>65535</max></NTPPort>"
    "</TimeCap>"
)


@app.get("/ISAPI/System/time")
def time_get(request: Request):
    denied = auth_gate(request)
    if denied:
        return denied
    body = "".join(f"<{k}>{time_state[k]}</{k}>" for k in TIME_FIELDS)
    return xml(
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<Time xmlns="http://www.isapi.org/ver20/XMLSchema" version="2.0">{body}</Time>'
    )


@app.get("/ISAPI/System/time/capabilities")
def time_caps(request: Request):
    denied = auth_gate(request)
    if denied:
        return denied
    return xml(TIME_CAPABILITIES)


@app.put("/ISAPI/System/time")
async def time_put(request: Request):
    denied = auth_gate(request)
    if denied:
        return denied
    raw = (await request.body()).decode("utf-8", errors="replace")
    raw = re.sub(r"<(/?)\s*[A-Za-z0-9_\-]+:", r"<\1", raw)
    updated = {}
    for k in TIME_FIELDS:
        tag = f"<{k}>"
        if tag in raw:
            updated[k] = raw.split(tag, 1)[1].split("</", 1)[0]
    time_state.update(updated)
    return xml(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<ResponseStatus xmlns="http://www.isapi.org/ver20/XMLSchema" version="2.0">'
        "<requestUrl>/ISAPI/System/time</requestUrl><statusCode>1</statusCode>"
        "<statusString>OK</statusString><subStatusCode>ok</subStatusCode></ResponseStatus>"
    )


@app.get("/mock/state")
def mock_state():
    """Test helper: inspect what this mock camera currently has configured."""
    return {"model": MODEL, "logServer": state, "time": time_state}

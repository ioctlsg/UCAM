"""MAC-vendor resolution and the scan-time camera opinion.

The OUI registry lives in Postgres (oui_vendors, seeded from the IEEE
registry by db/init/08-camera-hints.sql) so it can be extended with one
INSERT and read by agents, instead of a compiled-in dict.

camera_evidence() correlates the signals a camera leaves behind:

  primary (either one is enough to SUGGEST a camera):
    - MAC belongs to an OUI whose registrant primarily builds surveillance
      gear (device_class = 'camera')
    - open RTSP/554
    - open 37777 (Dahua private protocol)
    - a service banner naming surveillance firmware (works ACROSS ROUTERS,
      where MACs are invisible because only ARP reveals them)
  supporting (recorded, never sufficient alone - HTTP-alt traffic also
  lives here):
    - open 8000 (Hikvision private/ISAPI-alt)

The result is stored per asset on every scan as camera_suggested +
camera_suggested_reason. It is an opinion with receipts: it NEVER selects a
vendor engine or touches ip_assets.camera_vendor - operator classification
in the dropdown stays the only thing that activates one.
"""

import re

from .db import query

_BANNER_RE = re.compile(
    r"hikvision|isapi|dahua|netwave|axis network videoserver|vapix|onvif"
    r"|hanwha|wisenet|uniview|geovision|arecont|mobotix|vivotek"
    r"|bosch security|techwin|bosch rexroth security",
    re.IGNORECASE,
)

_PRIMARY_PORTS = {554: "RTSP/554", 37777: "Dahua/37777"}
_SUPPORTING_PORTS = {8000: "Hik-Private/8000"}


def lookup_oui(mac: str | None) -> tuple[str | None, str | None]:
    """Return (vendor, device_class) for a MAC's OUI, or (None, None)."""
    if not mac:
        return None, None
    row = query(
        "SELECT vendor, device_class FROM oui_vendors WHERE prefix = %s",
        (mac.upper()[:8],),
        one=True,
    )
    return (row["vendor"], row["device_class"]) if row else (None, None)


def camera_evidence(host: dict, oui_vendor: str | None, oui_class: str | None) -> tuple[bool, str | None]:
    """Correlate MAC class, open ports and service banners into a suggestion.

    host is the scan-side dict (ip/mac/ports). Returns (suggested, reason).
    """
    ev: list[str] = []
    mac = host.get("mac")
    if oui_class == "camera" and mac:
        ev.append(f"MAC {mac} ({oui_vendor})")

    open_ports = {p["port"] for p in host.get("ports", []) if p.get("state") == "open"}
    for port, label in _PRIMARY_PORTS.items():
        if port in open_ports:
            ev.append(label)

    for p in host.get("ports", []):
        if p.get("state") != "open":
            continue
        banner = " ".join(x for x in (p.get("service"), p.get("product"), p.get("version"), p.get("banner")) if x)
        if banner and _BANNER_RE.search(banner):
            ev.append(f"banner {banner}")
            break  # one naming banner is proof enough

    if ev:  # supporting signals only ride along when something already spoke
        for port, label in _SUPPORTING_PORTS.items():
            if port in open_ports:
                ev.append(label)
    return (True, "; ".join(ev)) if ev else (False, None)

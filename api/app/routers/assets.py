import csv
import datetime
import io
import ipaddress

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel

from ..db import execute, query
from ..deps import audit, require_scope

router = APIRouter(prefix="/assets", tags=["assets"])

# Whitelisted ORDER BY columns -> no injection surface
SORTABLE = {
    "ip": "a.ip",
    "last_seen": "a.last_seen",
    "first_seen": "a.first_seen",
    "hostname": "lower(a.hostname)",
    "vendor": "lower(a.vendor)",
    "os": "lower(a.os_guess)",
}

# Scan-data suggestion only — a hint for the UI, never an instruction to probe.
AUTO_HIK_EXPR = """(
    position('hik' in lower(coalesce(a.vendor, ''))) > 0
    OR EXISTS (SELECT 1 FROM asset_ports c1 WHERE c1.asset_id = a.id
               AND position('hikvision' in lower(coalesce(c1.product, ''))) > 0)
    OR (EXISTS (SELECT 1 FROM asset_ports c2 WHERE c2.asset_id = a.id AND c2.port = 554)
        AND EXISTS (SELECT 1 FROM asset_ports c3 WHERE c3.asset_id = a.id
                    AND c3.port IN (80, 443, 8000)))
)"""

# Suggestion from scan data only. Engines (enrich/audit/apply, later NTP) run ONLY
# on assets the operator explicitly selected in the dropdown — see HIK_RESOLVED_EXPR.
RTSP_EXPR = """EXISTS (SELECT 1 FROM asset_ports r WHERE r.asset_id = a.id AND r.port = 554)"""

# Engines (enrich/audit/apply, NTP) run ONLY on the operator's explicit choice.
HIK_RESOLVED_EXPR = "coalesce(a.camera_vendor, '') = 'hikvision'"
# Any vendor with a shipped engine (rollups, enrichment counts, job targeting).
SELECTED_ENGINE_EXPR = "coalesce(a.camera_vendor, '') IN ('hikvision', 'axis')"

SELECT_ASSETS = f"""
SELECT a.id, host(a.ip) AS ip, a.mac, a.vendor, a.hostname, a.os_guess,
       a.alive, a.syslog_status, a.syslog_server, a.ntp_status, a.ntp_server,
       a.first_seen, a.last_seen,
       a.device_model, a.firmware_version, a.firmware_release_date, a.serial_number,
       a.hardware_version, a.device_type, a.device_checked_at,
       a.camera_vendor,
       {HIK_RESOLVED_EXPR} AS hik_candidate,
       (a.camera_vendor IS NULL AND {AUTO_HIK_EXPR}) AS hik_suggested,
       ({RTSP_EXPR} OR a.camera_vendor IS NOT NULL) AS camera_asset,
       COALESCE(
           string_agg(
               CASE WHEN p.service IS NULL THEN p.port || '/' || p.protocol
                    ELSE p.port || '/' || p.protocol || ' ' || p.service END,
               ', ' ORDER BY p.port, p.protocol),
           '') AS services
FROM ip_assets a
LEFT JOIN asset_ports p ON p.asset_id = a.id
"""


def _where(q: str | None, alive: bool | None, syslog: str | None = None, ntp: str | None = None):
    clauses, params = [], []
    if q:
        clauses.append(
            "(a.ip::text ILIKE '%%' || %s || '%%' OR a.hostname ILIKE '%%' || %s || '%%'"
            " OR a.mac ILIKE '%%' || %s || '%%' OR a.vendor ILIKE '%%' || %s || '%%')"
        )
        params.extend([q, q, q, q])
    if alive is not None:
        clauses.append("a.alive = %s")
        params.append(alive)
    if syslog in ("none", "unset"):
        clauses.append("a.syslog_status IS NULL")
    elif syslog:
        clauses.append("a.syslog_status = %s")
        params.append(syslog)
    if ntp in ("none", "unset"):
        clauses.append("a.ntp_status IS NULL")
    elif ntp:
        clauses.append("a.ntp_status = %s")
        params.append(ntp)
    return ("WHERE " + " AND ".join(clauses)) if clauses else "", params


def _order(sort: str | None, dirn: str | None, default: str = "last_seen") -> str:
    col = SORTABLE.get(sort or default, SORTABLE[default])
    return f"{col} {'ASC' if (dirn or 'desc').lower() == 'asc' else 'DESC'} NULLS LAST"


def _check_subnet(subnet: str | None) -> str | None:
    if not subnet:
        return None
    try:
        net = ipaddress.ip_network(subnet.strip(), strict=False)
    except ValueError:
        raise HTTPException(status_code=422, detail=f"'{subnet}' is not a valid CIDR")
    if net.version != 4:
        raise HTTPException(status_code=422, detail="Only IPv4 subnets are supported")
    return str(net)


@router.get("/subnets")
def list_subnets(
    principal: dict = Depends(require_scope("read")),
    q: str | None = Query(default=None),
    alive: bool | None = None,
    sort: str = Query(default="ip"),
    dir: str = Query(default="asc"),
    limit: int = Query(default=50, le=500),
    offset: int = Query(default=0, ge=0),
):
    """Landing view: one row per /24 with asset counts."""
    where, params = _where(q, alive)
    octets = " || '.' || ".join(f"split_part(host(a.ip), '.', {i})" for i in (1, 2, 3))
    subnet_expr = f"concat({octets}, '.0/24')"
    # distinct /24 count for pagination
    total_n = query(
        f"SELECT count(*) AS n FROM (SELECT 1 FROM ip_assets a {where} GROUP BY {subnet_expr}) s",
        params,
        one=True,
    )["n"]
    dirsql = "ASC" if (dir or "asc").lower() == "asc" else "DESC"
    sortsql = {"subnet": "min(a.ip)", "total": "count(*)", "alive": 'count(*) FILTER (WHERE a.alive)', "last_seen": "max(a.last_seen)"}
    order = f"{sortsql.get(sort, 'min(a.ip)')} {dirsql}"
    rows = query(
        f"""
        SELECT {subnet_expr} AS subnet,
               count(*) AS total,
               count(*) FILTER (WHERE a.alive) AS alive,
               count(*) FILTER (WHERE a.syslog_status = 'configured') AS syslog_configured,
               count(*) FILTER (WHERE {SELECTED_ENGINE_EXPR}) AS camera_candidates,
               count(*) FILTER (WHERE a.camera_vendor IS NULL AND {AUTO_HIK_EXPR}) AS hik_suggested,
               count(*) FILTER (WHERE {RTSP_EXPR}) AS rtsp_cameras,
               count(*) FILTER (WHERE a.device_checked_at IS NOT NULL) AS cameras_enriched,
               count(*) FILTER (WHERE a.ntp_status = 'configured') AS ntp_configured,
               max(ne.status) AS ntp_status,
               max(host(ne.host)) AS ntp_host,
               max(ne.port) AS ntp_port,
               max(ne.timezone) AS ntp_timezone,
               max(ne.timezone_iana) AS ntp_timezone_iana,
               max(ne.verified_at) AS ntp_verified_at,
               min(a.first_seen) AS first_seen,
               max(a.last_seen) AS last_seen
        FROM ip_assets a
        LEFT JOIN ntp_endpoints ne ON ne.subnet::text = {subnet_expr}
        {where}
        GROUP BY {subnet_expr}
        ORDER BY {order}
        LIMIT %s OFFSET %s
        """,
        params + [limit, offset],
    )
    return {"total": total_n, "items": rows}


@router.get("")
def list_assets(
    principal: dict = Depends(require_scope("read")),
    q: str | None = Query(default=None, description="Search IP / hostname / MAC / vendor"),
    alive: bool | None = None,
    subnet: str | None = Query(default=None, description="Restrict to a CIDR, e.g. 10.0.5.0/24"),
    syslog: str | None = Query(default=None, description="Filter: none|configured|would_change|needs_review|failed|not_hikvision|not_axis"),
    ntp: str | None = Query(default=None, description="NTP filter: none|configured|would_change|needs_review|failed|not_hikvision|not_axis"),
    sort: str = Query(default="last_seen"),
    dir: str = Query(default="desc"),
    limit: int = Query(default=50, le=500),
    offset: int = Query(default=0, ge=0),
):
    where, params = _where(q, alive, syslog, ntp)
    net = _check_subnet(subnet)
    if net:
        where = (where + " AND " if where else "WHERE ") + "a.ip <<= %s::cidr"
        params.append(net)
    total = query(f"SELECT count(*) AS n FROM ip_assets a {where}", params, one=True)["n"]
    rows = query(
        f"{SELECT_ASSETS} {where} GROUP BY a.id ORDER BY {_order(sort, dir)}, a.id LIMIT %s OFFSET %s",
        params + [limit, offset],
    )
    return {"total": total, "items": rows}


@router.get("/export")
def export_assets(
    principal: dict = Depends(require_scope("read")),
    q: str | None = None,
    alive: bool | None = None,
    subnet: str | None = None,
    syslog: str | None = None,
    ntp: str | None = None,
):
    """Download the inventory as CSV. Honours the same filters as the list view."""
    where, params = _where(q, alive, syslog, ntp)
    net = _check_subnet(subnet)
    if net:
        where = (where + " AND " if where else "WHERE ") + "a.ip <<= %s::cidr"
        params.append(net)
    rows = query(f"{SELECT_ASSETS} {where} GROUP BY a.id ORDER BY a.ip::inet", params)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ip", "mac", "vendor", "hostname", "os", "alive", "camera_vendor", "camera_model", "firmware_version", "firmware_release_date", "serial_number", "hardware_version", "device_type", "syslog_status", "syslog_server", "ntp_status", "ntp_server", "services", "first_seen", "last_seen"])
    for a in rows:
        writer.writerow(
            [
                a["ip"],
                a["mac"] or "",
                a["vendor"] or "",
                a["hostname"] or "",
                a["os_guess"] or "",
                "yes" if a["alive"] else "no",
                a["camera_vendor"] or "",
                a["device_model"] or "",
                a["firmware_version"] or "",
                a["firmware_release_date"] or "",
                a["serial_number"] or "",
                a["hardware_version"] or "",
                a["device_type"] or "",
                a["syslog_status"] or "",
                a["syslog_server"] or "",
                a["ntp_status"] or "",
                a["ntp_server"] or "",
                a["services"] or "",
                a["first_seen"].isoformat() if a["first_seen"] else "",
                a["last_seen"].isoformat() if a["last_seen"] else "",
            ]
        )
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M")
    # utf-8-sig BOM so Excel opens the file with correct encoding
    return Response(
        content=buf.getvalue().encode("utf-8-sig"),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="ucam-assets-{stamp}.csv"'},
    )


@router.get("/vendors")
def list_vendors(principal: dict = Depends(require_scope("read"))):
    """Controlled vocabulary for the camera-vendor dropdown (registry-driven)."""
    return query(
        "SELECT code, display_name, engine, supports_enrich, supports_syslog"
        " FROM camera_vendor_registry ORDER BY sort"
    )


class VendorBody(BaseModel):
    camera_vendor: str | None  # null = not chosen yet (suggestion only); 'none' = not a camera


@router.patch("/{asset_id}")
def set_vendor(asset_id: int, body: VendorBody, principal: dict = Depends(require_scope("syslog_apply"))):
    """Classify an asset's camera vendor manually; persists across re-scans."""
    asset = query("SELECT id, host(ip) AS ip, camera_vendor FROM ip_assets WHERE id = %s", (asset_id,), one=True)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    v = (body.camera_vendor or "").strip().lower() or None
    if v is not None and v != "none":
        reg = query(
            "SELECT engine FROM camera_vendor_registry WHERE code = %s", (v,), one=True
        )
        if reg is None:
            raise HTTPException(status_code=422, detail=f"Unknown vendor '{v}'")
        if not reg["engine"]:
            raise HTTPException(
                status_code=422,
                detail=f"Vendor '{v}' is planned but has no engine yet; classification unlocks when one ships",
            )
    execute("UPDATE ip_assets SET camera_vendor = %s WHERE id = %s", (v, asset_id))
    audit(principal["actor"], "asset.vendor_set", asset["ip"], v or "unselected")
    return {"id": asset_id, "ip": asset["ip"], "camera_vendor": v}


@router.get("/{asset_id}")
def get_asset(asset_id: int, principal: dict = Depends(require_scope("read"))):
    asset = query(
        "SELECT id, host(ip) AS ip, mac, vendor, hostname, os_guess, alive, first_seen, last_seen, last_job_id,"
        " device_model, firmware_version, firmware_release_date, serial_number, hardware_version,"
        " device_type, device_checked_at, syslog_status, syslog_server"
        " FROM ip_assets WHERE id = %s",
        (asset_id,),
        one=True,
    )
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    asset["ports"] = query(
        "SELECT port, protocol, state, service, product, version, updated_at"
        " FROM asset_ports WHERE asset_id = %s ORDER BY port, protocol",
        (asset_id,),
    )
    return asset

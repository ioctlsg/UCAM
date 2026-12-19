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

# Virtual-device SUGGESTION from scan data only (like the Hik hint): well-known
# hypervisor OUIs, or a locally-administered MAC (2nd-least-significant bit of
# the first octet — the 2nd hex digit 2/3/6/7/a/b/e/f — e.g. QEMU 52:54:00,
# Docker 02:42:xx). It only decorates the UI; is_virtual is set by humans only.
VIRTUAL_MAC_EXPR = """(
    a.mac IS NOT NULL AND (
        lower(a.mac) LIKE ANY (ARRAY['00:05:69:%%','00:0c:29:%%','00:50:56:%%','00:1c:14:%%',
                                     '00:15:5d:%%','00:0d:3a:%%','00:16:3e:%%','08:00:27:%%',
                                     '52:54:00:%%','00:1c:42:%%','00:21:50:%%'])
        OR substring(lower(a.mac) FROM 2 FOR 1) IN ('2','3','6','7','a','b','e','f')
    )
)"""

SELECT_ASSETS = f"""
SELECT a.id, host(a.ip) AS ip, a.mac, a.vendor, a.hostname, a.os_guess,
       a.alive, a.syslog_status, a.syslog_server, a.ntp_status, a.ntp_server,
       a.first_seen, a.last_seen,
       a.device_model, a.firmware_version, a.firmware_release_date, a.serial_number,
       a.hardware_version, a.device_type, a.device_checked_at,
       a.camera_vendor,
       a.camera_suggested, a.camera_suggested_reason,
       a.description, a.lat, a.lng, a.is_virtual, a.runs_on_id,
       (SELECT host(h.ip) FROM ip_assets h WHERE h.id = a.runs_on_id) AS runs_on_ip,
       (SELECT count(*) FROM ip_assets v WHERE v.runs_on_id = a.id) AS hosted_count,
       (SELECT p2.banner FROM asset_ports p2 WHERE p2.asset_id = a.id AND p2.banner IS NOT NULL
          ORDER BY p2.port LIMIT 1) AS self_identity,
       {HIK_RESOLVED_EXPR} AS hik_candidate,
       (a.camera_vendor IS NULL AND {AUTO_HIK_EXPR}) AS hik_suggested,
       {VIRTUAL_MAC_EXPR} AS virtual_suggested,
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


def _where(q: str | None, alive: bool | None, syslog: str | None = None, ntp: str | None = None,
           geo: str | None = None, virtual: str | None = None, camera: str | None = None):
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
    if geo == "missing":
        clauses.append("a.lat IS NULL")
    elif geo == "set":
        clauses.append("a.lat IS NOT NULL")
    if virtual == "virtual":
        clauses.append("a.is_virtual")
    elif virtual == "physical":
        clauses.append("NOT a.is_virtual")
    elif virtual == "unhosted":
        clauses.append("a.is_virtual AND a.runs_on_id IS NULL")
    if camera == "suggested":
        clauses.append("a.camera_suggested")
    elif camera == "classified":
        clauses.append("a.camera_vendor IS NOT NULL AND a.camera_vendor <> 'none'")
    elif camera == "unclassified":
        clauses.append("a.camera_vendor IS NULL")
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
    syslog: str | None = Query(default=None, description="Filter: none|configured|would_change|needs_review|failed|not_hikvision|not_axis|no_credentials"),
    ntp: str | None = Query(default=None, description="NTP filter: none|configured|would_change|needs_review|failed|not_hikvision|not_axis|no_credentials"),
    geo: str | None = Query(default=None, description="Location filter: missing|set"),
    virtual: str | None = Query(default=None, description="Device filter: virtual|physical|unhosted (virtual without a host tag)"),
    camera: str | None = Query(default=None, description="Camera filter: suggested (scanner opinion)|classified (you picked a vendor)|unclassified"),
    runs_on: str | None = Query(default=None, description="Only VMs hosted on this asset IP"),
    sort: str = Query(default="last_seen"),
    dir: str = Query(default="desc"),
    limit: int = Query(default=50, le=500),
    offset: int = Query(default=0, ge=0),
):
    where, params = _where(q, alive, syslog, ntp, geo, virtual, camera)
    if runs_on:
        where = (where + " AND " if where else "WHERE ") + \
            "a.runs_on_id = (SELECT id FROM ip_assets WHERE ip = %s::inet)"
        params.append(runs_on)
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
    geo: str | None = None,
    virtual: str | None = None,
    camera: str | None = None,
):
    """Download the inventory as CSV. Honours the same filters as the list view."""
    where, params = _where(q, alive, syslog, ntp, geo, virtual, camera)
    net = _check_subnet(subnet)
    if net:
        where = (where + " AND " if where else "WHERE ") + "a.ip <<= %s::cidr"
        params.append(net)
    rows = query(f"{SELECT_ASSETS} {where} GROUP BY a.id ORDER BY a.ip::inet", params)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ip", "mac", "vendor", "hostname", "os", "self_identity", "alive", "description", "lat", "lng",
                     "virtual", "runs_on_ip", "camera_suggested", "camera_reason", "camera_vendor", "camera_model", "firmware_version", "firmware_release_date", "serial_number", "hardware_version", "device_type", "syslog_status", "syslog_server", "ntp_status", "ntp_server", "services", "first_seen", "last_seen"])
    for a in rows:
        writer.writerow(
            [
                a["ip"],
                a["mac"] or "",
                a["vendor"] or "",
                a["hostname"] or "",
                a["os_guess"] or "",
                a["self_identity"] or "",
                "yes" if a["alive"] else "no",
                a["description"] or "",
                "" if a["lat"] is None else a["lat"],
                "" if a["lng"] is None else a["lng"],
                "yes" if a["is_virtual"] else "",
                a["runs_on_ip"] or "",
                "yes" if a["camera_suggested"] else "",
                a["camera_suggested_reason"] or "",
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


class DetailsBody(BaseModel):
    camera_vendor: str | None = None  # null = not chosen yet (suggestion only); 'none' = not a camera
    description: str | None = None    # "" or null clears
    lat: float | None = None
    lng: float | None = None
    is_virtual: bool | None = None
    runs_on_id: int | None = None     # host asset (inventory-only)


@router.patch("/{asset_id}")
def update_asset(asset_id: int, body: DetailsBody, principal: dict = Depends(require_scope("syslog_apply"))):
    """Update an asset: camera classification and/or operator metadata
    (description, WGS84 position, virtual-device host tag). Field-level:
    only keys present in the body are touched — 'camera_vendor' alone keeps
    working exactly as before."""
    given = body.model_fields_set
    asset = query(
        "SELECT id, host(ip) AS ip, camera_vendor, lat, lng, is_virtual, runs_on_id"
        " FROM ip_assets WHERE id = %s",
        (asset_id,), one=True,
    )
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    updates, notes = {}, []

    if "camera_vendor" in given:
        v = (body.camera_vendor or "").strip().lower() or None
        if v is not None and v != "none":
            reg = query("SELECT engine FROM camera_vendor_registry WHERE code = %s", (v,), one=True)
            if reg is None:
                raise HTTPException(status_code=422, detail=f"Unknown vendor '{v}'")
            if not reg["engine"]:
                raise HTTPException(
                    status_code=422,
                    detail=f"Vendor '{v}' is planned but has no engine yet; classification unlocks when one ships",
                )
        updates["camera_vendor"] = v
        notes.append(f"vendor={v or 'unselected'}")

    if "description" in given:
        desc = (body.description or "").strip() or None
        if desc and len(desc) > 4000:
            raise HTTPException(status_code=422, detail="description too long (max 4000 chars)")
        updates["description"] = desc
        notes.append("description")

    if "lat" in given or "lng" in given:
        lat = body.lat if "lat" in given else float(asset["lat"]) if asset["lat"] is not None else None
        lng = body.lng if "lng" in given else float(asset["lng"]) if asset["lng"] is not None else None
        if (lat is None) != (lng is None):
            raise HTTPException(status_code=422, detail="lat and lng must be set (or cleared) together")
        if lat is not None:
            if not (-90 <= lat <= 90):
                raise HTTPException(status_code=422, detail="lat must be between -90 and 90")
            if not (-180 <= lng <= 180):
                raise HTTPException(status_code=422, detail="lng must be between -180 and 180")
        updates["lat"], updates["lng"] = lat, lng
        notes.append(f"geo={lat},{lng}" if lat is not None else "geo cleared")

    if "is_virtual" in given or "runs_on_id" in given:
        virt = body.is_virtual if "is_virtual" in given else asset["is_virtual"]
        if "runs_on_id" in given and body.runs_on_id is not None:
            if not virt:
                raise HTTPException(
                    status_code=422,
                    detail="a host can only be tagged on a virtual device: set is_virtual first",
                )
            if body.runs_on_id == asset_id:
                raise HTTPException(status_code=422, detail="an asset cannot host itself")
            host = query("SELECT id FROM ip_assets WHERE id = %s", (body.runs_on_id,), one=True)
            if host is None:
                raise HTTPException(status_code=422, detail="host asset not found in the inventory")
            # walk up the chain: hosting must stay a tree (cycles have no physics)
            cur, depth = body.runs_on_id, 0
            while cur is not None and depth < 32:
                if cur == asset_id:
                    raise HTTPException(status_code=422, detail="hosting cycle: that asset already runs on this one")
                row = query("SELECT runs_on_id FROM ip_assets WHERE id = %s", (cur,), one=True)
                cur = row["runs_on_id"] if row else None
                depth += 1
            updates["runs_on_id"] = body.runs_on_id
            notes.append(f"runs_on={body.runs_on_id}")
        else:
            updates["runs_on_id"] = None
            if "runs_on_id" in given:
                notes.append("host cleared")
        if not virt:
            updates["runs_on_id"] = None  # a physical device hosts nothing, by definition
        if "is_virtual" in given:
            updates["is_virtual"] = bool(virt)
            notes.append(f"virtual={bool(virt)}")

    if not updates:
        return {"id": asset_id, "ip": asset["ip"], "unchanged": True}
    cols = ", ".join(f"{k} = %s" for k in updates)
    execute(f"UPDATE ip_assets SET {cols} WHERE id = %s", list(updates.values()) + [asset_id])
    # vendor classification keeps its own long-standing ledger verb; operator
    # metadata (geo / description / host tag) is recorded as asset.details.
    if "camera_vendor" in updates:
        audit(principal["actor"], "asset.vendor_set", asset["ip"], f"vendor={updates['camera_vendor'] or 'unselected'}")
    if set(updates) - {"camera_vendor"}:
        audit(principal["actor"], "asset.details", asset["ip"],
              ", ".join(n for n in notes if not n.startswith("vendor=")))
    return {"id": asset_id, "ip": asset["ip"], **{k: updates[k] for k in updates}}


@router.get("/{asset_id}")
def get_asset(asset_id: int, principal: dict = Depends(require_scope("read"))):
    asset = query(
        "SELECT id, host(ip) AS ip, mac, vendor, hostname, os_guess, alive, first_seen, last_seen, last_job_id,"
        " device_model, firmware_version, firmware_release_date, serial_number, hardware_version,"
        " device_type, device_checked_at, syslog_status, syslog_server,"
        " description, lat, lng, is_virtual, runs_on_id"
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


@router.delete("/{asset_id}")
def delete_asset(asset_id: int, principal: dict = Depends(require_scope("scan"))):
    """Remove one asset from the inventory (its port rows go with it).

    For clearing stale or wrong rows - e.g. a host that only a middlebox
    ever answered for. Scan history and the audit ledger are kept; a future
    scan simply re-adds the address if it answers again. Saved vault
    credentials for the IP are NOT removed (they belong to whoever lives at
    that address next), and VMs hosted on this asset are detached, not
    deleted.
    """
    asset = query("SELECT id, host(ip) AS ip FROM ip_assets WHERE id = %s", (asset_id,), one=True)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    execute("DELETE FROM ip_assets WHERE id = %s", (asset_id,))
    audit(principal["actor"], "asset.delete", asset["ip"], "removed from inventory")
    return {"deleted": asset_id, "ip": asset["ip"]}


@router.delete("")
def delete_assets(
    principal: dict = Depends(require_scope("scan")),
    subnet: str = Query(..., description="Delete every asset in this CIDR, e.g. 10.0.5.0/24"),
):
    """Bulk-clear an inventory range (a subnet scanned empty in reality but
    still full of ghosts from earlier, less strict scans). Audited."""
    net = _check_subnet(subnet)
    if not net:
        raise HTTPException(status_code=422, detail="subnet must be a valid CIDR")
    gone = query("DELETE FROM ip_assets WHERE ip <<= %s::cidr RETURNING host(ip) AS ip", (net,))
    audit(principal["actor"], "asset.purge", net, f"{len(gone)} assets removed")
    return {"subnet": net, "deleted": len(gone)}

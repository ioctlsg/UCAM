"""Per-subnet NTP: readiness gate (real SNTP query) + audit/apply jobs.

The gate mirrors the syslog philosophy in NTP terms: before UCAM writes an NTP
server into any camera of a /24, the worker must receive a valid SNTP reply
from that server. No answered query -> no push (HTTP 423). The operator sees
the server's stratum / reference / clock offset as the evidence.
"""

import ipaddress
import re

from celery import Celery
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from ..config import settings
from ..db import execute, query
from ..deps import audit, get_principal, require_scope
from .vault import job_credentials

router = APIRouter(prefix="/ntp", tags=["ntp"])

SUBNET_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}/(\d{1,2})$")
# Hikvision-style POSIX timezone: NAME[+-]H[:MM[:SS]] e.g. SGT-8:00:00, GMT+0:00:00
TZ_RE = re.compile(r"^[A-Za-z]{2,5}[+-]\d{1,2}(:\d{1,2}){0,2}$")
# Axis-style IANA timezone: Region/City (or a bare zone like UTC / GMT+8 style names)
TZ_IANA_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+){0,2}$")

# Engines act only on assets the operator explicitly classified (mirror of worker).
CANDIDATE_WHERE = "alive AND ip <<= %s::cidr AND camera_vendor IN ('hikvision', 'axis')"

EP_COLS = ("id, subnet::text AS subnet, host(host) AS host, port, timezone, timezone_iana,"
           " status, test_error, test_result, tested_at, verified_at")


def _client() -> Celery:
    return Celery("ucam-client", broker=settings.REDIS_URL)


def _check_subnet(subnet: str) -> str:
    if not SUBNET_RE.match(subnet.strip()):
        raise HTTPException(status_code=422, detail="subnet must be an IPv4 CIDR, e.g. 192.168.5.0/24")
    try:
        net = ipaddress.ip_network(subnet.strip(), strict=False)
    except ValueError:
        raise HTTPException(status_code=422, detail=f"'{subnet}' is not a valid CIDR")
    if net.version != 4 or net.prefixlen > 24 or net.prefixlen < 16:
        raise HTTPException(status_code=422, detail="Subnet must be between /16 and /24")
    return str(net)


def _get_endpoint(net: str):
    return query(f"SELECT {EP_COLS} FROM ntp_endpoints WHERE subnet = %s::cidr", (net,), one=True)


def _lazy_expire(net: str | None = None) -> None:
    """A readiness test older than the TTL demotes itself to unverified."""
    sql = ("UPDATE ntp_endpoints SET status = 'unverified', verified_at = NULL"
           " WHERE status = 'verified' AND verified_at < now() - (%s || ' hours')::interval")
    params: list = [settings.NTP_VERIFY_TTL_HOURS]
    if net:
        sql += " AND subnet = %s::cidr"
        params.append(net)
    execute(sql, params)


def _gate(ep) -> dict:
    if ep is None:
        return {"verified": False, "reason": "no NTP server configured for this subnet"}
    return {"verified": ep["status"] == "verified", "reason": ep["status"]}


def _require_verified(net: str) -> dict:
    _lazy_expire(net)
    ep = _get_endpoint(net)
    if ep is None:
        raise HTTPException(status_code=423, detail=f"No NTP server configured for {net}")
    if ep["status"] != "verified":
        raise HTTPException(
            status_code=423,
            detail=f"NTP server is '{ep['status']}'; a successful SNTP test is required first"
                   " — the server must answer the query before UCAM pushes it to cameras",
        )
    return ep


# ---------- endpoint + readiness gate (per subnet) ----------

class EndpointBody(BaseModel):
    subnet: str
    host: str
    port: int = 123
    timezone: str = "SGT-8:00:00"          # enforced on Hikvision cameras (POSIX)
    timezone_iana: str | None = None       # enforced on Axis cameras (e.g. Asia/Singapore)


@router.get("/endpoint")
def read_endpoint(subnet: str = Query(...), principal: dict = Depends(get_principal)):
    net = _check_subnet(subnet)
    _lazy_expire(net)
    ep = _get_endpoint(net)
    return {"endpoint": ep, "gate": _gate(ep)}


@router.put("/endpoint")
def set_endpoint(body: EndpointBody, principal: dict = Depends(require_scope("syslog_apply"))):
    if principal["type"] != "user":
        raise HTTPException(status_code=403, detail="NTP endpoint changes require an interactive login")
    net = _check_subnet(body.subnet)
    try:
        host = str(ipaddress.ip_address(body.host.strip()))
    except ValueError:
        raise HTTPException(status_code=422, detail=f"'{body.host}' is not a valid IPv4 address")
    if not (1 <= body.port <= 65535):
        raise HTTPException(status_code=422, detail="Port out of range")
    tz = body.timezone.strip()
    if not TZ_RE.match(tz):
        raise HTTPException(status_code=422,
                            detail="timezone must look like SGT-8:00:00 / GMT+0:00:00 (POSIX style)")
    tz_iana = (body.timezone_iana or "").strip() or None
    if tz_iana and not TZ_IANA_RE.match(tz_iana):
        raise HTTPException(status_code=422,
                            detail="timezone_iana must be an IANA zone, e.g. Asia/Singapore")
    # (Re)configuring any part of the desired state invalidates a previous readiness proof.
    ep_id = execute(
        "INSERT INTO ntp_endpoints (subnet, host, port, timezone, timezone_iana)"
        " VALUES (%s::cidr, %s::inet, %s, %s, %s)"
        " ON CONFLICT (subnet) DO UPDATE SET host = EXCLUDED.host, port = EXCLUDED.port,"
        " timezone = EXCLUDED.timezone, timezone_iana = EXCLUDED.timezone_iana,"
        " status = 'unverified', test_error = NULL,"
        " test_result = NULL, tested_at = NULL, verified_at = NULL, verified_by = NULL,"
        " updated_at = now() RETURNING id",
        (net, host, body.port, tz, tz_iana),
        returning="id",
    )
    audit(principal["actor"], "ntp.endpoint.set", net,
          f"{host}:{body.port} posix-tz {tz}" + (f" iana-tz {tz_iana}" if tz_iana else ""))
    return {"endpoint": _get_endpoint(net), "id": ep_id}


@router.delete("/endpoint")
def delete_endpoint(subnet: str = Query(...), principal: dict = Depends(require_scope("syslog_apply"))):
    if principal["type"] != "user":
        raise HTTPException(status_code=403, detail="NTP endpoint changes require an interactive login")
    net = _check_subnet(subnet)
    execute("DELETE FROM ntp_endpoints WHERE subnet = %s::cidr", (net,))
    audit(principal["actor"], "ntp.endpoint.delete", net)
    return {"deleted": True}


class TestBody(BaseModel):
    subnet: str


@router.post("/test")
def test_endpoint(body: TestBody, principal: dict = Depends(require_scope("syslog_apply"))):
    """Send one real SNTP query to this subnet's NTP server. Verified only on an answered query."""
    if principal["type"] != "user":
        raise HTTPException(status_code=403, detail="The NTP test must be started by an interactive login")
    net = _check_subnet(body.subnet)
    ep = _get_endpoint(net)
    if ep is None:
        raise HTTPException(status_code=422, detail="Configure the subnet's NTP server first")
    execute("UPDATE ntp_endpoints SET status = 'unverified', test_error = NULL WHERE id = %s", (ep["id"],))
    _client().send_task(settings.NTP_TEST_TASK_NAME, args=[ep["id"]])
    audit(principal["actor"], "ntp.test", f"{net} -> {ep['host']}:{ep['port']}")
    return {"status": "testing", "endpoint": ep}


# ---------- NTP audit / apply jobs ----------

class JobBody(BaseModel):
    subnet: str
    mode: str  # audit | apply
    confirm: str | None = None  # must be exactly "APPLY" when mode == apply
    camera_username: str | None = None
    camera_password: str | None = None
    save_credentials: bool = False  # promote inline creds into the vault (humans only)


@router.post("/jobs")
def create_job(body: JobBody, principal: dict = Depends(require_scope("syslog_apply"))):
    if body.mode not in ("audit", "apply"):
        raise HTTPException(status_code=422, detail="mode must be 'audit' or 'apply'")
    net = _check_subnet(body.subnet)
    if body.mode == "apply" and (body.confirm or "") != "APPLY":
        raise HTTPException(status_code=422, detail="Apply requires confirm == 'APPLY'")
    camera_user, camera_pass = job_credentials(body, net, principal)

    ep = _require_verified(net)  # the gate: no answered SNTP test, no camera writes

    n_cand = query("SELECT count(*) AS n FROM ip_assets WHERE " + CANDIDATE_WHERE, (net,), one=True)["n"]
    job_id = execute(
        "INSERT INTO ntp_jobs (endpoint_id, subnet, mode, total, created_by, started_at)"
        " VALUES (%s, %s, %s, %s, %s, now()) RETURNING id",
        (ep["id"], net, body.mode, n_cand, principal.get("id")),
        returning="id",
    )
    audit(principal["actor"], f"ntp.{body.mode}", net,
          f"NTP {ep['host']}:{ep['port']} tz {ep['timezone']}, {n_cand} selected cameras")
    # Vault-backed runs pass empty strings: the worker decrypts one vault row per
    # camera at pickup, so no password travels through the queue for those.
    _client().send_task(settings.NTP_RUN_TASK_NAME, args=[job_id, camera_user, camera_pass])
    return query(
        "SELECT id, subnet::text AS subnet, mode, status, total, done, configured, would_change,"
        " failed, auth_failed FROM ntp_jobs WHERE id = %s",
        (job_id,), one=True,
    )


@router.get("/jobs")
def list_jobs(principal: dict = Depends(require_scope("read")), limit: int = 50):
    return query(
        "SELECT id, endpoint_id, subnet::text AS subnet, mode, status, total, done, configured,"
        " would_change, failed, auth_failed, error, created_at, finished_at"
        " FROM ntp_jobs ORDER BY id DESC LIMIT %s",
        (min(limit, 200),),
    )


@router.get("/jobs/{job_id}")
def get_job(job_id: int, principal: dict = Depends(require_scope("read"))):
    job = query(
        "SELECT id, endpoint_id, subnet::text AS subnet, mode, status, total, done, configured,"
        " would_change, failed, auth_failed, error, created_at, finished_at"
        " FROM ntp_jobs WHERE id = %s",
        (job_id,), one=True,
    )
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    job["results"] = query(
        "SELECT host(ip) AS ip, model, previous_ntp_server, previous_timezone,"
        " status, detail, checked_at FROM ntp_camera_results WHERE job_id = %s ORDER BY ip",
        (job_id,),
    )
    return job

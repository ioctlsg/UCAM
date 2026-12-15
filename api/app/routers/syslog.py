"""Syslog gate + Hikvision audit/apply orchestration."""

import ipaddress
import re

from celery import Celery
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ..config import settings
from ..db import execute, query
from ..deps import audit, get_principal, require_scope

router = APIRouter(prefix="/syslog", tags=["syslog"])

# Mirror of the worker's camera-candidate heuristic (kept in sync deliberately:
# the API needs the count for job.total before the worker picks the job up).
# Manual classification wins; assets marked another vendor (or 'none') are excluded.
CANDIDATE_WHERE = """
    alive AND ip <<= %s::cidr AND (
        camera_vendor = 'hikvision'
        OR (camera_vendor IS NULL AND (
            vendor ILIKE '%%hik%%'
            OR EXISTS (SELECT 1 FROM asset_ports p WHERE p.asset_id = ip_assets.id
                       AND p.product ILIKE '%%hikvision%%')
            OR (EXISTS (SELECT 1 FROM asset_ports p WHERE p.asset_id = ip_assets.id AND p.port = 554)
                AND EXISTS (SELECT 1 FROM asset_ports p WHERE p.asset_id = ip_assets.id
                            AND p.port IN (80, 443, 8000))))))
"""


def _client() -> Celery:
    return Celery("ucam-client", broker=settings.REDIS_URL)


# ---------- gate helpers ----------

def _lazy_expire() -> None:
    """A verification older than the TTL demotes itself to unverified."""
    execute(
        "UPDATE syslog_endpoints SET status = 'unverified', verified_at = NULL"
        " WHERE status = 'verified'"
        " AND verified_at < now() - (%s || ' hours')::interval",
        (settings.SYSLOG_VERIFY_TTL_HOURS,),
    )


def get_active_endpoint(include_token: bool = False):
    _lazy_expire()
    cols = "id, host(host) AS host, port, status, test_error, tested_at, verified_at"
    if include_token:
        cols += ", test_token"
    return query(
        f"SELECT {cols} FROM syslog_endpoints ORDER BY activated_at DESC, id DESC LIMIT 1",
        one=True,
    )


def gate_state(ep) -> dict:
    if ep is None:
        return {"verified": False, "reason": "no syslog endpoint configured"}
    return {
        "verified": ep["status"] == "verified",
        "reason": ep["status"],
    }


def _require_verified() -> dict:
    ep = get_active_endpoint()
    if ep is None:
        raise HTTPException(status_code=423, detail="No syslog endpoint configured")
    if ep["status"] != "verified":
        raise HTTPException(
            status_code=423,
            detail=f"Syslog endpoint is '{ep['status']}'; a successful verified test is required first",
        )
    return ep


# ---------- endpoint / gate management (humans only) ----------

class EndpointBody(BaseModel):
    host: str
    port: int


@router.get("/endpoint")
def read_endpoint(principal: dict = Depends(get_principal)):
    ep = get_active_endpoint()
    return {"endpoint": ep, "gate": gate_state(ep)}


@router.put("/endpoint")
def set_endpoint(body: EndpointBody, principal: dict = Depends(require_scope("syslog_apply"))):
    if principal["type"] != "user":
        raise HTTPException(status_code=403, detail="Endpoint changes require an interactive login")
    try:
        net = ipaddress.ip_network(f"{body.host}/32")
    except ValueError:
        raise HTTPException(status_code=422, detail=f"'{body.host}' is not a valid IPv4 address")
    if not (1 <= body.port <= 65535):
        raise HTTPException(status_code=422, detail="Port out of range")
    # Changing the receiver invalidates any previous verification: the newest
    # row is the active endpoint; older rows stay for job history (FK integrity).
    ep_id = execute(
        "INSERT INTO syslog_endpoints (host, port) VALUES (%s::inet, %s)"
        " ON CONFLICT (host, port) DO UPDATE SET status = 'unverified', test_token = NULL,"
        " test_error = NULL, tested_at = NULL, verified_at = NULL, confirmed_by = NULL,"
        " activated_at = now() RETURNING id",
        (str(net.network_address), body.port),
        returning="id",
    )
    audit(principal["actor"], "syslog.endpoint.set", f"{body.host}:{body.port}")
    return {"endpoint": get_active_endpoint(), "id": ep_id}


@router.post("/endpoint/test")
def test_endpoint(principal: dict = Depends(require_scope("syslog_apply"))):
    if principal["type"] != "user":
        raise HTTPException(status_code=403, detail="The syslog test must be started by an interactive login")
    ep = get_active_endpoint()
    if ep is None:
        raise HTTPException(status_code=422, detail="Configure an endpoint first")
    execute(
        "UPDATE syslog_endpoints SET status = 'unverified', test_error = NULL WHERE id = %s",
        (ep["id"],),
    )
    _client().send_task(settings.SYSLOG_TEST_TASK_NAME, args=[ep["id"]])
    audit(principal["actor"], "syslog.test", f"{ep['host']}:{ep['port']}")
    return {"status": "testing", "endpoint": ep}


class ConfirmBody(BaseModel):
    token: str


@router.post("/endpoint/confirm")
def confirm_endpoint(body: ConfirmBody, principal: dict = Depends(require_scope("syslog_apply"))):
    if principal["type"] != "user":
        raise HTTPException(status_code=403, detail="Receipt confirmation requires an interactive login")
    ep = get_active_endpoint(include_token=True)
    if ep is None or ep["status"] != "pending_confirm":
        raise HTTPException(status_code=409, detail="No test awaiting confirmation")
    token = body.token.strip().lower()
    if token != (ep["test_token"] or "").lower():
        # a wrong guess costs the confirmation: force a fresh test so brute force is pointless
        execute(
            "UPDATE syslog_endpoints SET status = 'unverified', test_token = NULL WHERE id = %s",
            (ep["id"],),
        )
        audit(principal["actor"], "syslog.confirm_failed", f"{ep['host']}:{ep['port']}", "token mismatch")
        raise HTTPException(status_code=403, detail="Token did not match — the test must be run again")
    execute(
        "UPDATE syslog_endpoints SET status = 'verified', verified_at = now(), confirmed_by = %s WHERE id = %s",
        (principal["id"], ep["id"]),
    )
    audit(principal["actor"], "syslog.confirm", f"{ep['host']}:{ep['port']}", "operator confirmed token receipt")
    return {"endpoint": get_active_endpoint(), "gate": {"verified": True, "reason": "verified"}}


# ---------- Hikvision audit / apply jobs ----------

class JobBody(BaseModel):
    subnet: str
    mode: str  # audit | apply
    confirm: str | None = None  # must be exactly "APPLY" when mode == apply
    camera_username: str | None = None
    camera_password: str | None = None


SUBNET_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}/(\d{1,2})$")


@router.post("/jobs")
def create_job(body: JobBody, principal: dict = Depends(require_scope("syslog_apply"))):
    if body.mode not in ("audit", "apply", "deviceinfo"):
        raise HTTPException(status_code=422, detail="mode must be 'audit', 'apply' or 'deviceinfo'")
    if not SUBNET_RE.match(body.subnet.strip()):
        raise HTTPException(status_code=422, detail="subnet must be an IPv4 CIDR, e.g. 192.168.5.0/24")
    try:
        net = ipaddress.ip_network(body.subnet.strip(), strict=False)
    except ValueError:
        raise HTTPException(status_code=422, detail=f"'{body.subnet}' is not a valid CIDR")
    if net.version != 4 or net.prefixlen > 24 or net.prefixlen < 16:
        raise HTTPException(status_code=422, detail="Subnet must be between /16 and /24")
    if not body.camera_username:
        raise HTTPException(status_code=422, detail="camera_username and camera_password are required")
    if body.mode == "apply" and (body.confirm or "") != "APPLY":
        raise HTTPException(status_code=422, detail="Apply requires confirm == 'APPLY'")

    if body.mode == "deviceinfo":
        # read-only identity pull: no syslog gate (nothing can be written to a device),
        # but camera credentials are still required and still never stored.
        n_cand = query(
            "SELECT count(*) AS n FROM ip_assets WHERE " + CANDIDATE_WHERE,
            (str(net),),
            one=True,
        )["n"]
        job_id = execute(
            "INSERT INTO hik_apply_jobs (subnet, mode, total, created_by, started_at)"
            " VALUES (%s, 'deviceinfo', %s, %s, now()) RETURNING id",
            (str(net), n_cand, principal.get("id")),
            returning="id",
        )
        audit(principal["actor"], "hik.deviceinfo", str(net), f"{n_cand} camera candidates")
        _client().send_task(
            settings.HIK_ENRICH_TASK_NAME, args=[job_id, body.camera_username, body.camera_password]
        )
        return query(
            "SELECT id, subnet::text AS subnet, mode, status, total, done, configured, would_change,"
            " failed, auth_failed FROM hik_apply_jobs WHERE id = %s",
            (job_id,),
            one=True,
        )

    ep = _require_verified()  # the gate: nothing touches a camera before a verified test

    alive = query("SELECT count(*) AS n FROM ip_assets WHERE alive AND ip <<= %s::cidr", (str(net),), one=True)["n"]
    job_id = execute(
        "INSERT INTO hik_apply_jobs (endpoint_id, subnet, mode, total, created_by, started_at)"
        " VALUES (%s, %s, %s, %s, %s, now()) RETURNING id",
        (ep["id"], str(net), body.mode, alive, principal.get("id")),
        returning="id",
    )
    audit(
        principal["actor"],
        f"hik.{body.mode}",
        str(net),
        f"endpoint {ep['host']}:{ep['port']}, {alive} alive targets",
    )
    # NOTE: camera credentials travel through the Redis queue in the task args.
    # Redis is not published to the host network; see README security notes.
    _client().send_task(
        settings.HIK_RUN_TASK_NAME,
        args=[job_id, body.camera_username or "", body.camera_password or ""],
    )
    return query(
        "SELECT id, subnet::text AS subnet, mode, status, total, done, configured, would_change, failed, auth_failed"
        " FROM hik_apply_jobs WHERE id = %s",
        (job_id,),
        one=True,
    )


@router.get("/jobs")
def list_jobs(principal: dict = Depends(require_scope("read")), limit: int = 50):
    return query(
        "SELECT id, endpoint_id, subnet::text AS subnet, mode, status, total, done, configured,"
        " would_change, failed, auth_failed, error, created_at, finished_at"
        " FROM hik_apply_jobs ORDER BY id DESC LIMIT %s",
        (min(limit, 200),),
    )


@router.get("/jobs/{job_id}")
def get_job(job_id: int, principal: dict = Depends(require_scope("read"))):
    job = query(
        "SELECT id, endpoint_id, subnet::text AS subnet, mode, status, total, done, configured,"
        " would_change, failed, auth_failed, error, created_at, finished_at"
        " FROM hik_apply_jobs WHERE id = %s",
        (job_id,),
        one=True,
    )
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    job["results"] = query(
        "SELECT host(ip) AS ip, model, previous_server, previous_port, status, detail, checked_at"
        " FROM hik_camera_results WHERE job_id = %s ORDER BY ip",
        (job_id,),
    )
    return job

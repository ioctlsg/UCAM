import ipaddress

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ..cidr import parse_target
from ..config import settings
from ..db import execute, query
from ..deps import audit, require_scope

router = APIRouter(prefix="/scans", tags=["scans"])


class ScanRequest(BaseModel):
    target: str  # CIDR up to /16, expanded into /24 tasks
    # port breadth on hosts that pass discovery: quick = top-100,
    # standard = top-1000 (Zenmap -A parity), full = 1-65535
    depth: Literal["quick", "standard", "full"] = "standard"


def _enqueue_subnet_task(task_id: int) -> None:
    """Send the first /24 task to the worker; the worker chains the rest."""
    from celery import Celery

    client = Celery("ucam-client", broker=settings.REDIS_URL)
    client.send_task(settings.SCAN_TASK_NAME, args=[task_id])


@router.post("")
def create_scan(body: ScanRequest, principal: dict = Depends(require_scope("scan"))):
    try:
        net, subnets = parse_target(body.target)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))

    job_id = execute(
        "INSERT INTO scan_jobs (target_cidr, status, total_subnets, created_by, started_at, depth)"
        " VALUES (%s, 'running', %s, %s, now(), %s) RETURNING id",
        (str(net), len(subnets), principal.get("id"), body.depth),
        returning="id",
    )
    placeholders = ",".join("(%s, %s)" for _ in subnets)
    task_rows = query(
        f"INSERT INTO subnet_tasks (job_id, subnet) VALUES {placeholders}"
        " RETURNING id, subnet::text AS subnet",
        [v for s in subnets for v in (job_id, s)],
    )
    task_rows.sort(key=lambda r: ipaddress.ip_network(r["subnet"]))
    first = task_rows[0]
    _enqueue_subnet_task(first["id"])
    audit(principal["actor"], "scan.create", str(net), f"{len(subnets)} /24 tasks")
    return query("SELECT * FROM scan_jobs WHERE id = %s", (job_id,), one=True)


@router.get("")
def list_scans(limit: int = 50, offset: int = 0, principal: dict = Depends(require_scope("read"))):
    total = query("SELECT count(*) AS n FROM scan_jobs", one=True)["n"]
    rows = query(
        "SELECT id, target_cidr::text AS target_cidr, depth, status, total_subnets,"
        " completed_subnets, failed_subnets, created_at, started_at, finished_at"
        " FROM scan_jobs ORDER BY id DESC LIMIT %s OFFSET %s",
        (limit, offset),
    )
    return {"total": total, "items": rows}


@router.get("/{job_id}")
def get_scan(job_id: int, principal: dict = Depends(require_scope("read"))):
    job = query(
        "SELECT id, target_cidr::text AS target_cidr, depth, status, total_subnets,"
        " completed_subnets, failed_subnets, created_at, started_at, finished_at"
        " FROM scan_jobs WHERE id = %s",
        (job_id,),
        one=True,
    )
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    job["subnets"] = query(
        "SELECT id, subnet::text AS subnet, status, phase, live_hosts, error, stats,"
        " started_at, finished_at, EXTRACT(EPOCH FROM (finished_at - started_at))::int AS duration_s"
        " FROM subnet_tasks WHERE job_id = %s ORDER BY subnet",
        (job_id,),
    )
    return job


@router.post("/{job_id}/cancel")
def cancel_scan(job_id: int, principal: dict = Depends(require_scope("scan"))):
    job = query("SELECT id, status FROM scan_jobs WHERE id = %s", (job_id,), one=True)
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    if job["status"] not in ("pending", "running"):
        raise HTTPException(status_code=409, detail=f"Scan is already {job['status']}")
    execute("UPDATE scan_jobs SET status = 'cancelled', finished_at = now() WHERE id = %s", (job_id,))
    execute(
        "UPDATE subnet_tasks SET status = 'skipped', finished_at = now()"
        " WHERE job_id = %s AND status = 'pending'",
        (job_id,),
    )
    audit(principal["actor"], "scan.cancel", f"scan #{job_id}")
    return query("SELECT * FROM scan_jobs WHERE id = %s", (job_id,), one=True)


@router.delete("/{job_id}")
def delete_scan(job_id: int, principal: dict = Depends(require_scope("scan"))):
    """Forget a finished scan from the history (its /24 task rows go with it).

    Inventory rows are untouched - deleting the record of a scan does not
    delete what it found (use DELETE /api/assets?subnet= for that). A
    running scan must be cancelled first.
    """
    job = query("SELECT id, status, target_cidr::text AS target_cidr FROM scan_jobs WHERE id = %s",
                (job_id,), one=True)
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    if job["status"] in ("pending", "running"):
        raise HTTPException(status_code=409, detail="cancel the scan before deleting it")
    execute("DELETE FROM scan_jobs WHERE id = %s", (job_id,))
    audit(principal["actor"], "scan.delete", job["target_cidr"], f"scan #{job_id} removed from history")
    return {"deleted": job_id}

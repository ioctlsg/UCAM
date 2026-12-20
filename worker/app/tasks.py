"""Celery tasks: scan exactly one /24 per task, then chain the next one.

The queue is consumed with concurrency=1 and prefetch=1, and each task only
enqueues its successor after finishing, so the scanner never handles more
than one /24 at a time even for a /16 job (256 chained tasks).
"""

import json
import logging

from celery.signals import worker_ready

from . import vault
from .celery_app import app
from .config import settings
from .db import execute, get_conn, query
from .nmap_runner import discover, version_detect
from .vendors import camera_evidence, lookup_oui

log = logging.getLogger("ucam.worker")

TASK_NAME = "app.tasks.scan_subnet"

# scan_jobs.depth -> nmap port breadth (see db/init/09-identity.sql)
DEPTH_PORTS = {"quick": "top-100", "standard": "top-1000", "full": "1-65535"}


def _upsert_assets(job_id: int, hosts: list[dict]) -> int:
    conn = get_conn()
    seen = 0
    try:
        with conn.cursor() as cur:
            for h in hosts:
                cur.execute(
                    """
                    INSERT INTO ip_assets (ip, mac, vendor, hostname, os_guess, alive, last_seen, last_job_id,
                                           camera_suggested, camera_suggested_reason)
                    VALUES (%s::inet, %s, %s, %s, %s, TRUE, now(), %s, %s, %s)
                    ON CONFLICT (ip) DO UPDATE SET
                        last_seen = now(),
                        alive = TRUE,
                        mac = COALESCE(EXCLUDED.mac, ip_assets.mac),
                        vendor = COALESCE(EXCLUDED.vendor, ip_assets.vendor),
                        hostname = COALESCE(EXCLUDED.hostname, ip_assets.hostname),
                        os_guess = COALESCE(EXCLUDED.os_guess, ip_assets.os_guess),
                        last_job_id = EXCLUDED.last_job_id,
                        camera_suggested = COALESCE(EXCLUDED.camera_suggested, ip_assets.camera_suggested),
                        camera_suggested_reason = COALESCE(EXCLUDED.camera_suggested_reason, ip_assets.camera_suggested_reason)
                    RETURNING id
                    """,
                    (h["ip"], h.get("mac"), h.get("oui_vendor"), h.get("hostname"),
                     h.get("os_guess"), job_id,
                     h.get("camera_suggested"), h.get("camera_suggested_reason")),
                )
                asset_id = cur.fetchone()[0]
                for p in h.get("ports", []):
                    if p["state"] != "open":
                        continue
                    cur.execute(
                        """
                        INSERT INTO asset_ports (asset_id, port, protocol, state, service, product, version, banner)
                        VALUES (%s, %s, %s, 'open', %s, %s, %s, %s)
                        ON CONFLICT (asset_id, port, protocol) DO UPDATE SET
                            state = 'open',
                            service = COALESCE(EXCLUDED.service, asset_ports.service),
                            product = COALESCE(EXCLUDED.product, asset_ports.product),
                            version = COALESCE(EXCLUDED.version, asset_ports.version),
                            banner = COALESCE(EXCLUDED.banner, asset_ports.banner),
                            updated_at = now()
                        """,
                        (asset_id, p["port"], p["protocol"], p.get("service"), p.get("product"),
                         p.get("version"), p.get("banner")),
                    )
                seen += 1
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return seen


def _mark_unseen_dead(subnet: str, seen_ips: list[str]) -> None:
    """After a reliable sweep, assets in this /24 we did not see are not alive."""
    execute(
        "UPDATE ip_assets SET alive = FALSE WHERE ip <<= %s::cidr AND NOT (ip = ANY(%s::inet[]))",
        (subnet, seen_ips),
    )


def _refresh_job_counters(job_id: int) -> None:
    execute(
        """
        UPDATE scan_jobs SET
            completed_subnets = (SELECT count(*) FROM subnet_tasks WHERE job_id = %s AND status = 'done'),
            failed_subnets = (SELECT count(*) FROM subnet_tasks WHERE job_id = %s AND status = 'failed')
        WHERE id = %s
        """,
        (job_id, job_id, job_id),
    )


def _continue_or_finalize(job_id: int) -> None:
    job = query("SELECT status FROM scan_jobs WHERE id = %s", (job_id,), one=True)
    if job is None or job["status"] == "cancelled":
        log.info("Job %s cancelled, stopping chain", job_id)
        return
    nxt = query(
        "SELECT id FROM subnet_tasks WHERE job_id = %s AND status = 'pending' ORDER BY id LIMIT 1",
        (job_id,),
        one=True,
    )
    if nxt:
        app.send_task(TASK_NAME, args=[nxt["id"]])
        return
    still_running = query(
        "SELECT count(*) AS n FROM subnet_tasks WHERE job_id = %s AND status = 'running'",
        (job_id,),
        one=True,
    )["n"]
    if still_running == 0:
        all_failed = query(
            "SELECT (completed_subnets = 0 AND failed_subnets > 0) AS allbad FROM scan_jobs WHERE id = %s",
            (job_id,),
            one=True,
        )["allbad"]
        status = "failed" if all_failed else "completed"
        execute("UPDATE scan_jobs SET status = %s, finished_at = now() WHERE id = %s", (status, job_id))
        log.info("Job %s finished with status %s", job_id, status)


@app.task(name=TASK_NAME, bind=True, max_retries=1)
def scan_subnet(self, subnet_task_id: int) -> None:
    task = query("SELECT * FROM subnet_tasks WHERE id = %s", (subnet_task_id,), one=True)
    if task is None:
        log.warning("Subnet task %s vanished", subnet_task_id)
        return
    job = query("SELECT id, status, depth FROM scan_jobs WHERE id = %s", (task["job_id"],), one=True)
    if job is None or job["status"] != "running" or task["status"] == "skipped":
        log.info("Subnet task %s no longer runnable (job=%s)", subnet_task_id, job and job["status"])
        return

    subnet = str(task["subnet"])
    execute("UPDATE subnet_tasks SET status = 'running', started_at = now() WHERE id = %s", (subnet_task_id,))
    log.info("Scanning %s (job %s, task %s, depth %s)", subnet, job["id"], subnet_task_id, job["depth"])

    stats: dict = {}
    try:
        execute("UPDATE subnet_tasks SET phase = 'discovering' WHERE id = %s", (subnet_task_id,))
        hosts, reliable, disc_stats = discover(subnet, settings.SCAN_TIMING, settings.PING_TIMEOUT_SECONDS)
        by_ip = {h["ip"]: h for h in hosts}
        stats = {**disc_stats, "depth": DEPTH_PORTS.get(job["depth"] or "standard", settings.SCAN_PORTS)}

        # Persist discovery winners NOW: if the port phase later dies, the
        # inventory still gained "these hosts exist and are alive" from a
        # trustworthy sweep instead of losing everything.
        _upsert_assets(job["id"], [dict(h, ports=[]) for h in hosts])

        live_ips = sorted(by_ip)
        port_stats: dict = {}
        if live_ips:
            execute("UPDATE subnet_tasks SET phase = 'port_scan', stats = %s::jsonb WHERE id = %s",
                    (json.dumps(stats), subnet_task_id))
            vhosts, port_stats = version_detect(
                live_ips,
                settings.SCAN_TIMING,
                stats["depth"],
                # full 16-bit sweeps only scale per-host: 4 hosts per nmap
                # call keeps each call inside its budget on dense subnets
                4 if stats["depth"] == "1-65535" else settings.VERSION_BATCH_SIZE,
                settings.VERSION_TIMEOUT_SECONDS,
                os_detect=settings.SCAN_OS,
                raw_ok=reliable,
                os_min_accuracy=settings.OS_MIN_ACCURACY,
                on_progress=lambda done, total: execute(
                    "UPDATE subnet_tasks SET stats = stats || %s::jsonb WHERE id = %s",
                    (json.dumps({"hosts_ported": done, "hosts_to_port": total}), subnet_task_id),
                ),
            )
            for h in vhosts:
                merged = by_ip.setdefault(h["ip"], {**h, "ports": []})
                merged["ports"] = h["ports"]  # version-detect results win
                for key in ("mac", "hostname", "os_guess"):
                    if h.get(key) and not merged.get(key):
                        merged[key] = h[key]
            stats["hosts_ported"] = len(live_ips)
        stats.update({k: v for k, v in port_stats.items() if k != "ports"})

        final_hosts = list(by_ip.values())

        # Correlate OUI vendor + ports + banners into the camera opinion.
        # The effective MAC is this scan's, or the one learned earlier when
        # ARP could not reach the target (routed subnets never reveal MACs).
        known = {
            r["ip"]: r["mac"]
            for r in query("SELECT host(ip) AS ip, mac FROM ip_assets WHERE ip <<= %s::cidr", (subnet,))
        }
        for h in final_hosts:
            mac = h.get("mac") or known.get(h["ip"])
            h["mac"] = mac
            oui_vendor, oui_class = lookup_oui(mac)
            if oui_vendor:
                h["oui_vendor"] = oui_vendor
            h["camera_suggested"], h["camera_suggested_reason"] = camera_evidence(h, oui_vendor, oui_class)

        _upsert_assets(job["id"], final_hosts)
        if reliable:
            _mark_unseen_dead(subnet, [h["ip"] for h in final_hosts])

        execute(
            "UPDATE subnet_tasks SET status = 'done', phase = 'done', live_hosts = %s,"
            " stats = %s::jsonb, finished_at = now() WHERE id = %s",
            (len(final_hosts), json.dumps(stats), subnet_task_id),
        )
        log.info("Scanned %s: %d live hosts (stats %s)", subnet, len(final_hosts), json.dumps(stats)[:300])
    except Exception as exc:
        log.exception("Scan of %s failed", subnet)
        from celery.exceptions import SoftTimeLimitExceeded

        if isinstance(exc, SoftTimeLimitExceeded):
            # The worker's overall budget for this /24 ran out: that is NOT
            # a silent death any more - hosts found by discovery are already
            # in the inventory, and we finalize so the chain continues.
            msg = ("TIMEOUT (worker budget 4h): this /24 outlived the whole task; "
                   "hosts found by discovery were kept. Use Quick depth for dense "
                   "or heavily filtered subnets, or Standard on smaller ranges.")
        else:
            msg = str(exc)[:1800]
        if msg.startswith("TIMEOUT") and "Quick depth" not in msg:
            msg += " — the network is slower than this phase's budget: try Quick depth, or raise PING_TIMEOUT_SECONDS / VERSION_TIMEOUT_SECONDS in the worker's environment."
        try:
            execute(
                "UPDATE subnet_tasks SET status = 'failed', error = %s, stats = %s::jsonb,"
                " finished_at = now() WHERE id = %s",
                (msg[:2000], json.dumps(stats), subnet_task_id),
            )
        except Exception:
            log.exception("Could not mark task %s failed", subnet_task_id)

    _refresh_job_counters(job["id"])
    _continue_or_finalize(job["id"])


# ---------- UCAM syslog integration tasks ----------

@app.task(name="app.tasks.syslog_test")
def syslog_test(endpoint_id: int) -> None:
    """Prove the syslog receiver accepts traffic: TCP connect + tokened message.

    Success only moves the endpoint to 'pending_confirm': proof of delivery is
    the operator reading the token back on the receiver (Kiwi), matching the
    read-back-is-not-delivery rule from the original PowerShell tool.
    """
    import secrets
    import socket

    ep = query("SELECT id, host(host) AS host, port FROM syslog_endpoints WHERE id = %s", (endpoint_id,), one=True)
    if ep is None:
        return
    token = secrets.token_hex(3)
    message = f"<14>UCAM syslog test token={token}\n"
    try:
        with socket.create_connection((ep["host"], ep["port"]), timeout=10) as sock:
            sock.sendall(message.encode())
        execute(
            "UPDATE syslog_endpoints SET status = 'pending_confirm', test_token = %s,"
            " test_error = NULL, tested_at = now() WHERE id = %s",
            (token, endpoint_id),
        )
        log.info("syslog test sent to %s:%s token=%s", ep["host"], ep["port"], token)
    except Exception as exc:
        execute(
            "UPDATE syslog_endpoints SET status = 'failed', test_error = %s, tested_at = now() WHERE id = %s",
            (str(exc)[:500], endpoint_id),
        )
        log.warning("syslog test to %s:%s failed: %s", ep["host"], ep["port"], exc)


STATUS_TO_ASSET = {
    "ConfiguredVerified": "configured",
    "AlreadyConfigured": "configured",
    "WouldChange": "would_change",
    "WriteNeedsReview": "needs_review",
    "AuthenticationFailed": "failed",
    "Timeout": "failed",
    "Failed": "failed",
    "NotHikvision": "not_hikvision",
    "NotAxis": "not_axis",
    "NoCredentials": "no_credentials",
}

# Vendors with a shipped engine, and the worker module implementing each one.
# Tasks target ONLY assets the operator explicitly classified (dropdown); this
# map decides which protocol speaks to which asset within one run.
ENGINES = {"hikvision": "hik_isapi", "axis": "axis_vapix"}
NOT_THIS_VENDOR = ("NotHikvision", "NotAxis")


def _engine(vendor: str):
    """Resolve the engine module for an asset's selected vendor."""
    from . import axis_vapix, hik_isapi

    return {"hikvision": hik_isapi, "axis": axis_vapix}[vendor]


def _error_classes():
    from .axis_vapix import AxisError
    from .hik_isapi import HikError

    return (HikError, AxisError)


@app.task(name="app.tasks.hik_run")
def hik_run(job_id: int, camera_user: str, camera_password: str) -> None:
    """Audit/apply the classified cameras of one /24, per selected vendor engine."""

    job = query(
        "SELECT j.id, j.endpoint_id, j.subnet::text AS subnet, j.mode, j.status,"
        " e.status AS ep_status, e.port AS ep_port"
        " FROM hik_apply_jobs j JOIN syslog_endpoints e ON e.id = j.endpoint_id WHERE j.id = %s",
        (job_id,),
        one=True,
    )
    if job is None:
        return
    if job["status"] != "pending":
        log.info("hik job %s not pending (%s)", job_id, job["status"])
        return
    if job["ep_status"] != "verified":
        # second gate: the endpoint may have re-locked between queueing and running
        execute(
            "UPDATE hik_apply_jobs SET status = 'failed', error = %s, finished_at = now() WHERE id = %s",
            (f"endpoint not verified (gate={job['ep_status']})", job_id),
        )
        return
    execute("UPDATE hik_apply_jobs SET status = 'running', started_at = now() WHERE id = %s", (job_id,))

    ep_host = query("SELECT host(host) AS h FROM syslog_endpoints WHERE id = %s", (job["endpoint_id"],), one=True)["h"]

    targets = query(
        "SELECT host(ip) AS ip, camera_vendor FROM ip_assets WHERE alive AND ip <<= %s::cidr"
        " AND camera_vendor = ANY(%s) ORDER BY ip",
        (job["subnet"], list(ENGINES)),
    )
    endpoint_label = f"{ep_host}:{job['ep_port']}"
    counts = {"configured": 0, "would_change": 0, "failed": 0, "auth_failed": 0}
    done = 0
    aborted = False

    for t in targets:
        ip, vendor = t["ip"], t["camera_vendor"]
        try:
            # inline pair wins; empty means the per-camera vault row (decrypted at pickup)
            creds = vault.resolve(ip, camera_user, camera_password)
            if creds is None:
                res = {"ip": ip, "model": None, "previous_server": None, "previous_port": None,
                       "status": "NoCredentials",
                       "detail": "no credentials saved for this camera — add the batch account on the "
                                 "Additional configuration tab (vault) and rerun", "before_xml": None}
            else:
                res = _engine(vendor).process_address(
                    ip, ep_host, job["ep_port"], creds[0], creds[1], job["mode"])
        except _error_classes() as e:
            res = {"ip": ip, "model": None, "previous_server": None, "previous_port": None,
                   "status": e.kind, "detail": str(e), "before_xml": None}
            if e.abort:
                aborted = True
        except Exception as e:  # defensive: never kill the worker on one device
            res = {"ip": ip, "model": None, "previous_server": None, "previous_port": None,
                   "status": "Failed", "detail": str(e)[:500], "before_xml": None}

        done += 1
        mapped = STATUS_TO_ASSET.get(res["status"], "failed")
        if mapped == "configured":
            counts["configured"] += 1
        elif mapped == "would_change":
            counts["would_change"] += 1
        elif res["status"] == "AuthenticationFailed":
            counts["auth_failed"] += 1
        elif res["status"] not in NOT_THIS_VENDOR:
            counts["failed"] += 1

        try:
            execute(
                "INSERT INTO hik_camera_results (job_id, ip, model, previous_server, previous_port,"
                " status, detail, before_xml) VALUES (%s, %s::inet, %s, %s, %s, %s, %s, %s)"
                " ON CONFLICT (job_id, ip) DO UPDATE SET status = EXCLUDED.status,"
                " detail = EXCLUDED.detail, checked_at = now()",
                (job_id, ip, res["model"], res["previous_server"], res["previous_port"],
                 res["status"], res["detail"][:2000], res["before_xml"]),
            )
            if res["status"] not in NOT_THIS_VENDOR:
                execute(
                    "UPDATE ip_assets SET syslog_status = %s, syslog_server = %s, syslog_checked_at = now()"
                    " WHERE ip = %s::inet",
                    (mapped, endpoint_label, ip),
                )
            execute("UPDATE hik_apply_jobs SET done = %s WHERE id = %s", (done, job_id))
        except Exception:
            log.exception("failed to persist result for %s", ip)

        if aborted:
            break

    status = "aborted" if aborted else "completed"
    execute(
        "UPDATE hik_apply_jobs SET status = %s, done = %s, configured = %s, would_change = %s,"
        " failed = %s, auth_failed = %s, error = %s, finished_at = now() WHERE id = %s",
        (status, done, counts["configured"], counts["would_change"], counts["failed"],
         counts["auth_failed"],
         "aborted after WriteNeedsReview — inspect the last camera before rerunning" if aborted else None,
         job_id),
    )
    log.info("hik %s job %s %s over %d targets", job["mode"], job_id, status, done)


# Assets any shipped engine may touch: ONLY those the operator explicitly
# classified in the dropdown. Scan heuristics merely suggest (UI);
# an engine never runs against an asset that was not chosen for it.
# (Mirrored in routers/syslog.py and routers/ntp.py; routers/assets.py exposes the same predicate.)
CANDIDATE_WHERE = f"""
    alive AND ip <<= %s::cidr AND camera_vendor = ANY(%s)
"""


@app.task(name="app.tasks.hik_enrich")
def hik_enrich(job_id: int, camera_user: str, camera_password: str) -> None:
    """Read-only enrichment: pull model/firmware/serial via the selected vendor's API.

    No syslog gate applies — this mode never writes to a device, it only reads
    its identity. Targets are the assets the operator classified for an engine.
    """

    job = query(
        "SELECT id, subnet::text AS subnet, mode, status FROM hik_apply_jobs WHERE id = %s",
        (job_id,),
        one=True,
    )
    if job is None or job["status"] != "pending" or job["mode"] != "deviceinfo":
        return
    execute("UPDATE hik_apply_jobs SET status = 'running', started_at = now() WHERE id = %s", (job_id,))

    targets = query(f"SELECT host(ip) AS ip, camera_vendor FROM ip_assets WHERE {CANDIDATE_WHERE}"
                    " ORDER BY ip", (job["subnet"], list(ENGINES)))
    done = enriched = auth_failed = failed = 0
    for t in targets:
        ip = t["ip"]
        try:
            creds = vault.resolve(ip, camera_user, camera_password)
            if creds is None:
                res = {"ip": ip, "status": "NoCredentials",
                       "detail": "no credentials saved for this camera — add them on the "
                                 "Additional configuration tab (vault) and rerun", "fields": {}, "model": None}
            else:
                res = _engine(t["camera_vendor"]).enrich_address(ip, creds[0], creds[1])
        except _error_classes() as e:
            res = {"ip": ip, "status": e.kind, "detail": str(e), "fields": {}, "model": None}
        except Exception as e:
            res = {"ip": ip, "status": "Failed", "detail": str(e)[:500], "fields": {}, "model": None}

        done += 1
        if res["status"] == "Enriched":
            enriched += 1
            cols, vals = [], []
            for col, val in res["fields"].items():
                cols.append(f"{col} = %s")
                vals.append(val)
            cols.append("device_checked_at = now()")
            vals.append(ip)
            execute(f"UPDATE ip_assets SET {', '.join(cols)} WHERE ip = %s::inet", vals)
        elif res["status"] == "AuthenticationFailed":
            auth_failed += 1
        else:
            failed += 1
        try:
            execute(
                "INSERT INTO hik_camera_results (job_id, ip, model, status, detail)"
                " VALUES (%s, %s::inet, %s, %s, %s)"
                " ON CONFLICT (job_id, ip) DO UPDATE SET status = EXCLUDED.status,"
                " detail = EXCLUDED.detail, checked_at = now()",
                (job_id, ip, res["model"], res["status"], res["detail"][:2000]),
            )
            execute("UPDATE hik_apply_jobs SET done = %s WHERE id = %s", (done, job_id))
        except Exception:
            log.exception("failed to persist enrichment result for %s", ip)

    execute(
        "UPDATE hik_apply_jobs SET status = 'completed', done = %s, configured = %s,"
        " failed = %s, auth_failed = %s, finished_at = now() WHERE id = %s",
        (done, enriched, failed, auth_failed, job_id),
    )
    log.info("enrich job %s completed over %d candidates (%d enriched)", job_id, done, enriched)


# ---------- NTP: per-subnet time synchronisation ----------

@app.task(name="app.tasks.ntp_test")
def ntp_test(endpoint_id: int) -> None:
    """Prove the subnet's NTP server is actually serving: one real SNTP query.

    A reply with a sane stratum/timestamps is the whole proof — no token game
    is possible, the server either tells the truth about the time or it does
    not answer. Only an answered query moves the gate to 'verified'.
    """
    import json

    from . import sntp

    ep = query("SELECT id, subnet::text AS subnet, host(host) AS host, port FROM ntp_endpoints WHERE id = %s",
               (endpoint_id,), one=True)
    if ep is None:
        return
    try:
        evidence = sntp.query(ep["host"], ep["port"])
        execute(
            "UPDATE ntp_endpoints SET status = 'verified', verified_at = now(),"
            " test_result = %s::jsonb, test_error = NULL, tested_at = now() WHERE id = %s",
            (json.dumps(evidence), endpoint_id),
        )
        log.info("NTP test %s passed: %s", ep["subnet"], evidence)
    except sntp.NtpTestError as exc:
        execute(
            "UPDATE ntp_endpoints SET status = 'failed', test_error = %s, test_result = NULL,"
            " tested_at = now(), verified_at = NULL WHERE id = %s",
            (str(exc)[:500], endpoint_id),
        )
        log.warning("NTP test %s failed: %s", ep["subnet"], exc)
    except Exception as exc:  # defensive: unexpected errors must not leave 'unverified' hanging
        execute(
            "UPDATE ntp_endpoints SET status = 'failed', test_error = %s, tested_at = now() WHERE id = %s",
            (str(exc)[:500], endpoint_id),
        )
        log.exception("NTP test %s errored", ep["subnet"])


NTP_STATUS_TO_ASSET = {
    "ConfiguredVerified": "configured",
    "AlreadyConfigured": "configured",
    "WouldChange": "would_change",
    "WriteNeedsReview": "needs_review",
    "AuthenticationFailed": "failed",
    "Timeout": "failed",
    "Failed": "failed",
    "NotHikvision": "not_hikvision",
    "NotAxis": "not_axis",
    "NoCredentials": "no_credentials",
}


@app.task(name="app.tasks.ntp_run")
def ntp_run(job_id: int, camera_user: str, camera_password: str) -> None:
    """Audit/apply NTP + timezone on the explicitly-classified cameras of one /24.

    Each vendor gets the timezone in its own vocabulary: the subnet endpoint
    carries a POSIX string for Hikvision and an IANA name for Axis.
    """

    job = query(
        "SELECT j.id, j.endpoint_id, j.subnet::text AS subnet, j.mode, j.status,"
        " e.status AS ep_status, host(e.host) AS ep_host, e.timezone, e.timezone_iana"
        " FROM ntp_jobs j JOIN ntp_endpoints e ON e.id = j.endpoint_id WHERE j.id = %s",
        (job_id,),
        one=True,
    )
    if job is None:
        return
    if job["status"] != "pending":
        log.info("ntp job %s not pending (%s)", job_id, job["status"])
        return
    if job["ep_status"] != "verified":
        # second gate: the subnet's endpoint may have re-locked between queueing and running
        execute(
            "UPDATE ntp_jobs SET status = 'failed', error = %s, finished_at = now() WHERE id = %s",
            (f"NTP endpoint not verified (gate={job['ep_status']})", job_id),
        )
        return
    execute("UPDATE ntp_jobs SET status = 'running', started_at = now() WHERE id = %s", (job_id,))

    targets = query(
        "SELECT host(ip) AS ip, camera_vendor FROM ip_assets WHERE alive AND ip <<= %s::cidr"
        " AND camera_vendor = ANY(%s) ORDER BY ip",
        (job["subnet"], list(ENGINES)),
    )
    tz_by_vendor = {"hikvision": job["timezone"], "axis": job["timezone_iana"]}
    counts = {"configured": 0, "would_change": 0, "failed": 0, "auth_failed": 0}
    done = 0
    aborted = False

    for t in targets:
        ip, vendor = t["ip"], t["camera_vendor"]
        tz = tz_by_vendor.get(vendor)
        try:
            if not tz:
                # never guess a timezone: an unconfigured vendor vocabulary fails visibly
                raise RuntimeError(f"no {vendor}-style timezone configured for this subnet")
            creds = vault.resolve(ip, camera_user, camera_password)
            if creds is None:
                res = {"ip": ip, "model": None, "previous_ntp_server": None, "previous_timezone": None,
                       "status": "NoCredentials",
                       "detail": "no credentials saved for this camera — add the batch account on the "
                                 "Additional configuration tab (vault) and rerun", "before_xml": None}
            else:
                res = _engine(vendor).process_address_ntp(
                    ip, job["ep_host"], tz, creds[0], creds[1], job["mode"])
        except _error_classes() as e:
            res = {"ip": ip, "model": None, "previous_ntp_server": None, "previous_timezone": None,
                   "status": e.kind, "detail": str(e), "before_xml": None}
            if e.abort:
                aborted = True
        except Exception as e:
            res = {"ip": ip, "model": None, "previous_ntp_server": None, "previous_timezone": None,
                   "status": "Failed", "detail": str(e)[:500], "before_xml": None}

        done += 1
        mapped = NTP_STATUS_TO_ASSET.get(res["status"], "failed")
        if mapped == "configured":
            counts["configured"] += 1
        elif mapped == "would_change":
            counts["would_change"] += 1
        elif res["status"] == "AuthenticationFailed":
            counts["auth_failed"] += 1
        elif res["status"] not in NOT_THIS_VENDOR:
            counts["failed"] += 1

        try:
            execute(
                "INSERT INTO ntp_camera_results (job_id, ip, model, previous_ntp_server,"
                " previous_timezone, status, detail, before_xml)"
                " VALUES (%s, %s::inet, %s, %s, %s, %s, %s, %s)"
                " ON CONFLICT (job_id, ip) DO UPDATE SET status = EXCLUDED.status,"
                " detail = EXCLUDED.detail, checked_at = now()",
                (job_id, ip, res["model"], res["previous_ntp_server"], res["previous_timezone"],
                 res["status"], res["detail"][:2000], res["before_xml"]),
            )
            if res["status"] not in NOT_THIS_VENDOR:
                execute(
                    "UPDATE ip_assets SET ntp_status = %s, ntp_server = %s, ntp_checked_at = now()"
                    " WHERE ip = %s::inet",
                    (mapped, f"{job['ep_host']} ({tz})" if tz else job["ep_host"], ip),
                )
            execute("UPDATE ntp_jobs SET done = %s WHERE id = %s", (done, job_id))
        except Exception:
            log.exception("failed to persist NTP result for %s", ip)

        if aborted:
            break

    status = "aborted" if aborted else "completed"
    execute(
        "UPDATE ntp_jobs SET status = %s, done = %s, configured = %s, would_change = %s,"
        " failed = %s, auth_failed = %s, error = %s, finished_at = now() WHERE id = %s",
        (status, done, counts["configured"], counts["would_change"], counts["failed"],
         counts["auth_failed"],
         "aborted after WriteNeedsReview — inspect the last camera before rerunning" if aborted else None,
         job_id),
    )
    log.info("ntp %s job %s %s over %d targets", job["mode"], job_id, status, done)


# ---------------------------------------------------------------------------
# Boot reconciliation: scans must survive deploys
#
# A worker container restart (deploy, crash, host reboot) kills whatever /24
# was in flight and, with acks_late, may even re-deliver a task whose job has
# since been cancelled. Without this sweep the ledger keeps a zombie "running"
# task forever and new scans queue behind nothing. Runs once per worker boot;
# tasks younger than the stale window are left alone because a genuinely
# running scan looks identical from the database's point of view.
# ---------------------------------------------------------------------------

STALE_SCAN_MINUTES = 10


@worker_ready.connect
def reconcile_scan_state(*_a, **_kw) -> None:
    try:
        stale = query(
            "SELECT id, job_id, subnet::text AS subnet FROM subnet_tasks"
            " WHERE status = 'running' AND started_at < now() - (%s || ' minutes')::interval",
            (STALE_SCAN_MINUTES,),
        )
        for t in stale:
            execute(
                "UPDATE subnet_tasks SET status = 'failed',"
                " error = 'interrupted by worker restart', finished_at = now() WHERE id = %s",
                (t["id"],),
            )
            log.warning("reconciled interrupted scan task %s (%s)", t["id"], t["subnet"])
        for job_id in sorted({t["job_id"] for t in stale}):
            _refresh_job_counters(job_id)
            _continue_or_finalize(job_id)

        # a 'running' job whose chain died with the old worker (nothing running,
        # nothing pending, no recent task activity): restart the chain safely
        orphans = query(
            "SELECT j.id FROM scan_jobs j WHERE j.status = 'running'"
            " AND NOT EXISTS (SELECT 1 FROM subnet_tasks t WHERE t.job_id = j.id"
            "                 AND t.status IN ('running', 'pending'))"
            " AND NOT EXISTS (SELECT 1 FROM subnet_tasks t WHERE t.job_id = j.id"
            "                 AND t.status = 'done' AND t.finished_at > now() - (%s || ' minutes')::interval)"
            " AND NOT EXISTS (SELECT 1 FROM subnet_tasks t WHERE t.job_id = j.id"
            "                 AND coalesce(t.started_at, t.finished_at) > now() - (%s || ' minutes')::interval)",
            (STALE_SCAN_MINUTES, STALE_SCAN_MINUTES),
        )
        for j in orphans:
            _refresh_job_counters(j["id"])
            _continue_or_finalize(j["id"])
            log.warning("reconciled orphaned scan job %s", j["id"])
    except Exception:
        # reconciliation is best-effort: never stop the worker over it
        log.exception("scan-state reconciliation failed")

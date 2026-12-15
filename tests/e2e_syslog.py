"""UCAM syslog E2E: gate lock/unlock, audit, apply, badges — against mock cameras.

Run from the repo root with the test overlay up:
    docker compose -f docker-compose.yml -f docker-compose.test.yml up -d --build
    <venv> python tests/e2e_syslog.py
"""

import json
import re
import subprocess
import sys
import time

import requests

BASE = "http://localhost:8080/api"
COMPOSE = ["docker", "compose", "-f", "docker-compose.yml", "-f", "docker-compose.test.yml"]
FAILURES = []


def check(name, cond, extra=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{extra}]" if extra else ""))
    if not cond:
        FAILURES.append(name)


def sh(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, **kw)


def container_ip(name):
    out = sh(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name])
    return out.stdout.strip()


def psql(sql):
    r = sh(COMPOSE + ["exec", "-T", "db", "psql", "-U", "ucam", "-d", "ucam", "-c", sql])
    if r.returncode != 0:
        raise RuntimeError(r.stderr)
    return r.stdout


def mock_state(container):
    r = sh([
        "docker", "exec", container, "python", "-c",
        "import urllib.request;print(urllib.request.urlopen('http://localhost/mock/state').read().decode())",
    ])
    return json.loads(r.stdout)


def api(method, path, token=None, expect=(200, 201), **kw):
    headers = {"Authorization": "Bearer " + token} if token else {}
    r = requests.request(method, BASE + path, headers=headers, timeout=30, **kw)
    if expect is not None:
        assert r.status_code in expect, f"{method} {path} -> {r.status_code}: {r.text[:200]}"
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, None


def wait_for(fn, timeout=60, every=2):
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return None


def main():
    # --- login ---
    _, me = api("POST", "/auth/login", json={"username": "admin", "password": "admin"})
    tok = me["access_token"]

    # --- mock topology ---
    cams = {
        "cam1": container_ip("ucam-mock-cam1-1"),
        "cam2": container_ip("ucam-mock-cam2-1"),
        "axis": container_ip("ucam-mock-cam3-axis-1"),
        "noauth": container_ip("ucam-mock-cam4-authfail-1"),
    }
    syslog_ip = container_ip("ucam-mock-syslog-1")
    print("mock ips:", cams, "syslog:", syslog_ip)
    assert all(cams.values()) and syslog_ip, "container IPs missing — is the test overlay up?"
    subnet = ".".join(cams["cam1"].split(".")[:3]) + ".0/24"

    # seed the inventory with the mock cameras as alive assets
    # (first clear stale rows from earlier runs on this docker subnet)
    values = ",".join(f"('{ip}', TRUE)" for ip in cams.values())
    psql(
        "DELETE FROM ip_assets WHERE ip <<= '172.20.0.0/24';"
        "INSERT INTO ip_assets (ip, alive) VALUES " + values +
        " ON CONFLICT (ip) DO UPDATE SET alive = TRUE, syslog_status = NULL, syslog_server = NULL;"
    )

    # --- gate: nothing works before an endpoint exists / is verified ---
    _, ep = api("PUT", "/syslog/endpoint", tok, json={"host": syslog_ip, "port": 1468})
    check("endpoint created unverified", ep["endpoint"]["status"] == "unverified")
    code, _ = api("POST", "/syslog/jobs", tok, expect=(423,),
                  json={"subnet": subnet, "mode": "audit"})
    check("audit rejected while gate locked (423)", code == 423)

    # --- test sends a tokened message to the mock receiver ---
    api("POST", "/syslog/endpoint/test", tok)
    settled = wait_for(lambda: api("GET", "/syslog/endpoint", tok)[1]["endpoint"]["status"]
                       if api("GET", "/syslog/endpoint", tok)[1]["endpoint"]["status"] != "unverified" else None)
    check("test settled to pending_confirm", settled == "pending_confirm", str(settled))

    msgs = requests.get("http://localhost:8081/messages", timeout=10).json()
    tokens = re.findall(r"token=([0-9a-f]+)", " ".join(msgs))
    check("tokened test message reached receiver", len(tokens) == 1, str(msgs))
    real_token = tokens[-1]

    # --- wrong token: locked out and must re-test ---
    code, _ = api("POST", "/syslog/endpoint/confirm", tok, expect=(403, 409), json={"token": "deadbe"})
    check("wrong token rejected", code == 403)
    _, ep = api("GET", "/syslog/endpoint", tok)
    check("wrong token demotes to unverified", ep["endpoint"]["status"] == "unverified")

    # --- re-test + correct token: unlock ---
    api("POST", "/syslog/endpoint/test", tok)
    wait_for(lambda: api("GET", "/syslog/endpoint", tok)[1]["endpoint"]["status"] == "pending_confirm"
             or None)
    msgs = requests.get("http://localhost:8081/messages", timeout=10).json()
    real_token = re.findall(r"token=([0-9a-f]+)", " ".join(msgs))[-1]
    _, ep = api("POST", "/syslog/endpoint/confirm", tok, json={"token": real_token})
    check("correct token unlocks gate", ep["gate"]["verified"] is True)

    # --- audit: read-only classification ---
    _, job = api("POST", "/syslog/jobs", tok,
                 json={"subnet": subnet, "mode": "audit"})
    job = wait_for(lambda: next((j for j in api("GET", "/syslog/jobs", tok)[1] if j["id"] == job["id"]
                                 and j["status"] in ("completed", "aborted", "failed")), None), timeout=120)
    check("audit job completed", job and job["status"] == "completed")
    _, detail = api("GET", f"/syslog/jobs/{job['id']}", tok)
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("hik cams audited as WouldChange", st.get(cams["cam1"]) == "WouldChange" and st.get(cams["cam2"]) == "WouldChange", json.dumps(st))
    check("axis cam is NotHikvision", st.get(cams["axis"]) == "NotHikvision")
    check("auth-fail cam flagged", st.get(cams["noauth"]) == "AuthenticationFailed")
    check("would_change count correct", detail["would_change"] == 2, str(detail))

    # --- apply requires typed APPLY ---
    code, _ = api("POST", "/syslog/jobs", tok, expect=(422,),
                  json={"subnet": subnet, "mode": "apply", "camera_username": "admin", "camera_password": "pw"})
    check("apply without typed APPLY rejected", code == 422)

    # --- apply: writes + read-back verify ---
    _, job = api("POST", "/syslog/jobs", tok, json={
        "subnet": subnet, "mode": "apply", "confirm": "APPLY",
        "camera_username": "admin", "camera_password": "whatever",
    })
    job = wait_for(lambda: next((j for j in api("GET", "/syslog/jobs", tok)[1] if j["id"] == job["id"]
                                 and j["status"] in ("completed", "aborted", "failed")), None), timeout=120)
    check("apply job completed", job and job["status"] == "completed", json.dumps(job))
    _, detail = api("GET", f"/syslog/jobs/{job['id']}", tok)
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("hik cams ConfiguredVerified", st.get(cams["cam1"]) == "ConfiguredVerified" and st.get(cams["cam2"]) == "ConfiguredVerified", json.dumps(st))
    s1 = mock_state("ucam-mock-cam1-1")["logServer"]
    check("camera actually points at receiver",
          s1["ipAddress"] == syslog_ip and s1["portNo"] == "1468" and s1["enabled"] == "true", json.dumps(s1))

    # --- inventory feedback ---
    _, page = api("GET", f"/assets?subnet={subnet}&syslog=configured", tok)
    ips = {a["ip"] for a in page["items"]}
    check("assets list filters by syslog_status", {cams["cam1"], cams["cam2"]} <= ips, str(ips))
    r = requests.get(BASE + "/assets/export", headers={"Authorization": "Bearer " + tok}, timeout=30)
    check("CSV export carries syslog columns", "syslog_status" in r.text and "configured" in r.text)

    # --- re-audit shows AlreadyConfigured, and the mock received nothing more ---
    _, job = api("POST", "/syslog/jobs", tok, json={"subnet": subnet, "mode": "audit"})
    job = wait_for(lambda: next((j for j in api("GET", "/syslog/jobs", tok)[1] if j["id"] == job["id"]
                                 and j["status"] in ("completed", "aborted", "failed")), None), timeout=120)
    _, detail = api("GET", f"/syslog/jobs/{job['id']}", tok)
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("re-audit sees AlreadyConfigured", st.get(cams["cam1"]) == "AlreadyConfigured", json.dumps(st))

    # --- scoped API tokens for the future agent ---
    _, t = api("POST", "/tokens", tok, json={"name": "e2e-readonly", "scopes": ["read"]})
    agent_tok = t["token"]
    code, _ = api("GET", "/assets?limit=1", agent_tok)
    check("read token can read assets", code == 200)
    code, _ = api("POST", "/scans", agent_tok, expect=(403,), json={"target": "10.99.0.0/24"})
    check("read token cannot start scans (scope)", code == 403)
    code, _ = api("POST", "/syslog/jobs", agent_tok, expect=(403,), json={"subnet": subnet, "mode": "audit"})
    check("read token cannot run hik jobs (scope)", code == 403)
    _, toks = api("GET", "/tokens", tok)
    api("DELETE", f"/tokens/{toks[-1]['id']}", tok)
    code, _ = api("GET", "/assets?limit=1", agent_tok, expect=(401,))
    check("revoked token stops working", code == 401)

    # --- audit ledger recorded the journey ---
    rows = psql("SELECT action FROM action_audit ORDER BY id")
    for action in ("syslog.endpoint.set", "syslog.test", "syslog.confirm", "hik.audit", "hik.apply", "token.create"):
        check(f"audit ledger has {action}", action in rows)

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S): {FAILURES}")
        sys.exit(1)
    print("ALL E2E CHECKS PASSED")


if __name__ == "__main__":
    main()

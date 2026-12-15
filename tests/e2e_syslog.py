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
    # reset mock devices/receiver so every run starts from factory state
    sh(COMPOSE + ["restart", "mock-cam1", "mock-cam2", "mock-cam3-axis", "mock-cam4-authfail", "mock-syslog"])
    time.sleep(5)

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
    psql(
        "DELETE FROM ip_assets WHERE ip <<= '172.20.0.0/24';"
        "INSERT INTO ip_assets (ip, alive, vendor) VALUES "
        f"('{cams['cam1']}', TRUE, 'Hangzhou Hikvision Technology'),"
        f"('{cams['cam2']}', TRUE, 'Hangzhou Hikvision Technology'),"
        f"('{cams['noauth']}', TRUE, 'Hangzhou Hikvision Technology'),"
        f"('{cams['axis']}', TRUE, 'AXIS Communications')"
        " ON CONFLICT (ip) DO UPDATE SET alive = TRUE, vendor = EXCLUDED.vendor,"
        " syslog_status = NULL, syslog_server = NULL, device_model = NULL,"
        " firmware_version = NULL, serial_number = NULL, device_checked_at = NULL;"
    )

    # --- enrichment: read-only ISAPI identity pull, works with NO syslog gate ---
    _, job = api("POST", "/syslog/jobs", tok,
                 json={"subnet": subnet, "mode": "deviceinfo",
                       "camera_username": "admin", "camera_password": "whatever"})
    job = wait_for(lambda: next((j for j in api("GET", "/syslog/jobs", tok)[1] if j["id"] == job["id"]
                                 and j["status"] in ("completed", "aborted", "failed")), None), timeout=120)
    check("enrich job runs without syslog verification", job and job["status"] == "completed", json.dumps(job))
    check("enrich targeted only camera candidates (3, not the Axis)", job and job["total"] == 3, str(job and job["total"]))
    _, detail = api("GET", f"/syslog/jobs/{job['id']}", tok)
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("hik cams enriched", st.get(cams["cam1"]) == "Enriched" and st.get(cams["cam2"]) == "Enriched", json.dumps(st))
    check("auth-fail cam cannot be enriched", st.get(cams["noauth"]) == "AuthenticationFailed")
    _, page = api("GET", f"/assets?subnet={subnet}", tok)
    by_ip = {a["ip"]: a for a in page["items"]}
    check("asset carries ISAPI identity",
          by_ip[cams["cam1"]]["device_model"] == "DS-2CD2132F-IS"
          and by_ip[cams["cam1"]]["firmware_version"] == "V5.7.0"
          and by_ip[cams["cam1"]]["serial_number"] == "MOCK-0001",
          json.dumps({k: by_ip[k]["device_model"] for k in by_ip}))
    check("nmap-only assets flagged as candidates", by_ip[cams["cam1"]]["hik_candidate"] is True)
    check("axis not a candidate (no hik signals in nmap data)", by_ip[cams["axis"]]["hik_candidate"] is False)
    _, snets = api("GET", "/assets/subnets", tok)
    sn = next(s for s in snets["items"] if s["subnet"] == subnet)
    check("subnet rollup counts candidates/enriched", sn["camera_candidates"] == 3 and sn["cameras_enriched"] == 2, json.dumps(sn))
    r = requests.get(BASE + "/assets/export", headers={"Authorization": "Bearer " + tok}, timeout=30)
    check("CSV export carries firmware columns", "firmware_version" in r.text and "V5.7.0" in r.text)

    # --- gate: nothing works before an endpoint exists / is verified ---
    _, ep = api("PUT", "/syslog/endpoint", tok, json={"host": syslog_ip, "port": 1468})
    check("endpoint created unverified", ep["endpoint"]["status"] == "unverified")
    code, _ = api("POST", "/syslog/jobs", tok, expect=(423,),
                  json={"subnet": subnet, "mode": "audit", "camera_username": "admin", "camera_password": "x"})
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
                 json={"subnet": subnet, "mode": "audit", "camera_username": "admin", "camera_password": "whatever"})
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
    _, job = api("POST", "/syslog/jobs", tok, json={"subnet": subnet, "mode": "audit", "camera_username": "admin", "camera_password": "whatever"})
    job = wait_for(lambda: next((j for j in api("GET", "/syslog/jobs", tok)[1] if j["id"] == job["id"]
                                 and j["status"] in ("completed", "aborted", "failed")), None), timeout=120)
    _, detail = api("GET", f"/syslog/jobs/{job['id']}", tok)
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("re-audit sees AlreadyConfigured", st.get(cams["cam1"]) == "AlreadyConfigured", json.dumps(st))

    # --- vendor classification dropdown: registry, override, engine gating ---
    _, vend = api("GET", "/assets/vendors", tok)
    vmap = {v["code"]: v for v in vend}
    check("registry has hikvision live and bosch/panasonic planned",
          vmap["hikvision"]["engine"] == "hik_isapi"
          and vmap["bosch"]["engine"] is None and vmap["panasonic"]["engine"] is None)

    # give the Axis camera an RTSP port: it must surface as a camera asset, never a hik candidate
    psql("INSERT INTO asset_ports (asset_id, port, protocol, state) "
         f"SELECT id, 554, 'tcp', 'open' FROM ip_assets WHERE ip = '{cams['axis']}'"
         " ON CONFLICT (asset_id, port, protocol) DO NOTHING;")
    _, page = api("GET", f"/assets?subnet={subnet}", tok)
    by_ip = {a["ip"]: a for a in page["items"]}
    check("RTSP port surfaces dropdown-eligible camera asset",
          by_ip[cams["axis"]]["camera_asset"] is True
          and by_ip[cams["axis"]]["hik_candidate"] is False)

    code, _ = api("PATCH", f"/assets/{by_ip[cams['cam1']]['id']}", tok, expect=(422,),
                  json={"camera_vendor": "bosch"})
    check("planned vendor cannot be assigned yet (422)", code == 422)

    _, _r = api("PATCH", f"/assets/{by_ip[cams['cam1']]['id']}", tok, json={"camera_vendor": "none"})
    _, page = api("GET", f"/assets?subnet={subnet}", tok)
    by_ip = {a["ip"]: a for a in page["items"]}
    check("'not a camera' overrides the auto Hikvision guess", by_ip[cams["cam1"]]["hik_candidate"] is False)
    _, job = api("POST", "/syslog/jobs", tok,
                 json={"subnet": subnet, "mode": "deviceinfo", "camera_username": "admin", "camera_password": "x"})
    job = wait_for(lambda: next((j for j in api("GET", "/syslog/jobs", tok)[1] if j["id"] == job["id"]
                                 and j["status"] in ("completed", "aborted", "failed")), None), timeout=120)
    _, detail = api("GET", f"/syslog/jobs/{job['id']}", tok)
    probed = {r["ip"] for r in detail["results"]}
    check("classified-out asset is not probed", cams["cam1"] not in probed and job["total"] == 2, json.dumps(job))

    api("PATCH", f"/assets/{by_ip[cams['cam1']]['id']}", tok, json={"camera_vendor": None})
    _, page = api("GET", f"/assets?subnet={subnet}", tok)
    by_ip = {a["ip"]: a for a in page["items"]}
    check("back to auto: Hikvision candidate again", by_ip[cams["cam1"]]["hik_candidate"] is True)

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
    for action in ("syslog.endpoint.set", "syslog.test", "syslog.confirm", "hik.audit", "hik.apply",
                   "token.create", "asset.vendor_set"):
        check(f"audit ledger has {action}", action in rows)

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S): {FAILURES}")
        sys.exit(1)
    print("ALL E2E CHECKS PASSED")


if __name__ == "__main__":
    main()

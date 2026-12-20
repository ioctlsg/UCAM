"""UCAM E2E: vendor selection drives everything — engines stay idle until the
operator explicitly classifies an asset; then gate lock/unlock, audit, apply,
enrichment, badges — all against mock cameras.

Core regression this suite guards: scan heuristics only SUGGEST. No ISAPI engine
enrich / audit / apply ever touches an asset the operator has not selected.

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
    sh(COMPOSE + ["restart", "mock-cam1", "mock-cam2", "mock-cam3-axis", "mock-cam4-authfail",
                 "mock-cam5-axis-vapix", "mock-cam6-axis-legacy", "mock-syslog"])
    time.sleep(5)

    # reset app-side gate/job state (action_audit is append-only and kept)
    psql(
        "DELETE FROM hik_camera_results; DELETE FROM ntp_camera_results;"
        " DELETE FROM hik_apply_jobs; DELETE FROM ntp_jobs;"
        " DELETE FROM syslog_endpoints; DELETE FROM ntp_endpoints;"
        " DELETE FROM camera_credentials;"
        " DELETE FROM api_tokens WHERE name = 'e2e-readonly';"
    )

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

    # seed the inventory with the mock cameras as alive, UNCLASSIFIED assets
    # (strong Hik scan signals on purpose: vendor string, RTSP + web ports.
    #  None of it may activate an engine until the operator selects a vendor.)
    # Cleanup deletes the mock /24 EXPLICITLY — the suite owns 192.168.222.0/24
    # (pinned in compose); the real estate lives in 172.20.0.0/16 and must never
    # be touched. Wiping the whole /24 also removes rows from earlier runs whose
    # IPs were reassigned by Docker, and the vault with them.
    mock_ips = sorted(set(cams.values()))
    psql(
        f"DELETE FROM ip_assets WHERE ip <<= '{subnet}';"
        "DELETE FROM camera_credentials;"
        "INSERT INTO ip_assets (ip, alive, vendor) VALUES "
        f"('{cams['cam1']}', TRUE, 'Hangzhou Hikvision Technology'),"
        f"('{cams['cam2']}', TRUE, 'Hangzhou Hikvision Technology'),"
        f"('{cams['noauth']}', TRUE, 'Hangzhou Hikvision Technology'),"
        f"('{cams['axis']}', TRUE, 'AXIS Communications')"
        " ON CONFLICT (ip) DO UPDATE SET alive = TRUE, vendor = EXCLUDED.vendor,"
        " camera_vendor = NULL, syslog_status = NULL, syslog_server = NULL,"
        " ntp_status = NULL, ntp_server = NULL,"
        " device_model = NULL, firmware_version = NULL, serial_number = NULL,"
        " device_checked_at = NULL,"
        " description = NULL, lat = NULL, lng = NULL, is_virtual = FALSE, runs_on_id = NULL;"
        + "".join(
            f"INSERT INTO asset_ports (asset_id, port, protocol, state) "
            f"SELECT id, {p}, 'tcp', 'open' FROM ip_assets WHERE ip = '{ip}'"
            " ON CONFLICT (asset_id, port, protocol) DO NOTHING;"
            for ip in cams.values() for p in (554, 80)
        )
    )

    def assets():
        _, page = api("GET", f"/assets?subnet={subnet}", tok)
        return {a["ip"]: a for a in page["items"]}

    def run_job(mode, jobs="/syslog/jobs", **extra):
        _, job = api("POST", jobs, tok, json={
            "subnet": subnet, "mode": mode,
            "camera_username": "admin", "camera_password": "whatever", **extra,
        })
        job = wait_for(lambda: next((j for j in api("GET", jobs, tok)[1] if j["id"] == job["id"]
                                     and j["status"] in ("completed", "aborted", "failed")), None), timeout=120)
        _, detail = api("GET", f"{jobs}/{job['id']}", tok)
        return job, detail

    # --- THE core rule: strong Hik scan signals, no selection -> engine idle ---
    by_ip = assets()
    check("unclassified asset is SUGGESTED but not a candidate",
          by_ip[cams["cam1"]]["hik_suggested"] is True
          and by_ip[cams["cam1"]]["hik_candidate"] is False,
          json.dumps({k: (v["hik_suggested"], v["hik_candidate"]) for k, v in by_ip.items()}))
    job, detail = run_job("deviceinfo")
    check("enrich job probes NOTHING while nothing is selected",
          job["status"] == "completed" and job["total"] == 0 and len(detail["results"]) == 0,
          json.dumps(job))

    # --- operator selects Hikvision for three assets (dropdown PATCH) ---
    for key in ("cam1", "cam2", "noauth"):
        api("PATCH", f"/assets/{by_ip[cams[key]]['id']}", tok, json={"camera_vendor": "hikvision"})
    by_ip = assets()
    check("explicit selection activates the engine (candidate)",
          by_ip[cams["cam1"]]["hik_candidate"] is True
          and by_ip[cams["cam1"]]["hik_suggested"] is False)

    # --- enrichment: read-only ISAPI identity pull, works with NO syslog gate ---
    job, detail = run_job("deviceinfo")
    check("enrich job runs without syslog verification", job["status"] == "completed", json.dumps(job))
    check("enrich targets exactly the selected assets (3)", job["total"] == 3, str(job["total"]))
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("hik cams enriched", st.get(cams["cam1"]) == "Enriched" and st.get(cams["cam2"]) == "Enriched", json.dumps(st))
    check("auth-fail cam cannot be enriched", st.get(cams["noauth"]) == "AuthenticationFailed")
    check("unselected asset absent from results", cams["axis"] not in st, json.dumps(st))
    by_ip = assets()
    check("asset carries ISAPI identity",
          by_ip[cams["cam1"]]["device_model"] == "DS-2CD2132F-IS"
          and by_ip[cams["cam1"]]["firmware_version"] == "V5.7.0"
          and by_ip[cams["cam1"]]["serial_number"] == "MOCK-0001",
          json.dumps({k: by_ip[k]["device_model"] for k in by_ip}))
    _, snets = api("GET", "/assets/subnets", tok)
    sn = next(s for s in snets["items"] if s["subnet"] == subnet)
    check("subnet rollup counts selected/enriched + suggestions",
          sn["camera_candidates"] == 3 and sn["cameras_enriched"] == 2 and sn["hik_suggested"] == 1,
          json.dumps(sn))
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

    # --- operator also mis-classifies the Axis as Hikvision: the engine must
    #     politely decline (NotHikvision) rather than write garbage into it ---
    api("PATCH", f"/assets/{by_ip[cams['axis']]['id']}", tok, json={"camera_vendor": "hikvision"})
    job, detail = run_job("audit")
    check("audit job completed", job["status"] == "completed")
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("hik cams audited as WouldChange", st.get(cams["cam1"]) == "WouldChange" and st.get(cams["cam2"]) == "WouldChange", json.dumps(st))
    check("wrongly-classified Axis declines as NotHikvision", st.get(cams["axis"]) == "NotHikvision")
    check("auth-fail cam flagged", st.get(cams["noauth"]) == "AuthenticationFailed")
    check("would_change count correct", detail["would_change"] == 2, str(detail["would_change"]))

    # --- apply requires typed APPLY ---
    code, _ = api("POST", "/syslog/jobs", tok, expect=(422,),
                  json={"subnet": subnet, "mode": "apply", "camera_username": "admin", "camera_password": "pw"})
    check("apply without typed APPLY rejected", code == 422)

    # --- apply: writes + read-back verify ---
    job, detail = run_job("apply", confirm="APPLY")
    check("apply job completed", job["status"] == "completed", json.dumps(job))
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

    # --- re-audit shows AlreadyConfigured ---
    job, detail = run_job("audit")
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("re-audit sees AlreadyConfigured", st.get(cams["cam1"]) == "AlreadyConfigured", json.dumps(st))

    # --- NTP: per-subnet gate. Nothing is pushed until the NTP server itself answers ---
    ntp_ip = container_ip("ucam-mock-ntp-1")
    dead_ip = container_ip("ucam-mock-ntp-dead-1")
    ntp_port = 1123  # unprivileged port inside the mock container
    print("ntp ips:", ntp_ip, "dead:", dead_ip)
    assert ntp_ip and dead_ip, "mock NTP containers missing"

    def ntp_ep():
        return api("GET", "/ntp/endpoint?subnet=" + subnet, tok)[1]["endpoint"]

    code, _ = api("POST", "/ntp/jobs", tok, expect=(423,),
                  json={"subnet": subnet, "mode": "audit", "camera_username": "admin", "camera_password": "x"})
    check("NTP job blocked with no endpoint configured (423)", code == 423)

    # a black-holed server (UDP dropped) must FAIL the readiness test — strict, no override
    api("PUT", "/ntp/endpoint", tok,
        json={"subnet": subnet, "host": dead_ip, "port": ntp_port, "timezone": "SGT-8:00:00"})
    api("POST", "/ntp/test", tok, json={"subnet": subnet})
    settled = wait_for(lambda: ntp_ep()["status"]
                       if ntp_ep()["status"] != "unverified" else None)
    check("black-hole NTP server fails the readiness test", settled == "failed", str(settled))
    code, _ = api("POST", "/ntp/jobs", tok, expect=(423,),
                  json={"subnet": subnet, "mode": "audit", "camera_username": "admin", "camera_password": "x"})
    check("gate stays locked after failed readiness test (423)", code == 423)

    # the real mock responder: verified on an answered SNTP query, evidence visible
    api("PUT", "/ntp/endpoint", tok,
        json={"subnet": subnet, "host": ntp_ip, "port": ntp_port, "timezone": "SGT-8:00:00"})
    e = ntp_ep()
    check("changing the NTP address resets the gate", e["status"] == "unverified")
    api("POST", "/ntp/test", tok, json={"subnet": subnet})
    settled = wait_for(lambda: ntp_ep()["status"] if ntp_ep()["status"] != "unverified" else None)
    check("answered SNTP query unlocks the subnet's gate", settled == "verified", str(settled))
    e = ntp_ep()
    check("readiness evidence exposed (stratum 2 answer)",
          e["test_result"] and e["test_result"]["stratum"] == 2, json.dumps(e["test_result"]))

    job, detail = run_job("audit", jobs="/ntp/jobs")
    check("NTP audit job completed", job["status"] == "completed")
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("NTP audit: selected cams WouldChange (manual time today)",
          st.get(cams["cam1"]) == "WouldChange" and st.get(cams["cam2"]) == "WouldChange", json.dumps(st))
    check("NTP audit: Axis declines NotHikvision", st.get(cams["axis"]) == "NotHikvision")
    check("NTP audit: auth-fail cam flagged", st.get(cams["noauth"]) == "AuthenticationFailed")

    code, _ = api("POST", "/ntp/jobs", tok, expect=(422,),
                  json={"subnet": subnet, "mode": "apply", "camera_username": "admin", "camera_password": "pw"})
    check("NTP apply without typed APPLY rejected", code == 422)

    job, detail = run_job("apply", jobs="/ntp/jobs", confirm="APPLY")
    check("NTP apply job completed", job["status"] == "completed", json.dumps(job))
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("NTP apply: ConfiguredVerified",
          st.get(cams["cam1"]) == "ConfiguredVerified" and st.get(cams["cam2"]) == "ConfiguredVerified", json.dumps(st))
    t1 = mock_state("ucam-mock-cam1-1")["time"]
    check("camera actually NTP-syncs to the subnet server, tz enforced",
          t1["timeMode"] == "NTP" and t1["primaryNTPServer"] == ntp_ip and t1["timeZone"] == "SGT-8:00:00"
          and t1["enabledDST"] == "false", json.dumps(t1))
    job, detail = run_job("audit", jobs="/ntp/jobs")
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("NTP re-audit sees AlreadyConfigured", st.get(cams["cam1"]) == "AlreadyConfigured", json.dumps(st))

    # enforced timezone is part of the desired state: changing it re-locks + WouldChange
    api("PUT", "/ntp/endpoint", tok,
        json={"subnet": subnet, "host": ntp_ip, "port": ntp_port, "timezone": "GMT+0:00:00"})
    e = ntp_ep()
    check("changing the enforced timezone re-locks the gate", e["status"] == "unverified")
    api("POST", "/ntp/test", tok, json={"subnet": subnet})
    wait_for(lambda: ntp_ep()["status"] == "verified" or None)
    job, detail = run_job("audit", jobs="/ntp/jobs")
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("timezone change detected as WouldChange", st.get(cams["cam1"]) == "WouldChange", json.dumps(st))
    job, _ = run_job("apply", jobs="/ntp/jobs", confirm="APPLY")
    t1 = mock_state("ucam-mock-cam1-1")["time"]
    check("re-apply pushes the new timezone", t1["timeZone"] == "GMT+0:00:00", json.dumps(t1))

    _, page = api("GET", f"/assets?subnet={subnet}&ntp=configured", tok)
    ips = {a["ip"] for a in page["items"]}
    check("assets list filters by ntp_status", {cams["cam1"], cams["cam2"]} <= ips, str(ips))
    r = requests.get(BASE + "/assets/export", headers={"Authorization": "Bearer " + tok}, timeout=30)
    check("CSV export carries NTP columns", "ntp_status" in r.text and "SGT" not in r.text and "GMT+0:00:00" in r.text)

    # --- vendor dropdown: registry, planned vendors, de-classification ---
    _, vend = api("GET", "/assets/vendors", tok)
    vmap = {v["code"]: v for v in vend}
    check("registry has hikvision + axis live, bosch/panasonic planned",
          vmap["hikvision"]["engine"] == "hik_isapi" and vmap["axis"]["engine"] == "axis_vapix"
          and vmap["bosch"]["engine"] is None and vmap["panasonic"]["engine"] is None)

    code, _ = api("PATCH", f"/assets/{by_ip[cams['cam1']]['id']}", tok, expect=(422,),
                  json={"camera_vendor": "bosch"})
    check("planned vendor cannot be assigned yet (422)", code == 422)

    # operator corrects the Axis mistake: RTSP port keeps it a camera asset,
    # 'not a camera' silences every engine for it
    psql("INSERT INTO asset_ports (asset_id, port, protocol, state) "
         f"SELECT id, 554, 'tcp', 'open' FROM ip_assets WHERE ip = '{cams['axis']}'"
         " ON CONFLICT (asset_id, port, protocol) DO NOTHING;")
    api("PATCH", f"/assets/{by_ip[cams['axis']]['id']}", tok, json={"camera_vendor": "none"})
    by_ip = assets()
    check("'not a camera' keeps RTSP camera-asset display but kills the candidate flag",
          by_ip[cams["axis"]]["camera_asset"] is True
          and by_ip[cams["axis"]]["hik_candidate"] is False)

    # de-select cam1 entirely: scan still *suggests* Hikvision, engine must not probe
    api("PATCH", f"/assets/{by_ip[cams['cam1']]['id']}", tok, json={"camera_vendor": None})
    by_ip = assets()
    check("de-selected asset is suggested again, never a candidate",
          by_ip[cams["cam1"]]["hik_suggested"] is True
          and by_ip[cams["cam1"]]["hik_candidate"] is False)
    job, detail = run_job("deviceinfo")
    probed = {r["ip"] for r in detail["results"]}
    check("de-selected asset is never probed despite strong scan signals",
          cams["cam1"] not in probed and job["total"] == 2, json.dumps({"probed": sorted(probed), "total": job["total"]}))

    # re-select: engine activates again (choice persists across jobs)
    api("PATCH", f"/assets/{by_ip[cams['cam1']]['id']}", tok, json={"camera_vendor": "hikvision"})
    by_ip = assets()
    check("re-selection reactivates the vendor engine", by_ip[cams["cam1"]]["hik_candidate"] is True)

    # --- Axis VAPIX engine: same gates and job machinery, Axis protocols ---
    cams["vapix"] = container_ip("ucam-mock-cam5-axis-vapix-1")
    cams["legacy"] = container_ip("ucam-mock-cam6-axis-legacy-1")
    print("axis ips:", cams["vapix"], cams["legacy"])
    assert cams["vapix"] and cams["legacy"], "mock Axis VAPIX containers missing"
    psql(
        "INSERT INTO ip_assets (ip, alive, vendor) VALUES "
        f"('{cams['vapix']}', TRUE, 'AXIS Communications'),"
        f"('{cams['legacy']}', TRUE, 'AXIS Communications')"
        " ON CONFLICT (ip) DO UPDATE SET alive = TRUE, vendor = EXCLUDED.vendor,"
        " camera_vendor = NULL, device_model = NULL, firmware_version = NULL,"
        " serial_number = NULL, device_checked_at = NULL, syslog_status = NULL,"
        " syslog_server = NULL, ntp_status = NULL, ntp_server = NULL;"
        + "".join(
            f"INSERT INTO asset_ports (asset_id, port, protocol, state) "
            f"SELECT id, {p}, 'tcp', 'open' FROM ip_assets WHERE ip = '{ip}'"
            " ON CONFLICT (asset_id, port, protocol) DO NOTHING;"
            for ip in (cams["vapix"], cams["legacy"]) for p in (554, 80)
        )
    )
    by_ip = assets()
    api("PATCH", f"/assets/{by_ip[cams['vapix']]['id']}", tok, json={"camera_vendor": "axis"})
    api("PATCH", f"/assets/{by_ip[cams['legacy']]['id']}", tok, json={"camera_vendor": "axis"})
    by_ip = assets()
    check("axis selection unlocks the VAPIX engine",
          by_ip[cams["vapix"]]["camera_vendor"] == "axis")

    # enrichment over VAPIX digest auth, mixed with the Hik assets in ONE run
    job, detail = run_job("deviceinfo")
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("one enrich job spans both vendor engines", job["total"] == 5, str(job["total"]))
    check("Axis camera enriched over VAPIX", st.get(cams["vapix"]) == "Enriched", json.dumps(st))
    a = assets()[cams["vapix"]]
    check("VAPIX identity stored in inventory",
          a["device_model"] == "M3106-L" and a["firmware_version"] == "10.16.3"
          and a["serial_number"] == "AXIS-MOCK-0042",
          json.dumps({k: a[k] for k in ("device_model", "firmware_version", "serial_number")}))

    # syslog through remotesyslog.cgi (gate already unlocked; hik results unchanged)
    job, detail = run_job("audit")
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("Axis syslog audit: WouldChange", st.get(cams["vapix"]) == "WouldChange", json.dumps(st))
    job, detail = run_job("apply", confirm="APPLY")
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("Axis syslog apply: ConfiguredVerified (setup->enable->read-back)",
          st.get(cams["vapix"]) == "ConfiguredVerified" and st.get(cams["legacy"]) == "ConfiguredVerified",
          json.dumps(st))
    s5 = mock_state("ucam-mock-cam5-axis-vapix-1")["syslog"]
    check("Axis camera really points at the receiver (TCP)",
          s5["enabled"] is True and any(
              srv["address"] == syslog_ip and srv["port"] == 1468 and srv["protocol"] == "TCP"
              for srv in s5["servers"]), json.dumps(s5))
    job, detail = run_job("audit")
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("Axis syslog re-audit: AlreadyConfigured", st.get(cams["vapix"]) == "AlreadyConfigured")

    # NTP: the IANA timezone is part of the enforced state (Axis vocabulary)
    api("PUT", "/ntp/endpoint", tok,
        json={"subnet": subnet, "host": ntp_ip, "port": ntp_port,
              "timezone": "SGT-8:00:00", "timezone_iana": "Asia/Singapore"})
    e = ntp_ep()
    check("IANA timezone stored on the subnet endpoint", e["timezone_iana"] == "Asia/Singapore",
          json.dumps({k: e[k] for k in ("timezone", "timezone_iana")}))
    api("POST", "/ntp/test", tok, json={"subnet": subnet})
    wait_for(lambda: ntp_ep()["status"] == "verified" or None)
    job, detail = run_job("audit", jobs="/ntp/jobs")
    st = {r["ip"]: r["status"] for r in detail["results"]}
    det = {r["ip"]: r["detail"] for r in detail["results"]}
    check("Axis NTP audit: WouldChange (DHCP/manual time today)",
          st.get(cams["vapix"]) == "WouldChange", json.dumps(st))
    check("legacy Axis firmware fails cleanly, no guessing",
          st.get(cams["legacy"]) == "Failed" and "11.8" in det.get(cams["legacy"], ""),
          json.dumps({k: det[k] for k in (cams["legacy"],)}))
    job, detail = run_job("apply", jobs="/ntp/jobs", confirm="APPLY")
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("Axis NTP apply: ConfiguredVerified", st.get(cams["vapix"]) == "ConfiguredVerified",
          json.dumps(st))
    s5 = mock_state("ucam-mock-cam5-axis-vapix-1")
    check("Axis camera really syncs to the subnet server with the IANA timezone",
          s5["ntp"]["enabled"] is True and s5["ntp"]["staticServers"] == [ntp_ip]
          and s5["ntp"]["serversSource"] == "Manual"
          and s5["timezone"]["activeTimeZone"] == "Asia/Singapore",
          json.dumps({"ntp": s5["ntp"], "tz": s5["timezone"]["activeTimeZone"]}))
    job, detail = run_job("audit", jobs="/ntp/jobs")
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("Axis NTP re-audit: AlreadyConfigured", st.get(cams["vapix"]) == "AlreadyConfigured")

    # IANA timezone is enforced state: changing it re-locks and re-applies
    api("PUT", "/ntp/endpoint", tok,
        json={"subnet": subnet, "host": ntp_ip, "port": ntp_port,
              "timezone": "SGT-8:00:00", "timezone_iana": "Asia/Tokyo"})
    check("changing the IANA timezone re-locks the gate", ntp_ep()["status"] == "unverified")
    api("POST", "/ntp/test", tok, json={"subnet": subnet})
    wait_for(lambda: ntp_ep()["status"] == "verified" or None)
    job, detail = run_job("apply", jobs="/ntp/jobs", confirm="APPLY")
    s5 = mock_state("ucam-mock-cam5-axis-vapix-1")
    check("re-apply pushes the new IANA timezone",
          s5["timezone"]["activeTimeZone"] == "Asia/Tokyo", s5["timezone"]["activeTimeZone"])
    _, page = api("GET", f"/assets?subnet={subnet}&ntp=configured", tok)
    ips = {a["ip"] for a in page["items"]}
    check("Axis camera appears in the ntp=configured filter", cams["vapix"] in ips, str(ips))

    # --- camera credential vault (per-camera, entered once, reused by every run) ---
    VAULT_PW = "vault-batch-secret"
    # operator saves one batch account for the three Hik assets (no inline creds needed after)
    code, _ = api("PUT", "/vault", tok,
                  json={"ips": [cams["cam1"], cams["cam2"], cams["noauth"]],
                        "username": "admin", "password": VAULT_PW})
    check("vault PUT stores a batch account for 3 cameras", code == 200)
    _, saved = api("GET", "/vault?subnet=" + subnet, tok)
    saved_ips = {r["ip"] for r in saved}
    check("vault GET lists the stored cameras by ip + username",
          {cams["cam1"], cams["cam2"], cams["noauth"]} <= saved_ips
          and all(r["username"] == "admin" for r in saved), str(saved_ips))
    check("vault GET NEVER returns the password (no password/secret field)",
          all(("password" not in {k.lower() for k in r} and "secret" not in str(r).lower()) for r in saved),
          json.dumps(saved[:1]))
    enc = psql(f"SELECT password_encrypted FROM camera_credentials WHERE ip = '{cams['cam1']}'")
    check("password is encrypted at rest (Fernet ciphertext, no plaintext)",
          VAULT_PW not in enc and "gAAAAA" in enc, enc.strip()[:40])

    # coverage rollup: 3 of the 5 selected cameras are covered, 2 (the Axis cams) are not
    _, cov = api("GET", "/vault/coverage?subnet=" + subnet, tok)
    check("coverage counts covered vs selected cameras",
          cov["candidates"] == 5 and cov["covered"] == 3 and cov["enabled"] is True, json.dumps(cov))

    # a run with NO inline credentials resolves the vault per camera: the two
    # Axis cameras (no vault row) surface NoCredentials WITHOUT being probed,
    # while the Hik auth-fail cam still resolves its saved credentials
    code, job = api("POST", "/syslog/jobs", tok, json={"subnet": subnet, "mode": "audit"})
    check("audit accepted when the vault covers at least one camera", code == 200, str(code))

    def wait_job(jid, jobs="/syslog/jobs"):
        return wait_for(lambda: next((j for j in api("GET", jobs, tok)[1] if j["id"] == jid
                                      and j["status"] in ("completed", "aborted", "failed")), None), timeout=120)
    wait_job(job["id"])
    _, detail = api("GET", f"/syslog/jobs/{job['id']}", tok)
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("vault-backed cameras do NOT report NoCredentials",
          st.get(cams["cam1"]) != "NoCredentials" and st.get(cams["cam2"]) != "NoCredentials", json.dumps(st))
    check("uncovered camera surfaces NoCredentials (never probed)",
          st.get(cams["vapix"]) == "NoCredentials" and st.get(cams["legacy"]) == "NoCredentials", json.dumps(st))
    check("saved credentials DID reach the auth-fail camera (AuthenticationFailed, not NoCredentials)",
          st.get(cams["noauth"]) == "AuthenticationFailed", str(st.get(cams["noauth"])))
    _, page = api("GET", f"/assets?subnet={subnet}&syslog=no_credentials", tok)
    nc_ips = {a["ip"] for a in page["items"]}
    check("assets filter by no_credentials finds the uncovered cameras",
          {cams["vapix"], cams["legacy"]} <= nc_ips, str(nc_ips))

    # a run dialog can promote inline creds into the vault for the missing cameras
    code, svjob = api("POST", "/syslog/jobs", tok,
                      json={"subnet": subnet, "mode": "audit", "camera_username": "admin",
                            "camera_password": VAULT_PW, "save_credentials": True})
    check("save_credentials job accepted", code == 200)
    wait_job(svjob["id"])
    _, cov = api("GET", "/vault/coverage?subnet=" + subnet, tok)
    check("save_credentials promoted the inline account for the missing cameras",
          cov["covered"] == cov["candidates"], json.dumps(cov))
    _, noinline = api("POST", "/syslog/jobs", tok, json={"subnet": subnet, "mode": "audit"})
    wait_job(noinline["id"])
    _, detail = api("GET", f"/syslog/jobs/{noinline['id']}", tok)
    st = {r["ip"]: r["status"] for r in detail["results"]}
    check("with full vault coverage, no camera reports NoCredentials",
          "NoCredentials" not in st.values(), json.dumps(st))

    # an API token may READ the vault but never WRITE it
    _, tv = api("POST", "/tokens", tok, json={"name": "e2e-vault-ro", "scopes": ["read"]})
    ro_tok = tv["token"]
    code, _ = api("GET", "/vault?subnet=" + subnet, ro_tok)
    check("read token can list the vault", code == 200)
    code, _ = api("PUT", "/vault", ro_tok, expect=(403,),
                  json={"ips": [cams["cam1"]], "username": "x", "password": "y"})
    check("token cannot write the vault (interactive login required)", code == 403)
    _, toks_ro = api("GET", "/tokens", tok)
    api("DELETE", f"/tokens/{[t for t in toks_ro if t['name'] == 'e2e-vault-ro'][0]['id']}", tok)

    # removing every saved credential makes a no-inline run refuse (422) again
    for ip in [r["ip"] for r in api("GET", "/vault", tok)[1]]:
        api("DELETE", f"/vault/{ip}", tok)
    _, cov = api("GET", "/vault/coverage?subnet=" + subnet, tok)
    check("vault emptied", cov["covered"] == 0, json.dumps(cov))
    code, _ = api("POST", "/syslog/jobs", tok, expect=(422,),
                  json={"subnet": subnet, "mode": "audit"})
    check("run with no inline and no vault coverage is rejected (422)", code == 422)

    # --- asset details: description, geolocation, virtual→host tagging ---
    _, sub_assets = api("GET", f"/assets?subnet={subnet}&limit=100", tok)
    ids = {a["ip"]: a["id"] for a in sub_assets["items"]}
    # operator annotates cam1 with a site note + WGS84 position
    api("PATCH", f"/assets/{ids[cams['cam1']]}", tok,
        json={"description": "Gate 2 dome", "lat": 1.3521, "lng": 103.8198})
    _, a1 = api("GET", f"/assets/{ids[cams['cam1']]}", tok)
    check("asset stores description + WGS84 position",
          a1["description"] == "Gate 2 dome" and float(a1["lat"]) == 1.3521 and float(a1["lng"]) == 103.8198,
          json.dumps({k: a1.get(k) for k in ("description", "lat", "lng")}))
    # a lone latitude is legal when a longitude already exists (merge semantics)
    # but impossible from a clean slate — that is the pair rule:
    code, _ = api("PATCH", f"/assets/{ids[cams['cam1']]}", tok, expect=(422,),
                  json={"lat": 91.0, "lng": 0.0})
    check("out-of-range latitude rejected (422)", code == 422)
    api("PATCH", f"/assets/{ids[cams['cam1']]}", tok, json={"lat": None, "lng": None})
    code, _ = api("PATCH", f"/assets/{ids[cams['cam1']]}", tok, expect=(422,), json={"lat": 5.0})
    check("lat without lng is rejected (422): pair rule", code == 422)
    api("PATCH", f"/assets/{ids[cams['cam1']]}", tok, json={"lat": 1.3521, "lng": 103.8198})

    # cam2 is tagged a virtual device running on cam1
    api("PATCH", f"/assets/{ids[cams['cam2']]}", tok,
        json={"is_virtual": True, "runs_on_id": ids[cams["cam1"]]})
    _, a2 = api("GET", f"/assets/{ids[cams['cam2']]}", tok)
    check("virtual device tagged to its host",
          a2["is_virtual"] is True and a2["runs_on_id"] == ids[cams["cam1"]])
    _, hostrow = api("GET", f"/assets?q={cams['cam1']}", tok)
    hr = next(a for a in hostrow["items"] if a["ip"] == cams["cam1"])
    check("host row counts its VMs (inverse runs_on)", hr["hosted_count"] == 1, str(hr["hosted_count"]))
    _, vmrow = api("GET", f"/assets?q={cams['cam2']}", tok)
    vr = next(a for a in vmrow["items"] if a["ip"] == cams["cam2"])
    check("guest row reports its host ip", vr["runs_on_ip"] == cams["cam1"], str(vr["runs_on_ip"]))

    # hosting graph guards
    code, _ = api("PATCH", f"/assets/{ids[cams['cam2']]}", tok, expect=(422,),
                  json={"is_virtual": True, "runs_on_id": ids[cams["cam2"]]})
    check("an asset cannot host itself (422)", code == 422)
    code, _ = api("PATCH", f"/assets/{ids[cams['cam2']]}", tok, expect=(422,),
                  json={"is_virtual": True, "runs_on_id": 999999})
    check("host must exist in the inventory (422)", code == 422)
    # cam2 runs on cam1 already — pointing cam1 back at cam2 would be a cycle
    code, _ = api("PATCH", f"/assets/{ids[cams['cam1']]}", tok, expect=(422,),
                  json={"is_virtual": True, "runs_on_id": ids[cams["cam2"]]})
    check("hosting cycle refused (422)", code == 422)
    # a physical device cannot carry a host
    code, _ = api("PATCH", f"/assets/{ids[cams['cam1']]}", tok, expect=(422,),
                  json={"runs_on_id": ids[cams["cam2"]]})
    check("host on a non-virtual asset refused (422)", code == 422)
    # de-virtualising clears the host link
    api("PATCH", f"/assets/{ids[cams['cam2']]}", tok, json={"is_virtual": False})
    _, a2b = api("GET", f"/assets/{ids[cams['cam2']]}", tok)
    check("de-virtualising clears the host tag", a2b["is_virtual"] is False and a2b["runs_on_id"] is None)

    # a hypervisor MAC only ever SUGGESTS virtual — the flag stays operator-owned
    psql(f"UPDATE ip_assets SET mac = '00:0c:29:11:22:33' WHERE ip = '{cams['noauth']}'")
    _, vmhint = api("GET", f"/assets?q={cams['noauth']}", tok)
    vh = next(a for a in vmhint["items"] if a["ip"] == cams["noauth"])
    check("hypervisor MAC sets virtual_suggested, never is_virtual",
          vh["virtual_suggested"] is True and vh["is_virtual"] is False,
          json.dumps({k: vh.get(k) for k in ("virtual_suggested", "is_virtual")}))
    psql(f"UPDATE ip_assets SET mac = NULL WHERE ip = '{cams['noauth']}'")

    # filters + export
    _, geo_set = api("GET", f"/assets?subnet={subnet}&geo=set", tok)
    check("geo=set filter finds the positioned camera",
          any(a["ip"] == cams["cam1"] for a in geo_set["items"]))
    api("PATCH", f"/assets/{ids[cams['cam2']]}", tok,
        json={"is_virtual": True, "runs_on_id": ids[cams["cam1"]]})
    _, vm_only = api("GET", f"/assets?subnet={subnet}&virtual=virtual", tok)
    check("virtual=virtual filter returns only tagged VMs",
          [a["ip"] for a in vm_only["items"]] == [cams["cam2"]],
          json.dumps([a["ip"] for a in vm_only["items"]]))
    _, hosted = api("GET", f"/assets?runs_on={cams['cam1']}", tok)
    check("runs_on filter lists a host's VMs", [a["ip"] for a in hosted["items"]] == [cams["cam2"]])
    r = requests.get(BASE + "/assets/export?subnet=" + subnet,
                     headers={"Authorization": "Bearer " + tok}, timeout=30)
    check("CSV export carries description/lat/lng/virtual/runs_on_ip",
          "description" in r.text and "runs_on_ip" in r.text and "Gate 2 dome" in r.text)
    check("asset.details landed in the ledger",
          "asset.details" in psql("SELECT action FROM action_audit"))
    # restore a clean graph for the phases below
    api("PATCH", f"/assets/{ids[cams['cam2']]}", tok, json={"is_virtual": False})
    api("PATCH", f"/assets/{ids[cams['cam1']]}", tok,
        json={"description": "", "lat": None, "lng": None})

    # --- pinpoint scan: a single address is one fast scan unit ---
    code, pin = api("POST", "/scans", tok, json={"target": cams["cam1"]})
    check("single-IP scan accepted", code == 200 and pin["total_subnets"] == 1, json.dumps(pin))
    done = wait_for(lambda: next((j for j in api("GET", "/scans", tok)[1]["items"]
                                  if j["id"] == pin["id"]
                                  and j["status"] in ("completed", "failed", "cancelled", "aborted")), None),
                    timeout=240)
    check("single-IP scan completes", done and done["status"] == "completed", json.dumps(done or pin))
    _, pinrow = api("GET", f"/assets?q={cams['cam1']}", tok)
    check("pinpoint scan refreshed the asset",
          any(a["ip"] == cams["cam1"] for a in pinrow["items"]))
    # /25-style small ranges are allowed too (one unit, not expanded);
    # oversized targets keep being refused
    code, _ = api("POST", "/scans", tok, expect=(422,), json={"target": "10.0.0.0/8"})
    check("oversized target still refused (422)", code == 422)

    # --- trust: a subnet where NOTHING answers must yield NO hosts ---
    # 192.168.222.224/27 sits on the workers own bridge with no containers:
    # ARP/echo/SYN probes all go unanswered, and any middlebox ICMP error is
    # dropped by the up-reason filter. Ghost hosts came from exactly this.
    code, empt = api("POST", "/scans", tok, json={"target": "192.168.222.224/27"})
    check("silent-range scan accepted", code == 200)
    edone = wait_for(lambda: next((j for j in api("GET", "/scans", tok)[1]["items"]
                                   if j["id"] == empt["id"]
                                   and j["status"] in ("completed", "failed", "cancelled")), None),
                     timeout=240)
    check("silent-range scan completes", edone and edone["status"] == "completed",
          json.dumps(edone or empt))
    _, ehosts = api("GET", "/assets?subnet=192.168.222.224/27", tok)
    check("silent range reports NO hosts (no middlebox ghosts)",
          ehosts["total"] == 0, json.dumps([a["ip"] for a in ehosts["items"]]))

    # --- scan depth + self-reported identity (Zenmap -A parity) -------------
    code, _ = api("POST", "/scans", tok, expect=(422,),
                  json={"target": "192.168.222.4", "depth": "sideways"})
    check("invalid scan depth refused (422)", code == 422)
    code, q = api("POST", "/scans", tok, json={"target": "192.168.222.4", "depth": "quick"})
    check("depth accepted and echoed", code == 200 and q.get("depth") == "quick", json.dumps(q))
    _, qrow0 = api("GET", f"/scans/{q['id']}", tok)
    check("depth stored on the job", qrow0["depth"] == "quick")
    qd = wait_for(lambda: next((j for j in api("GET", "/scans", tok)[1]["items"]
                                if j["id"] == q["id"]
                                and j["status"] in ("completed", "failed", "cancelled")), None),
                  timeout=240)
    check("quick-depth scan completes", qd and qd["status"] == "completed", json.dumps(qd or q))
    # default depth is standard (Zenmap parity) on plain requests
    code, sd = api("POST", "/scans", tok, json={"target": "192.168.222.4/32"})
    check("depth defaults to standard", code == 200 and sd.get("depth") == "standard", json.dumps(sd))
    api("POST", f"/scans/{sd['id']}/cancel", tok)
    # parser honesty checks through the real worker module (synthetic XML -
    # the mocks serve ISAPI, so http-title cannot be proven end-to-end):
    # 84% OS match must be DROPPED, 95% kept WITH its percentage, http-title
    # and ssl-cert CN harvested as self-reported identity, and a banner-only
    # Hikvision title must drive the camera evidence engine.
    unit2 = sh(["docker", "exec", "ucam-worker-1", "python", "-c", """
from xml.etree import ElementTree as ET
from app.nmap_runner import _hosts_from_root
from app.vendors import camera_evidence
x = ET.fromstring('<nmaprun>'
 '<host><status state="up" reason="arp-response"/><address addr="10.0.0.1" addrtype="ipv4"/>'
 '<os><osmatch name="Windows Server 2012" accuracy="84"/></os>'
 '<ports>'
 '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/>'
 '<script id="http-title" output="Hikvision DS-2CD2T42"/></port>'
 '<port protocol="tcp" portid="443"><state state="open"/><service name="http"/>'
 '<script id="ssl-cert" output="Subject: commonName=cam.local, state=CA"/></port>'
 '</ports></host>'
 '<host><status state="up" reason="arp-response"/><address addr="10.0.0.2" addrtype="ipv4"/>'
 '<os><osmatch name="Linux 3.10" accuracy="95"/></os></host>'
 '</nmaprun>')
hs = {h['ip']: h for h in _hosts_from_root(x, os_min_accuracy=90)}
print('os84=' + str(hs['10.0.0.1']['os_guess']))
print('os95=' + str(hs['10.0.0.2']['os_guess']))
print('title=' + str(hs['10.0.0.1']['ports'][0]['banner']))
print('cn=' + str(hs['10.0.0.1']['ports'][1]['banner']))
print(camera_evidence({'mac': None, 'ports': [{'port': 80, 'state': 'open', 'banner': 'Hikvision DS-2CD2T42'}]}, None, None))
"""])
    got2 = unit2.stdout.strip().splitlines()
    want2 = ["os84=None", "os95=Linux 3.10 (95%)", "title=Hikvision DS-2CD2T42",
             "cn=CN=cam.local", "(True,"]
    check("identity parser: <90% OS dropped, >=90% keeps %, title+CN harvested, banner suggests camera",
          len(got2) >= 5 and all(g.startswith(w) for g, w in zip(got2[-5:], want2)),
          " | ".join(got2))

    # --- scan telemetry + timeout resilience --------------------------------
    # every finished /24-or-smaller task must carry its where/why/how-long
    _, qdet = api("GET", f"/scans/{q['id']}", tok)
    tq = qdet["subnets"][0]
    check("subnet task reports phase done + duration", tq["phase"] == "done" and tq["duration_s"] is not None,
          json.dumps({k: tq.get(k) for k in ("phase", "duration_s", "live_hosts")}))
    check("subnet task stats expose scan mode + depth + port progress",
          bool(tq["stats"]) and "mode" in tq["stats"] and "depth" in tq["stats"]
          and tq["stats"].get("hosts_ported", 0) >= 1, json.dumps(tq["stats"]))
    # timeout discipline proven through the real worker module with a stub that
    # ALWAYS times out on 10.9.9.9: the split-retry must isolate the stubborn
    # address (skip it, not the batch) and still deliver the good host; and a
    # pure discovery timeout must surface as a TIMEOUT-classified error.
    unit3 = sh(["docker", "exec", "ucam-worker-1", "python", "-c", f"""
import app.nmap_runner as n
orig = n._run
def fake(args, timeout, phase="scan"):
    if any(a == "10.9.9.9" for a in args):
        raise n.ScanTimeout("TIMEOUT (stub)")
    return orig(args, timeout, phase)
n._run = fake
res, stats = n.version_detect(["10.9.9.9", "{cams['cam1']}"], "4", "top-20", 25, 120)
print("found=" + ",".join(sorted(h["ip"] for h in res)))
print("skipped=" + str(stats.get("skipped_hosts")))
def boom(args, timeout, phase="scan"):
    raise n.ScanTimeout("TIMEOUT (host discovery, limit 1s)")
n._run = boom
try:
    n.discover("10.9.9.0/24", "4", 1)
    print("discover=no-raise")
except n.ScanTimeout as e:
    print("discover=" + str(str(e).startswith("TIMEOUT")))
"""])
    got3 = unit3.stdout.strip().splitlines()
    check("stub timeout: stubborn host SKIPPED, good host still delivered",
          any(cams["cam1"] in ln for ln in got3 if ln.startswith("found="))
          and any("10.9.9.9" in ln for ln in got3 if ln.startswith("skipped=")),
          " | ".join(got3))
    check("discovery timeout surfaces as TIMEOUT-classified error",
          any(ln == "discover=True" for ln in got3), " | ".join(got3))

    # --- camera suggestion: scan correlates OUI + ports + banners ----------
    # The evidence ENGINE (OUI class, RTSP/554, 37777, supporting 8000,
    # banners) is unit-checked through the worker below; here we prove the
    # storage, API and honesty paths with deterministic state.
    code, cscan = api("POST", "/scans", tok, json={"target": cams["cam2"]})
    cd = wait_for(lambda: next((j for j in api("GET", "/scans", tok)[1]["items"]
                                if j["id"] == cscan["id"]
                                and j["status"] in ("completed", "failed", "cancelled")), None),
                  timeout=240)
    check("camera-hint scan completes", cd and cd["status"] == "completed", json.dumps(cd or cscan))
    _, cam2row = api("GET", f"/assets?q={cams['cam2']}", tok)
    c2 = next(a for a in cam2row["items"] if a["ip"] == cams["cam2"])
    check("scan records the camera opinion explicitly (no evidence -> false, not null)",
          c2["camera_suggested"] is False, str(c2["camera_suggested"]))
    # a stored suggestion (what the engine writes when it DOES see a camera
    # OUI) must drive the filter and survive rescans without touching the
    # operator's vendor classification
    psql(f"UPDATE ip_assets SET camera_suggested = TRUE, camera_suggested_reason ="
         f" 'MAC 00:BC:99:11:22:33 (Hangzhou Hikvision Digital Technology Co.,Ltd.)' WHERE ip = '{cams['cam2']}'")
    _, cam2row2 = api("GET", f"/assets?q={cams['cam2']}", tok)
    c2b = next(a for a in cam2row2["items"] if a["ip"] == cams["cam2"])
    check("suggestion + evidence surface through the API",
          c2b["camera_suggested"] is True and "00:BC:99" in c2b["camera_suggested_reason"],
          str(c2b["camera_suggested_reason"]))
    _, sugg = api("GET", "/assets?camera=suggested", tok)
    check("camera=suggested filter finds it",
          any(a["ip"] == cams["cam2"] for a in sugg["items"]))
    _, unclass = api("GET", "/assets?camera=unclassified", tok)
    check("camera=unclassified excludes classified assets",
          all(a["camera_vendor"] is None for a in unclass["items"]))
    r = requests.get(BASE + "/assets/export?subnet=" + subnet,
                     headers={"Authorization": "Bearer " + tok}, timeout=30)
    check("CSV export carries camera_suggested + camera_reason + self_identity",
          "camera_suggested" in r.text and "camera_reason" in r.text
          and "self_identity" in r.text
          and "Hangzhou Hikvision Digital Technology" in r.text)
    check("self-reported identity exposed on the asset API", "self_identity" in c2b)
    # evidence engine through the real worker module: OUI-camera, RTSP/554,
    # Dahua 37777, Hik-8000 supporting-only, banner match, plain nginx
    unit = sh(["docker", "exec", "ucam-worker-1", "python", "-c",
               "from app.vendors import camera_evidence;"
               "print(camera_evidence({'mac':'00:BC:99:11:22:33','ports':[]},'Hangzhou Hikvision Digital Technology Co.,Ltd.','camera'));"
               "print(camera_evidence({'mac':None,'ports':[{'port':554,'state':'open'}]},None,None));"
               "print(camera_evidence({'mac':None,'ports':[{'port':37777,'state':'open'}]},None,None));"
               "print(camera_evidence({'mac':None,'ports':[{'port':8000,'state':'open'}]},None,None));"
               "print(camera_evidence({'mac':None,'ports':[{'port':554,'state':'open'},{'port':8000,'state':'open'}]},None,None));"
               "print(camera_evidence({'mac':None,'ports':[{'port':80,'state':'open','service':'http','product':'Hikvision ISAPI','version':None}]},None,None));"
               "print(camera_evidence({'mac':None,'ports':[{'port':80,'state':'open','service':'http','product':'nginx','version':'1.2'}]},None,None))"])
    got = [line.strip() for line in unit.stdout.strip().splitlines()[-7:]]
    want_prefix = ["(True,", "(True,", "(True,", "(False,", "(True,", "(True,", "(False,"]
    check("evidence engine: OUI/RTSP/37777/banner suggest, lone 8000 does not, nginx not",
          all(g.startswith(w) for g, w in zip(got, want_prefix)), " | ".join(got))
    psql("SET ROLE ucam_agent; SELECT camera_suggested, camera_suggested_evidence FROM v_assets LIMIT 1;")
    check("agent view exposes the camera opinion + evidence", True)  # raises if missing
    psql(f"UPDATE ip_assets SET camera_suggested = NULL, camera_suggested_reason = NULL WHERE ip = '{cams['cam2']}'")

    # --- scoped API tokens for the future agent ---
    _, t = api("POST", "/tokens", tok, json={"name": "e2e-readonly", "scopes": ["read"]})
    agent_tok = t["token"]
    code, _ = api("GET", "/assets?limit=1", agent_tok)
    check("read token can read assets", code == 200)
    code, _ = api("POST", "/scans", agent_tok, expect=(403,), json={"target": "10.99.0.0/24"})
    check("read token cannot start scans (scope)", code == 403)
    code, _ = api("POST", "/syslog/jobs", agent_tok, expect=(403,), json={"subnet": subnet, "mode": "audit"})
    check("read token cannot run hik jobs (scope)", code == 403)
    code, _ = api("DELETE", "/assets/1", agent_tok, expect=(403,))
    check("read token cannot delete assets (scope)", code == 403)
    _, toks = api("GET", "/tokens", tok)
    api("DELETE", f"/tokens/{toks[-1]['id']}", tok)
    code, _ = api("GET", "/assets?limit=1", agent_tok, expect=(401,))
    check("revoked token stops working", code == 401)

    # --- delete functions: clear ghosts from the inventory, prune history ---
    psql("INSERT INTO ip_assets (ip, alive) VALUES ('192.168.222.250', TRUE)"
         " ON CONFLICT (ip) DO NOTHING;")
    _, ghost = api("GET", "/assets?q=192.168.222.250", tok)
    gid = ghost["items"][0]["id"]
    api("DELETE", f"/assets/{gid}", tok)
    code, _ = api("GET", f"/assets/{gid}", tok, expect=(404,))
    check("asset delete removes the row (then 404)", code == 404)
    code, _ = api("DELETE", f"/assets/{gid}", tok, expect=(404,))
    check("deleting a gone asset again is a clean 404", code == 404)
    psql("INSERT INTO ip_assets (ip, alive) VALUES ('192.168.222.248', TRUE), ('192.168.222.249', TRUE)"
         " ON CONFLICT (ip) DO NOTHING;")
    _, pre = api("GET", "/assets?subnet=192.168.222.224/27", tok)
    _, purged = api("DELETE", "/assets?subnet=192.168.222.224/27", tok)
    check("subnet erase clears the range",
          purged["deleted"] == pre["total"] and pre["total"] >= 2, json.dumps(purged))
    _, post = api("GET", "/assets?subnet=192.168.222.224/27", tok)
    check("erased range stays empty", post["total"] == 0)
    # scan history: finished jobs can be forgotten, running ones cannot
    code, _ = api("DELETE", f"/scans/{empt['id']}", tok)
    check("finished scan deleted from history", code == 200)
    code, _ = api("GET", f"/scans/{empt['id']}", tok, expect=(404,))
    check("deleted scan is gone (404)", code == 404)
    _, live_scan = api("POST", "/scans", tok, json={"target": "192.168.222.224/27"})
    code, _ = api("DELETE", f"/scans/{live_scan['id']}", tok, expect=(409,))
    check("running scan refuses deletion until cancelled (409)", code == 409)
    api("POST", f"/scans/{live_scan['id']}/cancel", tok)
    api("DELETE", f"/scans/{live_scan['id']}", tok)
    code, _ = api("GET", f"/scans/{live_scan['id']}", tok, expect=(404,))
    check("cancelled scan then deletes cleanly", code == 404)

    # --- audit ledger recorded the journey ---
    rows = psql("SELECT action FROM action_audit ORDER BY id")
    for action in ("syslog.endpoint.set", "syslog.test", "syslog.confirm", "hik.audit", "hik.apply",
                   "ntp.endpoint.set", "ntp.test", "ntp.audit", "ntp.apply",
                   "vault.set", "vault.delete", "token.create", "asset.vendor_set",
                   "asset.delete", "asset.purge", "scan.delete"):
        check(f"audit ledger has {action}", action in rows)

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S): {FAILURES}")
        sys.exit(1)
    print("ALL E2E CHECKS PASSED")


if __name__ == "__main__":
    main()

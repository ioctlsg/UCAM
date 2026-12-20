"""Thin Nmap wrapper: run scans, return parsed hosts, survive hostile networks.

Two phases per /24, following the Nmap Reference Guide's host-discovery
recommendations for scanning ACROSS routers/firewalls:

  1. Host discovery with EXPLICIT probes only: ICMP echo (-PE) plus TCP SYN
     ping (-PS) to common host/camera ports. The default probe set is
     deliberately not used: it also sends ICMP timestamp/address-mask and
     TCP ACK probes, and stateful firewalls and routers love to answer
     THOSE on behalf of an entirely silent subnet (see nmap book, ACK-scan
     chapter, and nmap/nmap#595 on spoofed RSTs). That is why an empty /24
     used to come back "alive". As a second line of defence a host is
     only trusted when nmap's own up-reason is physically attributable to
     the target itself: echo-reply, syn-ack, conn-refused (a real RST
     from a closed port), arp-response, timestamp-reply. Reasons like
     admin-prohibited / reset come from middleboxes, not from the host.
  2. Fast port scan of the discovered hosts (no -sV), then -sV -sC version
     and identity detection aimed ONLY at the ports that actually answered.

Timeout discipline (why subnet scans used to fail as a whole):
  nmap's own default patience (T4: per-host budget up to 15 minutes) can
  exceed the worker's hard subprocess caps - and a killed nmap loses every
  partial result. So BOTH phases set explicit nmap-internal budgets
  (--max-rtt-timeout/--max-retries/--host-timeout) sized below the
  subprocess cap: nmap skips the unanswerable host and finishes the sweep.
  If a batch still times out, it is retried with recursively halved
  batches down to one host; a single stubborn address is then SKIPPED
  (recorded in stats["skipped_hosts"]) instead of failing the whole /24.
  Genuine overruns raise ScanTimeout, whose message starts with TIMEOUT
  and names the phase and budget - it lands in subnet_tasks.error verbatim.
"""

import os
import re
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET


class NmapError(RuntimeError):
    pass


class ScanTimeout(NmapError):
    """nmap exceeded its time budget; message says which phase and how long."""


_RAW_SOCKET_HINTS = (
    "only root may perform",
    "raw sockets",
    "permission denied",
    "couldn't find device",
    "PcapErrno",
)

# TCP SYN-ping ports: everyday infrastructure + the camera estate (RTSP 554,
# Hikvision 8000, alt-HTTP 8080/8443) + the Windows estate (135/139/445 - a
# workstation that answers nothing else still RSTs on SMB, and a real RST is
# real proof of life) + 5060 (VoIP gear). A SYN to a CLOSED port also counts
# as an answer (RST/conn-refused) - the host exists even when everything is
# filtered - while a silent subnet stays silent under every probe.
_DISCOVERY_PORTS = "21,22,23,25,53,80,135,139,443,445,554,1723,3389,5060,8000,8080,8443"

# nmap-internal patience, sized to ALWAYS finish inside the worker's
# subprocess cap. Without these, one drop-all-firewall host per batch was
# enough to push nmap past the cap; the kill then lost the whole /24.
# NOTE: deliberately NO --min-parallelism here. An experiment on a dense
# estate /24 forced 128 concurrent probes: Docker Desktop's NAT dropped the
# burst and the sweep found 4 of 159 live hosts in 8 seconds. Honesty beats
# speed - we only cap patience (rtt/retries/host-timeout), never pacing.
_DISCOVERY_BUDGET = ["--min-rtt-timeout", "100ms", "--max-rtt-timeout", "1s",
                     "--max-retries", "2", "--host-timeout", "45s"]
_PORT_BUDGET = ["--min-rtt-timeout", "100ms", "--max-rtt-timeout", "1s",
                "--max-retries", "1", "--host-timeout", "120s"]

# nmap <status reason=...> values that can only be produced by the target
# itself. Anything else (admin-prohibited, reset, echo from a middlebox...)
# is somebody answering FOR the target and is discarded.
_TRUSTED_UP_REASONS = {
    "echo-reply",
    "echo",
    "syn-ack",
    "conn-refused",
    "arp-response",  # nmap >= 7.8 spelling
    "arp-reply",     # older nmap spelling of the same thing
    "localhost-response",
    "timestamp-reply",
}

# -sC script output that amounts to "this device says what it is".
_SSL_CN_RE = re.compile(r"commonName=([^,\s/]+)")


def _run(args: list[str], timeout: int, phase: str = "scan") -> ET.Element:
    fd, xml_path = tempfile.mkstemp(suffix=".xml", prefix="ucam-")
    os.close(fd)
    try:
        try:
            proc = subprocess.run(
                ["nmap", "-oX", xml_path, *args],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise ScanTimeout(
                f"TIMEOUT ({phase}): nmap exceeded its {timeout}s budget"
            )
        try:
            root = ET.parse(xml_path).getroot()
        except (ET.ParseError, FileNotFoundError):
            root = None
        stderr = (proc.stderr or "").lower()
        if root is None:
            raise NmapError(f"nmap {' '.join(args)} produced no output: {proc.stderr[:500]}")
        if any(h in stderr for h in _RAW_SOCKET_HINTS):
            raise NmapError(f"RAW_SOCKETS: {proc.stderr[:500]}")
        if proc.returncode != 0 and root.find("runstats") is None:
            raise NmapError(f"nmap failed ({proc.returncode}): {proc.stderr[:500]}")
        return root
    finally:
        try:
            os.remove(xml_path)
        except OSError:
            pass


def _sweep_stats(root: ET.Element) -> dict:
    """runstats + trust-filter accounting, for the per-subnet detail view."""
    stats: dict = {}
    fin = root.find("runstats/finished")
    if fin is not None:
        try:
            stats["nmap_elapsed_s"] = round(float(fin.get("elapsed")), 1)
        except (TypeError, ValueError):
            pass
    hosts = root.findall("host")
    stats["hosts_reported_up"] = sum(
        1 for h in hosts if h.find("status") is not None and h.find("status").get("state") == "up"
    )
    dropped: dict[str, int] = {}
    for h in hosts:
        st = h.find("status")
        if st is None or st.get("state") != "up":
            continue
        reason = (st.get("reason") or "").lower()
        if reason and reason not in _TRUSTED_UP_REASONS:
            dropped[reason] = dropped.get(reason, 0) + 1
    if dropped:
        stats["dropped_by_trust_filter"] = dropped
    return stats


def _hosts_from_root(
    root: ET.Element, os_min_accuracy: int = 0, trusted_only: bool = False
) -> list[dict]:
    """Flatten nmap XML into host dicts.

    trusted_only=True drops hosts nmap marked up for a reason that a
    middlebox (firewall/router) could have produced on the target's behalf.
    """
    hosts: list[dict] = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        reason = (status.get("reason") or "").lower()
        if trusted_only and reason and reason not in _TRUSTED_UP_REASONS:
            continue
        ip = mac = hostname = os_guess = None
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr")
            elif addr.get("addrtype") == "mac":
                mac = addr.get("addr")
        hn = host.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.get("name")
        # Only keep OS guesses nmap is reasonably confident about
        best_acc = -1
        for osm in host.findall("os/osmatch"):
            try:
                acc = int(osm.get("accuracy", "0"))
            except ValueError:
                acc = 0
            if acc > best_acc:
                best_acc, os_guess = acc, osm.get("name")
        if best_acc >= 0 and os_guess is not None:
            if best_acc >= os_min_accuracy:
                # the percentage ALWAYS travels with the guess: an inventory
                # must never present a fingerprint as a fact
                os_guess = f"{os_guess} ({best_acc}%)"
            else:
                os_guess = None
        ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            svc = port.find("service")
            # self-reported identity from -sC script output: the HTTP page
            # title first (what the device shows its operators), else the
            # SSL certificate's commonName (what it claims over TLS)
            banner = None
            for scr in port.findall("script"):
                out = (scr.get("output") or "").strip()
                if not out:
                    continue
                sid = scr.get("id") or ""
                if sid == "http-title" and "non-compliant" not in out:
                    banner = out[:200]
                    break
                if sid == "ssl-cert" and banner is None:
                    m = _SSL_CN_RE.search(out)
                    if m:
                        banner = ("CN=" + m.group(1))[:200]
            ports.append(
                {
                    "port": int(port.get("portid")),
                    "protocol": port.get("protocol", "tcp"),
                    "state": state.get("state") if state is not None else None,
                    "service": svc.get("name") if svc is not None else None,
                    "product": svc.get("product") if svc is not None else None,
                    "version": svc.get("version") if svc is not None else None,
                    "banner": banner,
                }
            )
        if ip:
            hosts.append(
                {"ip": ip, "mac": mac, "hostname": hostname, "os_guess": os_guess, "ports": ports}
            )
    return hosts


def discover(subnet: str, timing: str, timeout: int) -> tuple[list[dict], bool, dict]:
    """Phase 1: find live hosts in a subnet.

    Returns (hosts, reliable, stats). reliable=False means the SYN/ICMP ping
    sweep was unavailable (no raw sockets) and a coarse TCP-connect fallback
    was used, so absence of a host does not prove it is gone.
    """
    started = time.monotonic()
    try:
        # -PR keeps ARP ping for directly connected subnets (nmap's most
        # reliable LAN detector); -PE/-PS cover everything behind a router,
        # where ARP cannot reach and middleboxes spoof the default probes.
        root = _run(
            ["-sn", "-n", "-PR", "-PE", f"-PS{_DISCOVERY_PORTS}", "-T" + timing,
             *_DISCOVERY_BUDGET, subnet],
            timeout,
            "host discovery",
        )
        stats = _sweep_stats(root)
        stats["mode"] = "raw (ARP+SYN+ICMP)"
        stats["sweep_s"] = round(time.monotonic() - started, 1)
        return _hosts_from_root(root, trusted_only=True), True, stats
    except NmapError as e:
        if not str(e).startswith("RAW_SOCKETS") or isinstance(e, ScanTimeout):
            raise
        # Docker Desktop / unprivileged fallback: a full TCP connect probe of
        # ten ports. Only real OPEN ports count as proof of life; connect
        # scans get no up-reason attribute, so no middlebox RST can qualify.
        root = _run(
            ["-Pn", "-n", "-sT", "-T" + timing, "--top-ports", "10", *_DISCOVERY_BUDGET, subnet],
            timeout,
            "host discovery (connect fallback)",
        )
        hosts = [h for h in _hosts_from_root(root) if any(p["state"] == "open" for p in h["ports"])]
        stats = _sweep_stats(root)
        stats["mode"] = "tcp-connect fallback (no raw sockets)"
        stats["hosts_reported_up"] = len(hosts)
        stats["sweep_s"] = round(time.monotonic() - started, 1)
        return hosts, False, stats


def _batch_resilient(batch, runner, batch_size: int, skipped: list[str]):
    """Run `runner(hosts)` over a host list in batches; on a batch timeout,
    retry recursively with halved batches. A single host that still times
    out is recorded as skipped instead of failing everything."""
    results: list[dict] = []
    for i in range(0, len(batch), batch_size):
        chunk = batch[i : i + batch_size]
        results.extend(_split_retry(chunk, runner, skipped))
    return results


def _split_retry(chunk, runner, skipped: list[str]) -> list[dict]:
    try:
        return runner(chunk)
    except ScanTimeout:
        if len(chunk) == 1:
            skipped.append(chunk[0])
            return []
        mid = len(chunk) // 2
        return _split_retry(chunk[:mid], runner, skipped) + _split_retry(chunk[mid:], runner, skipped)


def version_detect(
    ips: list[str],
    timing: str,
    ports_spec: str,
    batch_size: int,
    timeout: int,
    os_detect: bool = False,
    raw_ok: bool = True,
    os_min_accuracy: int = 0,
    on_progress=None,
) -> tuple[list[dict], dict]:
    """Phase 2: port scan the discovered hosts, then version-detect the open ones.

    Fast pass (per batch): top-ports scan without -sV (plus -O --osscan-limit
    fingerprinting when raw sockets are available - nmap refuses -O on connect
    scans; --osscan-limit makes nmap attempt OS only where at least one open
    AND one closed port give the probes a real signature, which is nmap's own
    documented countermeasure against partial-probe garbage like routers
    matching "Windows Server"). Slow pass: -sV -sC limited to the exact ports
    that answered - the scripts harvest the device's self-reported identity
    (http-title, ssl-cert CN), which beats any fingerprint for network gear.
    This is the nmap-recommended order, and the reason filtered subnets no
    longer take hours.

    ports_spec: "top-<N>" for ranked ports or an explicit nmap range ("1-65535").
    Every nmap call runs under the _PORT_BUDGET patience caps and the
    halve-on-timeout retry, so one drop-all firewall address cannot sink the
    /24 any more.

    Returns (hosts with merged open ports, stats).
    """
    started = time.monotonic()
    stats: dict = {"ports": ports_spec, "raw_mode": raw_ok}
    port_args = ["--top-ports", ports_spec.split("-", 1)[1]] if ports_spec.startswith("top-") else ["-p", ports_spec]
    scan_args = [] if raw_ok else ["-sT"]
    os_args = ["-O", "--osscan-limit"] if os_detect and raw_ok else []
    skipped: list[str] = []
    results: list[dict] = []
    version_batches = 0
    ported = 0  # hosts whose port scan has finished (progress signal)

    for i in range(0, len(ips), batch_size):
        batch = ips[i : i + batch_size]

        def fast(hosts: list[str], _pa=port_args, _sa=scan_args, _oa=os_args) -> list[dict]:
            root = _run(
                ["-Pn", "-n", "-T" + timing, *_pa, *_sa, *_oa, *_PORT_BUDGET, *hosts],
                timeout,
                "port scan",
            )
            return _hosts_from_root(root, os_min_accuracy)

        results.extend(batch_results := _batch_resilient(batch, fast, len(batch), skipped))
        ported += len(batch)
        if on_progress:
            on_progress(ported, len(ips))

        # -sV only where it can pay off: hosts with at least one open port.
        # Hosts sharing an open-port set share one version scan. The probe
        # list is capped at 24 ports per group: -sV is probe-heavy and the
        # first ports carry nearly all the identity signal.
        by_ports: dict[tuple, list[dict]] = {}
        for h in batch_results:
            open_ports = tuple(sorted({p["port"] for p in h["ports"] if p["state"] == "open"}))
            if open_ports:
                by_ports.setdefault(open_ports, []).append(h)
        for open_ports, group in by_ports.items():
            probe = ",".join(str(p) for p in open_ports[:24])
            for j in range(0, len(group), batch_size):
                chunk = group[j : j + batch_size]
                by_ip = {h["ip"]: h for h in chunk}

                def deep(hosts: list[str], _probe=probe, _by_ip=by_ip) -> list[dict]:
                    nonlocal version_batches
                    version_batches += 1
                    vroot = _run(
                        ["-Pn", "-n", "-sV", "-sC", "-T" + timing, "-p", _probe,
                         *_PORT_BUDGET, *hosts],
                        timeout,
                        "version detection",
                    )
                    out = []
                    for vh in _hosts_from_root(vroot):
                        target = _by_ip.get(vh["ip"])
                        if target is None:
                            continue
                        vsvc = {(p["port"], p["protocol"]): p for p in vh["ports"]}
                        for p in target["ports"]:
                            src = vsvc.get((p["port"], p["protocol"]))
                            if src:
                                for key in ("service", "product", "version", "banner"):
                                    if src.get(key):
                                        p[key] = src[key]
                        if vh.get("mac") and not target.get("mac"):
                            target["mac"] = vh["mac"]
                        out.append(target)
                    return out

                _batch_resilient([h["ip"] for h in chunk], deep, len(chunk), skipped)

    stats["version_batches"] = version_batches
    if skipped:
        stats["skipped_hosts"] = sorted(set(skipped))
    stats["phase2_s"] = round(time.monotonic() - started, 1)
    return results, stats

"""Thin Nmap wrapper: run scans, return parsed hosts.

Two phases per /24, following the Nmap Reference Guide's host-discovery
recommendations for scanning ACROSS routers/firewalls:

  1. Host discovery with EXPLICIT probes only: ICMP echo (-PE) plus TCP SYN
     ping (-PS) to common host/camera ports. The default probe set is
     deliberately not used: it also sends ICMP timestamp/address-mask and
     TCP ACK probes, and stateful firewalls and routers love to answer
     THOSE on behalf of an entirely silent subnet (see nmap book, ACK-scan
     chapter, and nmap/nmap#595 on spoofed RSTs). That is why an empty
     /24 used to come back "alive". As a second line of defence a host is
     only trusted when nmap's own up-reason is physically attributable to
     the target itself: echo-reply, syn-ack, conn-refused (a real RST
     from a closed port), arp-response, timestamp-reply. Reasons like
     admin-prohibited / reset come from middleboxes, not from the host.
  2. Fast port scan of the discovered hosts (no -sV), then -sV -sC version and
     identity detection aimed ONLY at the ports that actually answered. Version
     probing a filtered /24 with top-100 is what made jobs run for hours.
"""

import os
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET


class NmapError(RuntimeError):
    pass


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


def _run(args: list[str], timeout: int) -> ET.Element:
    fd, xml_path = tempfile.mkstemp(suffix=".xml", prefix="ucam-")
    os.close(fd)
    try:
        proc = subprocess.run(
            ["nmap", "-oX", xml_path, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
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


def discover(subnet: str, timing: str, timeout: int) -> tuple[list[dict], bool]:
    """Phase 1: find live hosts in a subnet.

    Returns (hosts, reliable). reliable=False means the SYN/ICMP ping sweep
    was unavailable (no raw sockets) and a coarse TCP-connect fallback was
    used, so absence of a host does not prove it is gone.
    """
    try:
        # -PR keeps ARP ping for directly connected subnets (nmap's most
        # reliable LAN detector); -PE/-PS cover everything behind a router,
        # where ARP cannot reach and middleboxes spoof the default probes.
        root = _run(
            ["-sn", "-n", "-PR", "-PE", f"-PS{_DISCOVERY_PORTS}", "-T" + timing, subnet],
            timeout,
        )
        return _hosts_from_root(root, trusted_only=True), True
    except NmapError as e:
        if not str(e).startswith("RAW_SOCKETS"):
            raise
        # Docker Desktop / unprivileged fallback: a full TCP connect probe of
        # ten ports. Only real OPEN ports count as proof of life; connect
        # scans get no up-reason attribute, so no middlebox RST can qualify.
        root = _run(
            ["-Pn", "-n", "-sT", "-T" + timing, "--top-ports", "10", subnet],
            timeout,
        )
        return [h for h in _hosts_from_root(root) if any(p["state"] == "open" for p in h["ports"])], False


def version_detect(
    ips: list[str],
    timing: str,
    ports_spec: str,
    batch_size: int,
    timeout: int,
    os_detect: bool = False,
    raw_ok: bool = True,
    os_min_accuracy: int = 0,
) -> list[dict]:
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

    Returns one dict per host with open ports merged in.
    """
    results: list[dict] = []
    port_args = ["--top-ports", ports_spec.split("-", 1)[1]] if ports_spec.startswith("top-") else ["-p", ports_spec]
    scan_args = [] if raw_ok else ["-sT"]
    os_args = ["-O", "--osscan-limit"] if os_detect and raw_ok else []
    for i in range(0, len(ips), batch_size):
        batch = ips[i : i + batch_size]
        root = _run(["-Pn", "-T" + timing, *port_args, *scan_args, *os_args, *batch], timeout)
        hosts = _hosts_from_root(root, os_min_accuracy)
        results.extend(hosts)

        # -sV only where it can pay off: hosts with at least one open port.
        # Hosts sharing an open-port set share one version scan.
        by_ports: dict[tuple, list[dict]] = {}
        for h in hosts:
            open_ports = tuple(sorted({p["port"] for p in h["ports"] if p["state"] == "open"}))
            if open_ports:
                by_ports.setdefault(open_ports, []).append(h)
        for open_ports, group in by_ports.items():
            probe = ",".join(str(p) for p in open_ports[:64])
            for j in range(0, len(group), batch_size):
                chunk = group[j : j + batch_size]
                vroot = _run(
                    ["-Pn", "-n", "-sV", "-sC", "-T" + timing, "-p", probe, *[h["ip"] for h in chunk]],
                    timeout,
                )
                for vh in _hosts_from_root(vroot):
                    target = next((h for h in chunk if h["ip"] == vh["ip"]), None)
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
    return results

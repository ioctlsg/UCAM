"""Thin Nmap wrapper: run scans, return parsed hosts.

Two phases per /24:
  1. Host discovery (ping sweep, `-sn`). If raw sockets are unavailable
     (e.g. Docker Desktop for Windows), falls back to a TCP-connect
     discovery scan.
  2. Version detection (`-sV`) against the live hosts found in phase 1.
"""

import os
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


def _hosts_from_root(root: ET.Element, os_min_accuracy: int = 0) -> list[dict]:
    """Flatten nmap XML into host dicts."""
    hosts: list[dict] = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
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
                os_guess = f"{os_guess} ({best_acc}%)" if best_acc < 100 else os_guess
            else:
                os_guess = None
        ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            svc = port.find("service")
            ports.append(
                {
                    "port": int(port.get("portid")),
                    "protocol": port.get("protocol", "tcp"),
                    "state": state.get("state") if state is not None else None,
                    "service": svc.get("name") if svc is not None else None,
                    "product": svc.get("product") if svc is not None else None,
                    "version": svc.get("version") if svc is not None else None,
                }
            )
        if ip:
            hosts.append(
                {"ip": ip, "mac": mac, "hostname": hostname, "os_guess": os_guess, "ports": ports}
            )
    return hosts


def discover(subnet: str, timing: str, timeout: int) -> tuple[list[dict], bool]:
    """Phase 1: find live hosts in a /24.

    Returns (hosts, reliable). reliable=False means the ICMP/ARP ping sweep
    was unavailable and a coarse TCP-connect fallback was used, so absence of
    a host does not prove it is gone.
    """
    try:
        root = _run(["-sn", "-T" + timing, subnet], timeout)
        return _hosts_from_root(root), True
    except NmapError as e:
        if not str(e).startswith("RAW_SOCKETS"):
            raise
        # Docker Desktop / unprivileged fallback: TCP connect to common ports
        root = _run(
            ["-Pn", "-sT", "-T" + timing, "--top-ports", "10", subnet],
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
    """Phase 2: service/version detection against live hosts, in batches.

    os_detect=True adds `-O` (TCP/IP-stack fingerprinting) to the same pass.
    Nmap refuses `-O` on connect scans, so OS detection only engages when
    raw_ok=True — i.e. the ping sweep proved raw sockets work, and we let
    Nmap use its default SYN scan instead of forcing -sT.
    """
    results: list[dict] = []
    port_args = ["--top-ports", ports_spec.split("-", 1)[1]] if ports_spec.startswith("top-") else ["-p", ports_spec]
    scan_args = [] if raw_ok else ["-sT"]
    os_args = ["-O"] if os_detect and raw_ok else []
    for i in range(0, len(ips), batch_size):
        batch = ips[i : i + batch_size]
        root = _run(["-Pn", "-sV", "-T" + timing, *port_args, *scan_args, *os_args, *batch], timeout)
        results.extend(_hosts_from_root(root, os_min_accuracy))
    return results

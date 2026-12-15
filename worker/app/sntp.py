"""Minimal SNTP (RFC 4330) client — the NTP readiness proof.

A port being open proves nothing; we ask the server to tell us the time and
check the answer is a real, sane NTP response. That reply is what unlocks a
subnet's Apply gate: the operator sees stratum / reference / clock offset
before UCAM ever writes the server into a camera.
"""

import socket
import struct
import time

# NTP timestamps are seconds since 1900; Unix epoch is 1970.
NTP_EPOCH_OFFSET = 2208988800

QUERY_TIMEOUT_SECONDS = 5


class NtpTestError(Exception):
    """The server did not give a usable NTP answer (gate stays locked)."""


def _to_unix(seconds: int, fraction: int) -> float:
    return seconds - NTP_EPOCH_OFFSET + fraction / 2**32


def _from_unix(ts: float) -> tuple[int, int]:
    secs = int(ts)
    frac = int((ts - secs) * 2**32)
    return secs + NTP_EPOCH_OFFSET, frac


def _fmt_ref_id(ref: bytes, stratum: int) -> str:
    if stratum == 1:
        return ref.decode("ascii", errors="replace")  # e.g. "GPS\0", "PPS "
    if ref == b"\x00\x00\x00\x00":
        return "unspec"
    return ".".join(str(b) for b in ref)


def query(host: str, port: int = 123, timeout: float = QUERY_TIMEOUT_SECONDS) -> dict:
    """One SNTP client query. Returns evidence dict or raises NtpTestError."""
    packet = bytearray(48)
    packet[0] = 0b00100011  # LI=0, Version=3, Mode=3 (client)
    t1 = time.time()
    struct.pack_into("!II", packet, 40, *_from_unix(t1))
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(bytes(packet), (host, port))
            data, _ = sock.recvfrom(1024)
    except socket.timeout:
        raise NtpTestError(f"no NTP reply from {host}:{port} within {timeout:.0f}s (firewalled or not serving NTP)")
    except OSError as exc:
        raise NtpTestError(f"{host}:{port}: {exc}")
    t4 = time.time()

    if len(data) < 48:
        raise NtpTestError(f"short reply ({len(data)} bytes) — not an NTP response")
    flags = data[0]
    li, version, mode = flags >> 6, (flags >> 3) & 7, flags & 7
    if li == 3:
        raise NtpTestError("server reports clock not synchronized (LI=3)")
    if mode not in (4, 5):
        raise NtpTestError(f"reply mode {mode} is not server/broadcast — not an NTP answer")
    stratum = data[1]
    if stratum == 0:
        raise NtpTestError("stratum 0 (kiss-o'-death) — server refuses to serve")
    if stratum > 15:
        raise NtpTestError(f"invalid stratum {stratum}")

    ref_ts = _to_unix(*struct.unpack_from("!II", data, 16))
    recv_ts = _to_unix(*struct.unpack_from("!II", data, 32))
    tx_ts = _to_unix(*struct.unpack_from("!II", data, 40))
    if tx_ts <= 0 or recv_ts <= 0:
        raise NtpTestError("server timestamps are zero — not a synchronized server")
    root_delay_ms = struct.unpack_from("!i", data, 4)[0] * 1000 / 2**16  # 16.16 fixed-point seconds
    precision_exp = struct.unpack_from("!b", data, 3)[0]

    # SNTP clock offset: ((T2 - T1) + (T3 - T4)) / 2
    offset_ms = ((recv_ts - t1) + (tx_ts - t4)) / 2 * 1000
    return {
        "stratum": stratum,
        "version": version,
        "ref_id": _fmt_ref_id(data[12:16], stratum),
        "root_delay_ms": round(root_delay_ms, 1),
        "precision_s": 2.0 ** precision_exp,
        "server_time": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(tx_ts)),
        "reference_time": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ref_ts)),
        "offset_ms": round(offset_ms, 1),
        "round_trip_ms": round((t4 - t1) * 1000, 1),
    }

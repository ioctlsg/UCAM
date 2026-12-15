"""Mock NTP server for UCAM E2E: a real UDP/123 SNTP responder.

  MOCK_NTP_SILENT=1  accept queries and never answer (firewalled-server path:
                     the readiness test MUST fail against this)
  MOCK_NTP_STRATUM   stratum to advertise (default 2)

Standard library only — runs as `python mock_ntp.py` on the api image.
"""

import os
import socket
import struct
import sys
import time

SILENT = os.environ.get("MOCK_NTP_SILENT", "0") == "1"
STRATUM = int(os.environ.get("MOCK_NTP_STRATUM", "2"))
PORT = int(os.environ.get("MOCK_NTP_PORT", "123"))
NTP_EPOCH_OFFSET = 2208988800


def unix_to_ntp(ts: float) -> bytes:
    secs = int(ts)
    frac = int((ts - secs) * 2**32)
    return struct.pack("!II", secs + NTP_EPOCH_OFFSET, frac)


def main() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", PORT))
    print(f"mock-ntp listening on udp/{PORT} (silent={SILENT}, stratum={STRATUM})", flush=True)
    while True:
        data, addr = sock.recvfrom(1024)
        if SILENT or len(data) < 48:
            print(f"{'dropping' if SILENT else 'ignoring'} query from {addr}", flush=True)
            continue
        now = time.time()
        reply = bytearray(48)
        reply[0] = 0b00100100                          # LI=0, Version=4, Mode=4 (server)
        reply[1] = STRATUM
        reply[2] = 4                                   # poll interval (16 s)
        reply[3] = 0xEC                                # precision ~1 us
        struct.pack_into("!i", reply, 4, 156)          # root delay ~2.4 ms
        struct.pack_into("!i", reply, 8, 1525)         # root dispersion ~23 ms
        reply[12:16] = bytes([10, 0, 40, 1])           # upstream reference id
        reply[16:24] = unix_to_ntp(now)                # reference timestamp
        reply[24:32] = data[40:48]                     # originate = the client's transmit ts
        reply[32:40] = unix_to_ntp(now + 0.001)        # receive timestamp
        reply[40:48] = unix_to_ntp(now + 0.002)        # transmit timestamp
        sock.sendto(bytes(reply), addr)
        print(f"answered {addr} stratum={STRATUM}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)

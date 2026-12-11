"""Minimal UDP DNS A-record lookup, used to resolve hostnames in route.include
through the VPN's own DNS servers (the router's resolver cannot see them)."""
import random
import socket
import struct

from .util import log


def _query(name, qid):
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.rstrip(".").split("."):
        b = label.encode("ascii")
        q += bytes([len(b)]) + b
    return q + b"\x00" + struct.pack(">HH", 1, 1)


def _skip_name(buf, i):
    while True:
        if i >= len(buf):
            raise ValueError("truncated")
        n = buf[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:
            return i + 2
        i += 1 + n


def parse_answers(buf, qid):
    if len(buf) < 12:
        return []
    rid, flags, qd, an = struct.unpack(">HHHH", buf[:8])
    if rid != qid or flags & 0x000F:
        return []
    i = 12
    for _ in range(qd):
        i = _skip_name(buf, i) + 4
    out = []
    for _ in range(an):
        i = _skip_name(buf, i)
        if i + 10 > len(buf):
            break
        typ, _cls, _ttl, rdlen = struct.unpack(">HHIH", buf[i:i + 10])
        i += 10
        if typ == 1 and rdlen == 4:
            out.append(socket.inet_ntoa(buf[i:i + 4]))
        i += rdlen
    return out


def resolve_a(name, servers, timeout=3.0, port=53):
    qid = random.randrange(1, 65535)
    pkt = _query(name, qid)
    for srv in servers:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(pkt, (srv, port))
            data, _ = s.recvfrom(4096)
            ans = parse_answers(data, qid)
            if ans:
                return ans
        except (OSError, ValueError, struct.error) as e:
            log("dns %s via %s: %s", name, srv, e)
        finally:
            s.close()
    return []

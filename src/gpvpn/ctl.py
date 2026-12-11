"""Tiny JSON-lines client for the supervisor's unix socket (RUN/ctl.sock)."""
import json
import socket

from . import paths, util
from .util import GpvpnError

SOCK = paths.CTL_SOCK


def request(obj, timeout=10):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(SOCK)
        s.sendall((json.dumps(obj) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            d = s.recv(65536)
            if not d:
                break
            buf += d
    except (OSError, socket.timeout) as e:
        raise GpvpnError("supervisor not reachable: %s" % e) from e
    finally:
        s.close()
    try:
        r = json.loads(buf.decode())
    except ValueError as e:
        raise GpvpnError("bad reply from supervisor") from e
    if not r.get("ok"):
        raise GpvpnError(r.get("error", "request failed"))
    return r


def alive():
    pid = util.read_pid(paths.SESSION_PID)
    if not util.pid_alive(pid):
        return False
    try:
        request({"cmd": "ping"}, timeout=3)
        return True
    except GpvpnError:
        return False

"""Runtime state shared by the supervisor, the CLI and the web page.

state.json (RUN, tmpfs)      authoritative, written by the supervisor only
status.json (WWW, tmpfs)     state + config + versions, what the page polls
"""
import os
import time

from . import config, paths, util, versions

STATES = ("idle", "starting", "prelogin", "need_auth", "connecting", "connected",
          "reconnecting", "disconnecting", "error")
# settings cannot be saved while a tunnel is being built / up (they only apply on the next connect anyway)
LOCKED = ("connecting", "connected", "reconnecting")
ACTIVE = ("starting", "prelogin", "need_auth", "connecting", "connected",
          "reconnecting", "disconnecting")


def _blank():
    return {"state": "idle", "since": util.now(), "message": "", "auth_kind": "", "saml_url": "", "submit_url": "",
            "saml_deadline": 0, "ip": "", "iface": "", "dns": [], "routes": [], "warnings": [],
            "gateway": "", "connected_at": 0, "attempt": 0, "pid": 0}


def read():
    """State as it really is: a dead supervisor means idle, whatever the file says."""
    st = util.read_json(paths.STATE) or _blank()
    pid = util.read_pid(paths.SESSION_PID)
    if st.get("state") not in ("idle", "error") and not util.pid_alive(pid):
        st = _blank()
        st["message"] = "supervisor not running"
    st["supervisor_pid"] = pid if util.pid_alive(pid) else 0
    return st


def write(st):
    util.write_json(paths.STATE, st)


def counters(iface):
    out = {}
    for k in ("rx_bytes", "tx_bytes"):
        try:
            with open("/sys/class/net/%s/statistics/%s" % (iface, k)) as f:
                out[k] = int(f.read())
        except (OSError, ValueError):
            out[k] = 0
    return out


def snapshot():
    st = read()
    if st.get("state") == "connected" and st.get("iface"):
        st.update(counters(st["iface"]))
        st["uptime"] = max(0, util.now() - st.get("connected_at", util.now()))
    return st


def publish(extra=None):
    """Write status.json for the web page. Cheap; safe to call often."""
    doc = {"ts": time.time(), "status": snapshot(), "config": config.public_view(config.load())}
    try:
        doc["versions"] = {"installed": versions.list_installed(),
                           "check": util.read_json(os.path.join(paths.CACHE, "check.json"))}
    except Exception as e:      # never let a listing problem hide the connection status
        doc["versions"] = {"installed": [], "error": str(e)}
    try:
        with open(paths.LOG) as f:
            doc["log"] = "".join(f.readlines()[-30:])
    except OSError:
        doc["log"] = ""
    res = util.read_json(os.path.join(paths.RUN, "result.json"))
    if res and util.now() - res.get("ts", 0) < 900:
        doc["last_result"] = res
    if extra:
        doc.update(extra)
    try:
        util.ensure_dir(paths.WWW)
        util.write_json(paths.STATUS_JSON, doc)
    except OSError as e:
        util.log("cannot write %s: %s", paths.STATUS_JSON, e)
    return doc

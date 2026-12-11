"""High-level operations shared by the CLI and the web-page event handler."""
import contextlib
import json
import os
import time

from . import config, ctl, dnsmasq, notify, paths, script, state, util, versions
from .util import GpvpnError, log


def connect(wait=0, unattended=False):
    """Start the supervisor unless one is running. Returns the state snapshot.
    unattended: started by the boot hook (nobody is waiting at a screen: a sign-in prompt is news)."""
    cfg = config.load()
    if not cfg["portal"]:
        raise GpvpnError("no portal configured: gpvpn config set portal vpn.example.com")
    versions.binary("gpclient")
    if not ctl.alive():
        from . import session
        cleanup()                                # leftovers of a supervisor that died
        session.start_detached(unattended)
        for _ in range(50):                      # ~5 s for the control socket to appear
            if ctl.alive():
                break
            time.sleep(0.1)
        else:
            raise GpvpnError("supervisor did not start; see: gpvpn log")
    deadline = time.time() + wait
    while time.time() < deadline:
        st = state.snapshot()
        if st["state"] in ("need_auth", "connected", "error", "idle") and st["state"] != "starting":
            break
        time.sleep(0.5)
    return state.snapshot()


def disconnect(wait=20):
    if ctl.alive():
        ctl.request({"cmd": "disconnect"})
        end = time.time() + wait
        while time.time() < end and ctl.alive():
            time.sleep(0.3)
        if ctl.alive():
            raise GpvpnError("supervisor still running after %ds" % wait)
    else:
        cleanup()
    return state.snapshot()


def reconnect():
    if not ctl.alive():
        return connect()
    ctl.request({"cmd": "reconnect"})
    return state.snapshot()


def _kill_stale_gpclient():
    """A gpclient whose supervisor is gone keeps the tunnel up: stop it."""
    pid = util.read_pid(paths.GPCLIENT_PID)
    if pid and util.pid_alive(pid):
        try:
            with open("/proc/%d/cmdline" % pid, "rb") as f:
                mine = b"gpclient" in f.read()
        except OSError:
            mine = False
        if mine:
            log("stopping orphaned gpclient %d", pid)
            for sig in (15, 9):
                with contextlib.suppress(OSError):
                    os.kill(pid, sig)
                for _ in range(50):
                    if not util.pid_alive(pid):
                        break
                    time.sleep(0.2)
                if not util.pid_alive(pid):
                    break
    with contextlib.suppress(OSError):
        os.unlink(paths.GPCLIENT_PID)


def cleanup():
    """Undo whatever a dead supervisor/script left behind (routes, firewall, dnsmasq)."""
    if ctl.alive():
        raise GpvpnError("a session is active - disconnect first")
    _kill_stale_gpclient()
    changed = script.disconnect()
    if changed:
        dnsmasq.reload()
    with contextlib.suppress(OSError):
        os.unlink(paths.STATE)
    return changed


def saml_submit(text):
    ctl.request({"cmd": "saml_submit", "text": text})
    return state.snapshot()


def password(user, pw):
    ctl.request({"cmd": "password", "user": user, "password": pw})
    return state.snapshot()


def config_apply(new_cfg, force=False):
    """Save; returns (cfg, message for the user). Refused while connected unless forced (CLI only)."""
    st = state.snapshot()["state"]
    if st in state.LOCKED and not force:
        raise GpvpnError("settings are locked while the VPN is %s - disconnect first "
                         "(router CLI only: gpvpn config --force ...)" % st)
    if isinstance(new_cfg, dict) and isinstance(new_cfg.get("notify"), dict) and "token" not in new_cfg["notify"]:
        # the web page never sees or sends the ntfy token: keep the stored one
        new_cfg = dict(new_cfg, notify=dict(new_cfg["notify"], token=config.load()["notify"]["token"]))
    cfg = config.save(new_cfg)
    msg = "saved"
    if state.snapshot()["state"] in state.ACTIVE:
        msg = "saved - reconnect to apply routing/DNS changes"
    state.publish()
    return cfg, msg


def notify_test():
    n = config.load()["notify"]
    notify.send(n, "gpvpn test", "Test notification from the router: ntfy is set up correctly.", tags="white_check_mark")
    return "test notification sent to %s" % notify.endpoint(n)


def version_check():
    c = versions.check()
    util.write_json(os.path.join(util.ensure_dir(paths.CACHE), "check.json"), c)
    state.publish()
    return c


# ------------------------------------------------- page command transport
def result(rid, ok, msg="", busy=False, data=None):
    util.write_json(os.path.join(util.ensure_dir(paths.RUN), "result.json"),
                    {"id": rid, "ok": ok, "message": msg, "busy": busy, "ts": util.now(), "data": data})
    state.publish()


def dispatch(req):
    """Execute one command object from the web page."""
    if not isinstance(req, dict):
        req = {}
    c = req.get("cmd")
    rid = req.get("id", "")
    okmsg = "ok"
    try:
        if c == "connect":
            connect()
        elif c == "disconnect":
            disconnect()
        elif c == "reconnect":
            reconnect()
        elif c == "saml_submit":
            saml_submit(req.get("text", ""))
        elif c == "password":
            password(req.get("user", ""), req.get("password", ""))
        elif c == "config":
            okmsg = config_apply(req.get("config"))[1]
        elif c == "version_check":
            result(rid, True, "checking for updates", busy=True)
            version_check()
        elif c == "version_install":
            result(rid, True, "installing %s (this takes a minute)" % req.get("version", "latest"), busy=True)
            versions.install(req.get("version") or "latest")
        elif c == "version_use":
            versions.use(req.get("version", ""))
        elif c == "version_remove":
            versions.remove(req.get("version", ""))
        elif c == "cleanup":
            cleanup()
        elif c == "notify_test":
            okmsg = notify_test()
        elif c == "refresh":
            pass
        else:
            raise GpvpnError("unknown command %r" % c)
        result(rid, True, okmsg)
    except GpvpnError as e:
        log("command %s failed: %s", c, e)
        result(rid, False, str(e))
    except Exception as e:      # noqa
        log("command %s crashed: %r", c, e)
        result(rid, False, "internal error: %r" % e)

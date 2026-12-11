"""The supervisor: one process per VPN session (alive only while connecting/up).

  worker thread  state machine: auth -> gpclient -> (drop -> backoff -> again)
  main thread    unix-socket control server + periodic status/firewall tick

gpclient is the upstream binary; it runs openconnect in-process (as root, no
gpservice/GUI involved) and calls our vpnc-script on tunnel events, which in
turn reports back to this process over the same control socket.
"""
import contextlib
import json
import os
import queue
import random
import re
import signal
import socket
import subprocess
import sys
import threading
import time

from . import config, ctl, dnsmasq, fw, notify, paths, saml, script, state, util, versions
from .util import GpvpnError, log

AUTH_WAIT = 15 * 60          # how long we wait for a sign-in before giving up
AUTH_RE = re.compile(r"gpauth|saml|cookie|authenticat|login fail|invalid (user|cred|pass)|incorrect|"
                     r"unauthori|forbidden|\b40[13]\b|expired|credential|password", re.I)
GPCLIENT_LOG_MAX = 256 * 1024


class AuthTimeout(GpvpnError):
    """The user never completed the sign-in: end the session instead of retrying."""


def start_detached(unattended=False):
    """Spawn the supervisor as a daemon (called by `gpvpn connect`)."""
    util.ensure_dir(paths.RUN)
    out = open(paths.LOG, "a")
    subprocess.Popen([paths.PYTHON, "-m", "gpvpn", "run"], stdin=subprocess.DEVNULL, stdout=out,
                     stderr=out, start_new_session=True, close_fds=True,
                     env=dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                              GPVPN_UNATTENDED="1" if unattended else ""))


class Supervisor:
    def __init__(self):
        self.cfg = config.load()
        self.lk = threading.RLock()
        self.st = state._blank()
        self.st["pid"] = os.getpid()
        self.inbox = queue.Queue()
        self.stop = threading.Event()
        self.done = threading.Event()
        self.restart_now = threading.Event()
        self.proc = None
        self.cred = None                  # ('cookie', json line) | ('password', user, pw)
        self.last_error = ""
        self.notice = ""                  # why we are asking for a sign-in again
        self.connected_once = False
        self.unattended = bool(os.environ.get("GPVPN_UNATTENDED"))
        self.last_notify = 0
        self.gp = None                    # gpclient's own (gateway) SAML step in progress, see gp_begin

    # ---------------------------------------------------------------- state
    def set(self, **kw):
        with self.lk:
            if "state" in kw and kw["state"] != self.st["state"]:
                self.st["since"] = util.now()
            self.st.update(kw)
            state.write(self.st)
        state.publish()

    # --------------------------------------------------------------- worker
    def cache_path(self):
        c = self.cfg["cookie_cache"]
        return {"ram": paths.COOKIE_CACHE, "disk": paths.COOKIE_CACHE_DISK}.get(c)

    def drop_cache(self):
        for p in (paths.COOKIE_CACHE, paths.COOKIE_CACHE_DISK):
            with contextlib.suppress(OSError):
                os.unlink(p)

    def worker(self):
        try:
            self._worker()
        except GpvpnError as e:
            log("fatal: %s", e)
            self.set(state="error", message=str(e))
        except Exception as e:             # noqa
            log("worker crashed: %r", e)
            self.set(state="error", message="internal error: %r" % e)
        finally:
            self.cleanup()
            if self.st["state"] != "error":
                self.set(state="idle", message="", ip="", iface="", routes=[], dns=[], saml_url="",
                         auth_kind="")
            self.done.set()

    def _worker(self):
        self.set(state="starting", message="starting", attempt=0)
        versions.binary("gpclient")        # raises a helpful error when nothing is installed
        if not self.cfg["portal"]:
            raise GpvpnError("no portal configured (gpvpn config set portal vpn.example.com)")
        use_cache = bool(self.cache_path() and os.path.exists(self.cache_path()))
        fails, auth_fails, backoff = 0, 0, 5
        while not self.stop.is_set():
            self.cfg = config.load()
            cred, outcome, up = self.cred, None, 0
            if cred is None and not use_cache:
                try:
                    cred = self.acquire()
                except AuthTimeout:
                    raise
                except GpvpnError as e:            # portal unreachable etc.: retry like any failure
                    self.last_error, outcome = str(e), "failed"
                else:
                    if cred is None:
                        return
                    self.cred = cred
                    self.drop_cache()
            if outcome is None:
                t0 = util.now()
                outcome = self.run_gpclient(cred, use_cache)
                up = util.now() - t0
            self.cleanup()
            if self.stop.is_set() or outcome == "stopped":
                return
            cap = self.cfg["max_retries"]
            if up >= 60:                       # it was a working session: start counting afresh
                fails, auth_fails, backoff = 0, 0, 5
            if outcome == "restart":
                use_cache = bool(self.cache_path() and os.path.exists(self.cache_path()))
                if use_cache:
                    self.cred = None
                backoff = 5
                continue
            if outcome == "auth":
                log("credentials rejected: %s", self.last_error)
                auth_fails += 1
                if cap and auth_fails >= cap:
                    raise GpvpnError("giving up after %d rejected sign-ins: %s" % (auth_fails, self.last_error))
                self.cred, use_cache = None, False
                self.drop_cache()
                self.notice = "sign-in needed again: " + self.last_error[:160]
                wait = self.jitter(backoff)
                self.set(state="reconnecting", message="sign-in rejected (attempt %d%s); asking again in %ds - %s"
                         % (auth_fails, "/%d" % cap if cap else "", wait, self.last_error[:100]),
                         ip="", routes=[], dns=[])
                if self.stop.wait(wait):
                    return
                backoff = min(backoff * 2, 120)
                continue
            # dropped / failed
            fails += 1
            if cap and fails >= cap:
                raise GpvpnError("giving up after %d failed attempts: %s" % (fails, self.last_error))
            if not self.cfg["reconnect"]:
                raise GpvpnError("connection ended: %s" % (self.last_error or "gpclient exited"))
            use_cache = bool(self.cache_path() and os.path.exists(self.cache_path()))
            if use_cache:
                self.cred = None              # the cache holds a fresher cookie than our first sign-in
            wait = self.jitter(backoff)
            self.set(state="reconnecting", message="attempt %d%s failed; retrying in %ds - %s"
                     % (fails, "/%d" % cap if cap else "", wait, self.last_error[:100]),
                     ip="", routes=[], dns=[])
            if self.stop.wait(wait):
                return
            backoff = min(backoff * 2, 120)

    def notify_auth(self, what, url, deadline):
        """Tell the admin (ntfy) that a sign-in is waiting - for a *re*-authentication by default."""
        n = self.cfg["notify"]
        if not n["enabled"]:
            return
        reauth = self.connected_once or bool(self.notice) or self.unattended
        if n["events"] == "reauth" and not reauth:
            return                                    # the user just pressed Connect: they are already looking
        if util.now() - self.last_notify < 60:
            return
        self.last_notify = util.now()
        mins = max(1, int((deadline - util.now()) / 60))
        body = "%s: %s needed for %s." % (self.cfg["portal"], what, "re-authentication" if reauth else "the login")
        if self.notice:
            body += " (%s)" % self.notice[:160]
        link = url if n["include_link"] and url else ""
        if link:
            body += "\nOpen the link from your LAN (valid ~%d min), sign in, then paste the result on the router page." % mins
        else:
            body += "\nOpen the router page (VPN > GlobalProtect) to sign in (~%d min left)." % mins
        notify.send_async(n, "GlobalProtect sign-in needed", body, click=link)

    @staticmethod
    def jitter(base):
        """Backoff delay: base +-20 %, so retries from several routers/restarts do not line up."""
        return max(1, int(round(base * random.uniform(0.8, 1.2))))

    # ----------------------------------------------------------- credentials
    def acquire(self):
        """Get a cookie line (SAML) or username+password; None if cancelled/timed out."""
        cfg = self.cfg
        self.set(state="prelogin", message="asking %s how to sign in" % cfg["portal"])
        try:
            info = saml.prelogin(cfg["portal"], cfg["os"], gateway=cfg["connect_as"] == "gateway",
                                 ignore_tls=cfg["ignore_tls_errors"], legacy_tls=cfg["legacy_tls"],
                                 embedded=cfg["saml_browser"] == "embedded")
            if info.get("legacy_tls") and not cfg["legacy_tls"]:
                # remembered so later prelogins skip the failing strict attempt; reload first so a
                # config save made meanwhile (page/CLI) is not overwritten by our older snapshot
                log("enabling legacy_tls for %s", cfg["portal"])
                with contextlib.suppress(GpvpnError, OSError):
                    config.save(dict(config.load(), legacy_tls=True))
                self.cfg = config.load()
        except GpvpnError:
            self.last_error = "prelogin failed"
            raise
        deadline = util.now() + AUTH_WAIT
        server = None
        try:
            try:
                server = saml.AuthServer(saml.lan_ip(), info, self.on_direct_submit)
            except (GpvpnError, OSError) as e:             # the CLI path still works without it
                log("no LAN sign-in listener: %s", e)
            pre = self.notice + " - " if self.notice else ""
            self.notify_auth("SAML sign-in" if info["kind"] == "saml" else "password",
                             server.url if server and info["kind"] == "saml" else "", deadline)
            if info["kind"] == "saml":
                self.set(state="need_auth", auth_kind="saml", saml_url=server.url if server else "",
                         submit_url=server.submit_url if server else "", saml_deadline=deadline,
                         message=pre + ("open the link, sign in, then paste the result" if server else
                                        "sign-in link unavailable (no LAN listener)"))
            else:
                self.set(state="need_auth", auth_kind="password", saml_url="",
                         submit_url=server.submit_url if server else "", saml_deadline=deadline,
                         message=pre + (info.get("message") or "enter your credentials"))
            while not self.stop.is_set():
                try:
                    item = self.inbox.get(timeout=1)
                except queue.Empty:
                    if util.now() > deadline:
                        raise AuthTimeout("sign-in timed out")
                    continue
                if item is None:
                    return None
                if item[0] == "cookie" and info["kind"] == "saml":
                    return item
                if item[0] == "password" and info["kind"] == "password":
                    return item
            return None
        finally:
            if server:
                server.close()
            self.set(saml_url="", submit_url="", auth_kind="", saml_deadline=0)

    # --------------------------------------------------------------- gpclient
    def build_cmd(self, cred, use_cache):
        cfg = self.cfg
        cmd = [versions.binary("gpclient"), "--log-format", "json"]
        if cfg["ignore_tls_errors"]:
            cmd.append("--ignore-tls-errors")
        cmd += ["--lock-file", os.path.join(paths.RUN, "gpclient.lock"), "connect", cfg["portal"]]
        if cfg["connect_as"] == "gateway":
            cmd.append("--as-gateway")
        elif cfg["gateway"]:
            cmd += ["-g", cfg["gateway"]]
        else:
            cmd.append("--auto-gateway")
        cmd += ["-s", paths.VPNC_SCRIPT, "-i", cfg["tun"], "--disable-ipv6",
                "--reconnect-timeout", str(cfg["reconnect_timeout"]), "--os", cfg["os"]]
        if cfg["client_version"]:
            cmd += ["--client-version", cfg["client_version"]]
        if cfg["no_dtls"]:
            cmd.append("--no-dtls")
        if cfg["mtu"]:
            cmd += ["--mtu", str(cfg["mtu"])]
        cp = self.cache_path()
        if cp:
            cmd.append("--cookie-cache=" + cp)
        if cred and cred[0] == "cookie":
            cmd.append("--cookie-on-stdin")
        elif cred and cred[0] == "password":
            cmd += ["-u", cred[1], "--passwd-on-stdin"]
        if cfg["hip"]:
            cmd.append("--hip")                # last: its value is optional
        return cmd

    def run_gpclient(self, cred, use_cache):
        cfg = self.cfg
        cmd = self.build_cmd(cred, use_cache)
        if self.stop.is_set():
            return "stopped"
        log("starting gpclient (%s)", "cookie cache" if use_cache and not cred else (cred[0] if cred else "?"))
        self.set(state="connecting", message="connecting", attempt=self.st.get("attempt", 0) + 1)
        env = dict(os.environ, HOME=util.ensure_dir(os.path.join(paths.RUN, "home")),
                   PATH="/opt/bin:/opt/sbin:/usr/sbin:/usr/bin:/sbin:/bin", GPVPN_CODE=paths.CODE,
                   GPVPN_DATA=paths.DATA, GPVPN_RUN=paths.RUN, GPVPN_WWW=paths.WWW,
                   GPVPN_CONFIG=paths.CONFIG, GP_AUTH_BINARY=paths.GPAUTH)
        self.last_error = ""
        # (gpclient uses rustls + GnuTLS, not OpenSSL: legacy_tls only affects our own prelogin)
        if self.stop.is_set():
            return "stopped"
        old_umask = os.umask(0o077)           # gpclient's cookie cache must not be world readable
        try:
            self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, env=env, close_fds=True)
        except OSError as e:
            self.last_error = "cannot start gpclient: %s" % e
            return "failed"
        finally:
            os.umask(old_umask)
        p = self.proc
        util.atomic_write(paths.GPCLIENT_PID, "%d\n" % p.pid)
        if self.stop.is_set():                  # a disconnect raced the start: it saw no process
            self.terminate_proc()
        try:
            if cred:
                line = cred[1] if cred[0] == "cookie" else cred[2]
                p.stdin.write((line if line.endswith("\n") else line + "\n").encode())
                p.stdin.flush()
            p.stdin.close()
        except (OSError, ValueError):
            pass
        logf = open(paths.GPCLIENT_LOG, "a")
        err = ""
        for raw in p.stdout:
            text = raw.decode("utf-8", "replace").rstrip()
            logf.write(text + "\n")
            if logf.tell() > GPCLIENT_LOG_MAX:
                logf.close()
                os.replace(paths.GPCLIENT_LOG, paths.GPCLIENT_LOG + ".1")
                logf = open(paths.GPCLIENT_LOG, "a")
            msg, level = text, "INFO"
            with contextlib.suppress(ValueError):
                j = json.loads(text)
                msg, level = j.get("message", ""), j.get("level", "INFO")
            if level in ("ERROR", "WARN") and not msg.startswith("NOTE:"):
                err = msg
            if self.st["state"] == "connecting" and level == "INFO" and msg:
                with self.lk:
                    self.st["message"] = msg[:160]
        logf.close()
        rc = p.wait()
        self.proc = None
        with contextlib.suppress(OSError):
            os.unlink(paths.GPCLIENT_PID)
        self.last_error = (err or "gpclient exited with status %d" % rc)[:400]
        if self.restart_now.is_set():
            self.restart_now.clear()
            return "restart"
        if self.stop.is_set():
            return "stopped"
        if rc != 0 and AUTH_RE.search(err or ""):
            return "auth"
        return "dropped" if self.st["state"] == "connected" else "failed"

    def terminate_proc(self):
        p = self.proc
        if p and p.poll() is None:
            with contextlib.suppress(OSError):
                p.send_signal(signal.SIGTERM)
            for _ in range(150):
                if p.poll() is not None:
                    return
                time.sleep(0.1)
            with contextlib.suppress(OSError):
                p.kill()

    def cleanup(self):
        """Always runs after gpclient is gone: undo routes/firewall/dnsmasq (idempotent)."""
        self.end_gp_auth()
        with self.lk:
            was = self.st["state"] == "connected"
        try:
            changed = script.disconnect()
        except Exception as e:             # noqa
            log("cleanup error: %r", e)
            changed = False
        if changed:
            self.reload_dns()
        if was:
            self.set(state="reconnecting" if not self.stop.is_set() else "disconnecting",
                     ip="", routes=[], dns=[])

    def reload_dns(self):
        threading.Thread(target=dnsmasq.reload, daemon=True).start()

    # ------------------------------------------------------------ ctl commands
    def submit_saml(self, text):
        if not isinstance(text, str):
            raise GpvpnError("pasted text must be a string")
        if self.st["state"] != "need_auth" or self.st["auth_kind"] != "saml":
            raise GpvpnError("not waiting for a SAML sign-in")
        res = saml.parse_callback(text)
        line = saml.to_stdin_line(res)
        with self.lk:
            if self.gp is not None:               # answer for gpclient's helper call, not for acquire()
                self.gp["line"] = line
            else:
                self.inbox.put(("cookie", line))
        self.set(state="connecting", message="signed in, connecting", auth_kind="", saml_url="", submit_url="")

    def submit_password(self, user, pw):
        if self.st["state"] != "need_auth" or self.st["auth_kind"] != "password":
            raise GpvpnError("not waiting for a password")
        user = user or self.cfg["user"]
        if not isinstance(user, str) or not isinstance(pw, str):
            raise GpvpnError("username and password must be strings")
        if not user or not pw or "\n" in pw or "\r" in pw or "\x00" in pw or len(pw) > 1024 \
                or not config._USER.fullmatch(user):
            raise GpvpnError("username and password are required")
        try:
            pw.encode("utf-8")
        except UnicodeError:
            raise GpvpnError("password is not valid text") from None
        self.inbox.put(("password", user, pw))
        self.set(state="connecting", message="connecting", auth_kind="", submit_url="")

    # gpclient's own SAML step (the gateway sign-in after the portal sign-in): our `gpauth` stand-in
    # hands the request over (begin), then polls until the pasted result arrives.
    def gp_begin(self, req):
        info = saml.saml_info(req.get("request"))
        self.end_gp_auth()
        server = None
        try:
            server = saml.AuthServer(saml.lan_ip(), info, self.on_direct_submit)
        except (GpvpnError, OSError) as e:
            log("no LAN sign-in listener: %s", e)
        deadline = util.now() + AUTH_WAIT
        with self.lk:
            self.gp = {"server": server, "line": None, "deadline": deadline}
        self.set(state="need_auth", auth_kind="saml", saml_url=server.url if server else "",
                 submit_url=server.submit_url if server else "", saml_deadline=deadline,
                 message="the %s asks for its own sign-in: open the link, sign in, then paste the result"
                         % ("gateway" if req.get("gateway") else "server"))
        self.notify_auth("gateway sign-in" if req.get("gateway") else "server sign-in",
                         server.url if server else "", deadline)

    def gp_poll(self):
        with self.lk:
            gp = self.gp
        if gp is None:
            return {"state": "cancelled"}
        if gp["line"]:
            self.end_gp_auth()
            return {"state": "done", "line": gp["line"]}
        if self.stop.is_set() or util.now() > gp["deadline"]:
            if not self.stop.is_set():
                self.last_error = "gateway sign-in timed out"
            self.end_gp_auth()
            return {"state": "cancelled"}
        return {"state": "pending"}

    def end_gp_auth(self):
        with self.lk:
            gp, self.gp = self.gp, None
        if gp is None:
            return
        if gp["server"]:
            gp["server"].close()
        if self.st["state"] == "need_auth":
            self.set(saml_url="", submit_url="", auth_kind="", saml_deadline=0)

    def on_direct_submit(self, req):
        """Called by the LAN sign-in listener (browser -> router, never touching flash)."""
        if "text" in req:
            self.submit_saml(req["text"])
        else:
            self.submit_password(req.get("user", ""), req.get("password", ""))

    def handle(self, req):
        if not isinstance(req, dict):
            raise GpvpnError("malformed request")
        cmd = req.get("cmd")
        if cmd == "ping":
            return {}
        if cmd == "status":
            return {"status": state.snapshot()}
        if cmd == "saml_submit":
            self.submit_saml(req.get("text", ""))
            return {}
        if cmd == "password":
            self.submit_password(req.get("user", ""), req.get("password", ""))
            return {}
        if cmd == "disconnect":
            self.stop.set()
            self.inbox.put(None)
            self.set(state="disconnecting", message="disconnecting")
            threading.Thread(target=self.terminate_proc, daemon=True).start()
            return {}
        if cmd == "reconnect":
            if self.proc is not None:              # nothing to restart while still signing in
                self.restart_now.set()
                self.set(message="restarting")
                threading.Thread(target=self.terminate_proc, daemon=True).start()
            return {}
        if cmd == "gpauth_begin":
            self.gp_begin(req)
            return {}
        if cmd == "gpauth_poll":
            return self.gp_poll()
        if cmd == "gpauth_cancel":
            self.end_gp_auth()
            return {}
        if cmd == "script":
            return self.on_script(req)
        raise GpvpnError("unknown command %r" % cmd)

    def on_script(self, m):
        r = m.get("reason")
        if r == "connect":
            self.connected_once = True
            self.notice = ""
            self.set(state="connected", message="connected", ip=m.get("ip", ""), iface=m.get("iface", ""),
                     dns=m.get("dns", []), routes=m.get("routes", []), warnings=m.get("warnings", []),
                     gateway=m.get("gateway", ""), connected_at=util.now())
            if m.get("dnsmasq_changed"):
                self.reload_dns()
        elif r == "disconnect":
            if m.get("dnsmasq_changed"):
                self.reload_dns()
            if self.st["state"] == "connected":
                self.set(state="reconnecting", message="tunnel down", ip="", routes=[], dns=[])
        elif r in ("reconnect", "attempt-reconnect"):
            self.set(message="tunnel re-established" if r == "reconnect" else "tunnel lost, retrying")
        return {}

    # ------------------------------------------------------------- main loop
    def serve(self):
        with contextlib.suppress(OSError):
            os.unlink(paths.CTL_SOCK)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old_umask = os.umask(0o177)            # never visible to others, not even for a moment
        try:
            srv.bind(paths.CTL_SOCK)
        finally:
            os.umask(old_umask)
        srv.listen(8)
        srv.settimeout(1.0)
        last_pub = last_fw = 0
        while not self.done.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                c = None
            try:
                if c:
                    self.serve_one(c)
                now = time.time()
                if now - last_pub >= 5:
                    last_pub = now
                    state.publish()
                if now - last_fw >= 30:
                    last_fw = now
                    self.watch_firewall()
            except Exception as e:             # noqa - the control loop must outlive any single bug
                log("control loop error: %r", e)
        srv.close()
        with contextlib.suppress(OSError):
            os.unlink(paths.CTL_SOCK)

    def watch_firewall(self):
        if self.st["state"] != "connected":
            return
        r = self.cfg["route"]
        try:
            ap = script.Applied.load()
            wild = bool(ap and ap.d.get("wild"))
            if not fw.present(r["nat"], r["mss_clamp"], wild):
                log("firewall chains missing (firmware reload?) - restoring")
                fw.ensure(self.st["iface"], nat=r["nat"], lan_sources=r["lan_sources"], mss=r["mss_clamp"],
                          wild=wild)
        except Exception as e:             # noqa
            log("firewall watchdog: %r", e)

    def serve_one(self, c):
        try:
            c.settimeout(5)
            buf = b""
            while not buf.endswith(b"\n") and len(buf) < 1 << 20:
                d = c.recv(65536)
                if not d:
                    break
                buf += d
            try:
                rep = dict(self.handle(json.loads(buf.decode() or "{}")), ok=True)
            except GpvpnError as e:
                rep = {"ok": False, "error": str(e)}
            except ValueError:
                rep = {"ok": False, "error": "malformed request"}
            except Exception as e:             # noqa - a bad request must never kill the supervisor
                log("request failed: %r", e)
                rep = {"ok": False, "error": "internal error: %r" % e}
            c.sendall((json.dumps(rep) + "\n").encode())
        except OSError:
            pass
        finally:
            c.close()


def run():
    """Entry point of `gpvpn run` (the daemon)."""
    util.ensure_dir(paths.RUN)
    with util.flock(paths.LOCK, blocking=False) as got:
        if not got:
            log("another supervisor already holds the lock")
            return 0
        util.atomic_write(paths.SESSION_PID, "%d\n" % os.getpid())
        sup = Supervisor()
        signal.signal(signal.SIGTERM, lambda *a: sup.handle({"cmd": "disconnect"}))
        signal.signal(signal.SIGINT, lambda *a: sup.handle({"cmd": "disconnect"}))
        threading.Thread(target=sup.worker, name="worker", daemon=True).start()
        try:
            sup.serve()
        finally:
            # leaving for any reason (crash included): never orphan gpclient, routes or firewall
            sup.stop.set()
            sup.terminate_proc()
            with contextlib.suppress(Exception):
                sup.cleanup()
            with contextlib.suppress(OSError):
                os.unlink(paths.SESSION_PID)
            state.publish()
    return 0

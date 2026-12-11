"""Command line front-end. The web page and the Merlin hooks call the same verbs."""
import argparse
import getpass
import json
import os
import sys
import time

from . import __version__, config, ctl, ops, paths, state, sysroot, util, versions
from .util import GpvpnError


def _p(obj):
    print(json.dumps(obj, indent=1, sort_keys=True))


def fmt_status(st):
    out = ["state:    %s%s" % (st["state"], "  (%s)" % st["message"] if st.get("message") else "")]
    if st["state"] == "need_auth":
        if st["auth_kind"] == "saml":
            left = max(0, st.get("saml_deadline", 0) - util.now())
            out += ["sign in: open this link in a browser on your LAN (valid %d min):" % (left // 60),
                    "          " + st["saml_url"],
                    "          then paste the result:  gpvpn saml   (see --help)"]
        elif st["auth_kind"] == "password":
            out.append("sign in: run  gpvpn password  and type the credentials")
    if st["state"] == "connected":
        out += ["gateway:  %s" % st.get("gateway", ""),
                "address:  %s on %s" % (st.get("ip"), st.get("iface")),
                "uptime:   %ds   rx %d B   tx %d B" % (st.get("uptime", 0), st.get("rx_bytes", 0), st.get("tx_bytes", 0)),
                "dns:      %s" % (" ".join(st.get("dns", [])) or "-"),
                "routes:   %s" % (" ".join(st.get("routes", [])) or "-")]
    for w in st.get("warnings", []):
        out.append("warning:  " + w)
    return "\n".join(out)


def cmd_status(a):
    st = state.snapshot()
    if a.json:
        _p(st)
    else:
        print(fmt_status(st))


def cmd_connect(a):
    st = ops.connect(wait=a.wait)
    print(fmt_status(st))


def cmd_disconnect(a):
    print(fmt_status(ops.disconnect()))


def cmd_restart(a):
    print(fmt_status(ops.reconnect()))


def cmd_saml(a):
    if a.text == "-" or (a.text is None and not sys.stdin.isatty()):
        text = sys.stdin.read()
    elif a.text is None:
        print("Paste the globalprotectcallback:... link (or the page source), then Ctrl-D:", file=sys.stderr)
        text = sys.stdin.read()
    else:
        text = a.text
    print(fmt_status(ops.saml_submit(text)))


def cmd_password(a):
    user = a.user or config.load()["user"] or input("username: ")
    pw = sys.stdin.readline().rstrip("\n") if not sys.stdin.isatty() else getpass.getpass("password: ")
    print(fmt_status(ops.password(user, pw)))


def cmd_config(a):
    cfg = config.load()
    if a.action == "show":
        shown = config.public_view(cfg)
        shown["notify"]["token"] = "***" if cfg["notify"]["token"] else ""
        shown["notify"].pop("token_set", None)
        _p(shown)
    elif a.action == "get":
        _p(config.get(a.key, cfg))
    elif a.action == "set":
        if not a.value:
            raise GpvpnError("usage: gpvpn config set KEY VALUE...")
        ops.config_apply(config.set_value(a.key, " ".join(a.value), cfg), force=a.force)
        print("%s = %s" % (a.key, json.dumps(config.get(a.key))))
    elif a.action == "add" or a.action == "del":
        cur = config.get(a.key, cfg)
        if not isinstance(cur, list):
            raise GpvpnError("%s is not a list" % a.key)
        items = [x for v in a.value for x in config.parse_value(v, [])]
        import copy
        items = config.get(a.key, config.set_value(a.key, items, copy.deepcopy(cfg)))   # normalised (case, /32...)
        new = cur + [x for x in items if x not in cur] if a.action == "add" else [x for x in cur if x not in items]
        ops.config_apply(config.set_value(a.key, new, cfg), force=a.force)
        print("%s = %s" % (a.key, json.dumps(config.get(a.key))))
    elif a.action == "import":
        ops.config_apply(json.loads(sys.stdin.read()), force=a.force)
    elif a.action == "reset":
        ops.config_apply({}, force=a.force)


def cmd_log(a):
    p = paths.GPCLIENT_LOG if a.gpclient else paths.LOG
    try:
        with open(p) as f:
            lines = f.readlines()
    except OSError:
        raise GpvpnError("no log yet: %s" % p)
    sys.stdout.write("".join(lines[-a.n:]))


def cmd_install(a):
    from . import merlin
    if not os.path.isfile(paths.VPNC_SCRIPT):
        raise GpvpnError("vpnc-script missing in %s (deploy incomplete)" % paths.CODE)
    os.chmod(paths.VPNC_SCRIPT, 0o755)
    os.chmod(paths.ENTRY, 0o755)
    if not os.path.exists(paths.CONFIG):
        config.save({})
    if os.path.islink(paths.CODE):
        print("code: %s -> %s (USB)" % (paths.CODE, os.path.realpath(paths.CODE)))
    else:
        print("note: code is on flash (%s); tools/deploy.sh moves it to USB and leaves a symlink" % paths.CODE)
    for line in merlin.install_hooks() or ["hooks already up to date"]:
        print("hook:", line)
    print("page: /www/user/%s  (tab 'GlobalProtect' under VPN)" % merlin.mount_ui())
    print("dnsmasq: conf-file line is added only while the VPN is up")


def cmd_uninstall(a):
    from . import merlin
    if ctl.alive():
        ops.disconnect()
    ops.cleanup()
    print("hooks removed from:", ", ".join(merlin.remove_hooks()) or "(none)")
    merlin.umount_ui()
    if a.purge:
        import shutil
        real = os.path.realpath(paths.CODE)
        if os.path.islink(paths.CODE):
            os.unlink(paths.CODE)
        for p in (paths.DATA, real, paths.CONFIG):
            if os.path.isdir(p):
                shutil.rmtree(p, ignore_errors=True)
            elif os.path.exists(p):
                os.unlink(p)
        print("removed", paths.DATA, paths.CODE, "and", paths.CONFIG)
    else:
        print("kept %s (config), %s (code link) and %s (runtime, versions); use --purge to remove"
              % (paths.CONFIG, paths.CODE, paths.DATA))


def cmd_doctor(a):
    from . import merlin
    rows = []

    def chk(name, ok, detail=""):
        rows.append((name, ok, detail))

    chk("python", True, sys.version.split()[0])
    if os.path.islink(paths.CODE):
        real = os.path.realpath(paths.CODE)
        chk("code location", os.path.isfile(os.path.join(real, "gpvpn.sh")), "%s -> %s" % (paths.CODE, real))
    else:
        chk("code location", True, "%s (on flash; tools/deploy.sh moves it to USB)" % paths.CODE)
    sr = sysroot.status()
    chk("sysroot", bool(sr.get("installed")), "%s, %.1f MB, %d packages" % (sr.get("suite"), sr.get("bytes", 0) / 1e6, len(sr.get("packages", {}))))
    cur = versions.current_version()
    chk("gpclient", bool(cur), cur or "run: gpvpn version install latest")
    chk("config", bool(config.load()["portal"]), config.load()["portal"] or "no portal set")
    for name, _b, _e in merlin.HOOKS:
        chk("hook " + name, merlin.hook_state(name))
    chk("web page mounted", os.path.exists(merlin.PAGE_NAME_FILE) and merlin._mounted(merlin.MENU_SRC))
    chk("tun device", os.path.exists("/dev/net/tun"))
    chk("iptables", bool(util.run(["iptables", "-V"], timeout=5).returncode == 0))
    chk("supervisor", True, "running" if ctl.alive() else "stopped")
    try:
        with open("/etc/dnsmasq.conf") as f:
            inc = paths.DNSMASQ_CONF in f.read()
    except OSError:
        inc = False
    chk("dnsmasq includes our conf", inc == os.path.exists(paths.DNSMASQ_CONF),
        "included" if inc else "not included (expected while disconnected)")
    bad = 0
    for n, ok, d in rows:
        print("%-28s %s  %s" % (n, "ok " if ok else "FAIL", d))
        bad += 0 if ok else 1
    return 1 if bad and a.strict else 0


def cmd_internal(a):
    from . import merlin
    if a.cmd == "run":
        from . import session
        return session.run()
    if a.cmd == "script":
        from . import script
        return script.main()
    if a.cmd == "boot":
        merlin.boot()
    elif a.cmd == "event":
        merlin.event(a.args)
    elif a.cmd == "cleanup":
        ops.cleanup()
    elif a.cmd == "publish":
        state.publish()
    return 0


def cmd_sysroot(a):
    if a.action == "install":
        _p(sysroot.install(a.suite, a.packages, force=a.force))
    elif a.action == "add":
        _p(sysroot.install(a.suite, a.packages, force=True))
    elif a.action == "status":
        _p(sysroot.status())
    elif a.action == "remove":
        sysroot.remove()


def cmd_version(a):
    if a.action == "list":
        inst = {v["version"]: v for v in versions.list_installed()}
        rem = versions.remote(force=a.refresh)
        print("%-10s %-9s %s" % ("version", "state", "published"))
        shown = set()
        for r in rem:
            v = r["version"]
            shown.add(v)
            st = ("current" if inst.get(v, {}).get("current") else "installed") if v in inst else "-"
            print("%-10s %-9s %s%s" % (v, st, r["published"][:10], " (pre)" if r["prerelease"] else ""))
        for v in inst:
            if v not in shown:
                print("%-10s %-9s (not in recent releases)" % (v, "current" if inst[v]["current"] else "installed"))
    elif a.action == "install":
        print(versions.install(a.version or "latest", make_current=not a.no_use))
    elif a.action == "use":
        versions.use(a.version)
    elif a.action == "remove":
        versions.remove(a.version)
    elif a.action == "check":
        _p(versions.check())
    elif a.action == "current":
        print(versions.current_version() or "none")


def build_parser():
    ap = argparse.ArgumentParser(prog="gpvpn", description="GlobalProtect VPN manager for Asuswrt-Merlin")
    ap.add_argument("-V", "--version", action="version", version="gpvpn " + __version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("sysroot", help="private glibc runtime for upstream binaries")
    s.add_argument("action", choices=["install", "add", "status", "remove"])
    s.add_argument("packages", nargs="*", help="extra Debian package names")
    s.add_argument("--suite", default=sysroot.DEFAULT_SUITE)
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_sysroot)

    v = sub.add_parser("version", help="manage installed gpclient releases")
    v.add_argument("action", choices=["list", "install", "use", "remove", "check", "current"])
    v.add_argument("version", nargs="?")
    v.add_argument("--no-use", action="store_true", help="install without switching to it")
    v.add_argument("--refresh", action="store_true", help="bypass the 6h release cache")
    v.set_defaults(fn=cmd_version)

    sub.add_parser("status", help="show connection state").set_defaults(fn=cmd_status)
    sub.choices["status"].add_argument("--json", action="store_true")
    c = sub.add_parser("connect", help="start the tunnel (prints the sign-in link when SAML is needed)")
    c.add_argument("--wait", type=int, default=15, help="seconds to wait for a result (default 15)")
    c.set_defaults(fn=cmd_connect)
    sub.add_parser("disconnect", help="stop the tunnel").set_defaults(fn=cmd_disconnect)
    sub.add_parser("restart", help="reconnect (applies changed routing/DNS config)").set_defaults(fn=cmd_restart)
    s = sub.add_parser("saml", help="finish SAML sign-in: paste the callback link or page source")
    s.add_argument("text", nargs="?", help="pasted text; '-' or no argument reads stdin")
    s.set_defaults(fn=cmd_saml)
    s = sub.add_parser("password", help="answer a username/password prompt (password read from tty/stdin)")
    s.add_argument("--user")
    s.set_defaults(fn=cmd_password)
    s = sub.add_parser("config", help="show / change settings")
    s.add_argument("action", choices=["show", "get", "set", "add", "del", "import", "reset"])
    s.add_argument("key", nargs="?")
    s.add_argument("value", nargs="*")
    s.add_argument("--force", action="store_true", help="change settings even while connected (applies at the next connect)")
    s.set_defaults(fn=cmd_config)
    s = sub.add_parser("log", help="show the manager log (or gpclient's with --gpclient)")
    s.add_argument("-n", type=int, default=60)
    s.add_argument("--gpclient", action="store_true")
    s.set_defaults(fn=cmd_log)
    s = sub.add_parser("notify", help="ntfy notifications")
    s.add_argument("action", choices=["test"])
    s.set_defaults(fn=lambda a: print(ops.notify_test()))
    sub.add_parser("install", help="install firmware hooks + web page").set_defaults(fn=cmd_install)
    s = sub.add_parser("uninstall", help="remove hooks + web page")
    s.add_argument("--purge", action="store_true", help="also delete versions, sysroot and config")
    s.set_defaults(fn=cmd_uninstall)
    s = sub.add_parser("doctor", help="check the installation")
    s.add_argument("--strict", action="store_true")
    s.set_defaults(fn=cmd_doctor)
    for name in ("run", "script", "boot", "event", "cleanup", "publish"):   # internal verbs
        s = sub.add_parser(name, help=argparse.SUPPRESS)
        s.add_argument("args", nargs="*")
        s.set_defaults(fn=cmd_internal)
    return ap


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "gpauth":          # gpclient's helper call: its flags are not ours to parse
        from . import gpauth
        return gpauth.main(argv[1:])
    a = build_parser().parse_args(argv)
    try:
        rc = a.fn(a)
        return rc if isinstance(rc, int) else 0
    except GpvpnError as e:
        print("gpvpn: %s" % e, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130

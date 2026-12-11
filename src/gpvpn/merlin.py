"""Asuswrt-Merlin integration: firmware hooks, the web page, the event channel.

Hooks are marker blocks appended to the user's /jffs/scripts files (never a
rewrite of someone else's script); every change keeps a timestamped backup and
`uninstall` removes exactly our blocks. Nothing is written to /etc or /www/ext
permanently - those are RAM and recreated by the boot hook.

Page -> router transport: the page fills the `amng_custom` field with a JSON
object {"gpvpn_cn": N, "gpvpn_c0": "<base64 chunk>", ...} and submits
`action_script=start_gpvpn`; httpd stores the keys in custom_settings.txt and
rc fires service-event-end, whose hook runs `gpvpn.sh event`.
"""
import base64
import contextlib
import json
import os
import re
import shutil
import time

from . import dnsmasq, ops, paths, state, util
from .util import GpvpnError, log

JFFS_SCRIPTS = os.environ.get("GPVPN_JFFS_SCRIPTS", "/jffs/scripts")
SETTINGS = os.environ.get("GPVPN_SETTINGS", "/jffs/addons/custom_settings.txt")
MENU_SRC = os.environ.get("GPVPN_MENU_SRC", "/www/require/modules/menuTree.js")
MENU_TMP = os.environ.get("GPVPN_MENU_TMP", "/tmp/menuTree.js")
USER_PAGES = os.environ.get("GPVPN_USER_PAGES", "/www/user")
TAB_NAME = "GlobalProtect"
BEGIN = "# gpvpn BEGIN (managed - do not edit)"
END = "# gpvpn END"
PAGE_NAME_FILE = os.path.join(paths.RUN, "page")

BOOT_BLOCK = "\n".join([
    BEGIN,
    # the code lives on the USB disk, which may not be mounted yet when services start
    '( n=0; while [ ! -x %s ] && [ $n -lt 150 ]; do sleep 2; n=$((n + 1)); done;'
    ' [ -x %s ] && %s boot ) >/dev/null 2>&1 &' % (paths.ENTRY, paths.ENTRY, paths.ENTRY),
    END,
]) + "\n"
EVENT_BLOCK = "\n".join([
    BEGIN,
    'case "$*" in *gpvpn*) [ -x %s ] && %s event "$@" >/dev/null 2>&1 & ;; esac' % (paths.ENTRY, paths.ENTRY),
    END,
]) + "\n"
HOOKS = (  # file, block, insert_before_final_exit
    ("services-start", BOOT_BLOCK, False),
    ("service-event-end", EVENT_BLOCK, False),
    ("dnsmasq.postconf", None, True),          # block comes from dnsmasq.py
)


def _block(name, block):
    if name == "dnsmasq.postconf":
        # the firmware hands the config path as $1; this file also defines CONF_FILE
        return "\n".join([
            dnsmasq.POSTCONF_BEGIN,
            '[ -f "%s" ] && echo "conf-file=%s" >> "${CONF_FILE:-${1:-/etc/dnsmasq.conf}}"'
            % (paths.DNSMASQ_CONF, paths.DNSMASQ_CONF),
            dnsmasq.POSTCONF_END,
        ]) + "\n"
    return block


def _split(text):
    """(before, block_or_None, after) around our marker block."""
    # a BEGIN without its END (hand-edited file) must not swallow the lines after it
    m = re.search(r"^# gpvpn BEGIN[^\n]*\n(?:(?!# gpvpn BEGIN)[^\n]*\n)*?# gpvpn END[^\n]*(?:\n|\Z)", text, re.M)
    if not m:
        return text, None, ""
    return text[:m.start()], m.group(0), text[m.end():]


def _insert(text, block, before_exit):
    if not text.endswith("\n") and text:
        text += "\n"
    if before_exit:
        m = None
        for m in re.finditer(r"^exit\s+\d*\s*$", text, re.M):
            pass
        if m:
            return text[:m.start()] + block + text[m.start():]
    return text + block


def _backup(path):
    if os.path.exists(path):
        bak = "%s.bak-gpvpn-%s" % (path, time.strftime("%Y%m%d-%H%M%S"))
        shutil.copy2(path, bak)
        return bak


def hook_state(name):
    path = os.path.join(JFFS_SCRIPTS, name)
    try:
        with open(path) as f:
            return _split(f.read())[1] is not None
    except OSError:
        return False


def install_hooks():
    done = []
    for name, block, before_exit in HOOKS:
        path = os.path.join(JFFS_SCRIPTS, name)
        want = _block(name, block)
        try:
            with open(path) as f:
                text = f.read()
            mode = os.stat(path).st_mode & 0o777
        except FileNotFoundError:
            text, mode = "#!/bin/sh\n", 0o755
        before, cur, after = _split(text)
        if cur == want:
            continue
        if cur is None:
            new = _insert(text, want, before_exit)
        else:
            new = before + want + after
        bak = _backup(path)
        util.atomic_write(path, new, mode or 0o755)
        done.append("%s%s" % (name, " (backup %s)" % os.path.basename(bak) if bak else " (created)"))
    return done


def remove_hooks():
    done = []
    for name, _b, _e in HOOKS:
        path = os.path.join(JFFS_SCRIPTS, name)
        try:
            with open(path) as f:
                text = f.read()
        except OSError:
            continue
        before, cur, after = _split(text)
        if cur is None:
            continue
        _backup(path)
        util.atomic_write(path, (before + after).rstrip("\n") + "\n", os.stat(path).st_mode & 0o777)
        done.append(name)
    return done


# --------------------------------------------------------------------- the page
def _page_slot():
    """userN.asp used for our page: reuse the recorded one, else the first free slot."""
    with contextlib.suppress(OSError):
        with open(PAGE_NAME_FILE) as f:
            n = f.read().strip()
        if re.fullmatch(r"user\d+\.asp", n):
            return n
    for i in range(1, 21):
        n = "user%d.asp" % i
        if not os.path.exists(os.path.join(USER_PAGES, n)):
            return n
    raise GpvpnError("no free userN.asp slot (all 20 are used by other addons)")


def _menu_insert(text, page):
    entry = '{url: "%s", tabName: "%s"},' % (page, TAB_NAME)
    text = _menu_remove(text)
    lines = text.split("\n")
    for i, l in enumerate(lines):
        if "Advanced_GRE_Content.asp" in l:
            lines.insert(i + 1, entry)
            return "\n".join(lines)
    in_vpn = False                                   # fallback: end of the VPN tab list
    for i, l in enumerate(lines):
        if 'index: "menu_VPN"' in l:
            in_vpn = True
        elif in_vpn and 'url: "NULL"' in l:
            lines.insert(i, entry)
            return "\n".join(lines)
    raise GpvpnError("cannot find the VPN menu in menuTree.js (new firmware layout?)")


def _menu_remove(text):
    return re.sub(r'^\{url: "user\d+\.asp", tabName: "%s"\},\n' % TAB_NAME, "", text, flags=re.M)


def _mounted(target):
    """True if something is mounted on `target` (/proc/mounts lists resolved paths)."""
    real = os.path.realpath(target)
    with contextlib.suppress(OSError):
        with open("/proc/mounts") as f:
            return any(l.split()[1] == real for l in f)
    return False


def _remount_menu(text):
    util.atomic_write(MENU_TMP, text)
    while _mounted(MENU_SRC):
        if util.run(["umount", MENU_SRC], timeout=10).returncode != 0:
            break
    p = util.run(["mount", "-o", "bind", MENU_TMP, MENU_SRC], timeout=10)
    if p.returncode != 0:
        raise GpvpnError("cannot bind-mount the menu: %s" % p.stdout.strip())


def mount_ui():
    """Publish the page into /www/user and add its tab to the VPN menu."""
    if not os.path.isfile(paths.PAGE_SRC):
        raise GpvpnError("page source %s missing - run tools/deploy.sh" % paths.PAGE_SRC)
    util.ensure_dir(paths.RUN)
    page = _page_slot()
    shutil.copyfile(paths.PAGE_SRC, os.path.join(USER_PAGES, page))
    util.atomic_write(PAGE_NAME_FILE, page + "\n")
    if os.path.exists(MENU_TMP):
        with open(MENU_TMP) as f:
            text = f.read()
    else:
        with open(MENU_SRC) as f:
            text = f.read()
    new = _menu_insert(text, page)
    _remount_menu(new)
    util.ensure_dir(paths.WWW)
    state.publish()
    return page


def umount_ui():
    page = None
    with contextlib.suppress(OSError):
        with open(PAGE_NAME_FILE) as f:
            page = f.read().strip()
    if os.path.exists(MENU_TMP):
        with open(MENU_TMP) as f:
            text = _menu_remove(f.read())
        with contextlib.suppress(GpvpnError):
            _remount_menu(text)
    if page and re.fullmatch(r"user\d+\.asp", page):
        with contextlib.suppress(OSError):
            os.unlink(os.path.join(USER_PAGES, page))
    with contextlib.suppress(OSError):
        os.unlink(PAGE_NAME_FILE)
    shutil.rmtree(paths.WWW, ignore_errors=True)


# --------------------------------------------------------------- event channel
def settings_read():
    d = {}
    with contextlib.suppress(OSError):
        with open(SETTINGS) as f:
            for line in f:
                k, _, v = line.rstrip("\n").partition(" ")
                if k:
                    d[k] = v
    return d


def settings_drop(prefix):
    try:
        with open(SETTINGS) as f:
            lines = f.readlines()
    except OSError:
        return
    keep = [l for l in lines if not l.startswith(prefix)]
    if len(keep) != len(lines):
        util.atomic_write(SETTINGS, "".join(keep), 0o644)


def take_command():
    """Reassemble (and delete) the command the page queued, or None."""
    s = settings_read()
    try:
        n = int(s.get("gpvpn_cn", "0"))
    except ValueError:
        n = 0
    settings_drop("gpvpn_c")                 # always: never leave callback tokens behind
    if n <= 0 or n > 400:
        return None
    try:
        b64 = "".join(s["gpvpn_c%d" % i] for i in range(n))
        req = json.loads(base64.b64decode(b64).decode("utf-8"))
        if not isinstance(req, dict):
            raise ValueError("not an object")
        return req
    except (KeyError, ValueError):
        log("could not decode the queued page command")
        return {"cmd": "bad", "id": ""}


def event(argv):
    log("event %s", " ".join(argv))
    req = take_command()
    if req is None:
        state.publish()
        return
    with util.flock(os.path.join(paths.RUN, "event.lock")):
        ops.dispatch(req)


def boot():
    """Run once the router is up (services-start hook)."""
    util.ensure_dir(paths.RUN)
    for _ in range(30):                         # httpd/menu come up around the same time
        try:
            mount_ui()
            break
        except (GpvpnError, OSError) as e:
            log("boot: UI not ready (%s)", e)
            time.sleep(4)
    from . import config
    if config.load()["autostart"]:
        try:
            ops.connect(unattended=True)
        except (GpvpnError, OSError) as e:
            log("autostart failed: %s", e)

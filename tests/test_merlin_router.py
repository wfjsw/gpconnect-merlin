"""Hook installer / event channel tests. Run on the router; works on copies of the real
hook scripts in a scratch directory, never on /jffs/scripts itself."""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

BASE = tempfile.mkdtemp(prefix="gpvpn-hooks-")
os.environ.update(GPVPN_CODE=BASE + "/code", GPVPN_DATA=BASE + "/data", GPVPN_RUN=BASE + "/run",
                  GPVPN_WWW=BASE + "/wwwext", GPVPN_JFFS_SCRIPTS=BASE + "/scripts",
                  GPVPN_SETTINGS=BASE + "/custom_settings.txt", GPVPN_MENU_SRC=BASE + "/www/menuTree.js",
                  GPVPN_MENU_TMP=BASE + "/tmp_menuTree.js", GPVPN_USER_PAGES=BASE + "/www/user")
for d in ("code", "scripts", "run", "www/user"):
    os.makedirs(os.path.join(BASE, d))
try:
    import fcntl  # noqa
except ImportError:
    import types
    sys.modules["fcntl"] = types.ModuleType("fcntl")
sys.path.insert(0, os.environ.get("PYTHONPATH", "").split(":")[0] or os.path.join(os.path.dirname(__file__), "..", "src"))
from gpvpn import merlin, paths  # noqa: E402

REAL = "/jffs/scripts"
NAMES = ("services-start", "service-event-end", "dnsmasq.postconf")


def sh(cmd):
    p = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    return p.returncode, p.stdout


class HookTests(unittest.TestCase):
    def setUp(self):
        for n in NAMES:
            src = os.path.join(REAL, n)
            dst = os.path.join(BASE, "scripts", n)
            if os.path.exists(src):
                shutil.copy2(src, dst)
                text = open(dst).read()                      # the real files may already carry our block
                before, cur, after = merlin._split(text)
                if cur is not None:
                    open(dst, "w").write((before + after).rstrip("\n") + "\n")
        for f in os.listdir(BASE + "/scripts"):
            if ".bak-" in f:
                os.unlink(os.path.join(BASE, "scripts", f))
        self.orig = {n: open(os.path.join(BASE, "scripts", n), "rb").read() for n in NAMES}

    def test_install_idempotent_and_reversible(self):
        done = merlin.install_hooks()
        self.assertEqual(len(done), 3, done)
        self.assertEqual(merlin.install_hooks(), [])                       # second run changes nothing
        baks = [f for f in os.listdir(BASE + "/scripts") if ".bak-gpvpn-" in f]
        self.assertEqual(len(baks), 3)
        for n in NAMES:
            p = os.path.join(BASE, "scripts", n)
            rc, out = sh("sh -n %s" % p)
            self.assertEqual(rc, 0, out)
            self.assertTrue(merlin.hook_state(n))
            self.assertTrue(os.access(p, os.X_OK))
            text = open(p).read()
            self.assertEqual(text.count("# gpvpn BEGIN"), 1)
            self.assertTrue(text.startswith(self.orig[n].decode()[:20]))     # original head untouched
        pc = open(BASE + "/scripts/dnsmasq.postconf").read()
        self.assertLess(pc.index("gpvpn BEGIN"), pc.rindex("exit 0"))        # before the final exit
        merlin.remove_hooks()
        for n in NAMES:
            now = open(os.path.join(BASE, "scripts", n), "rb").read()
            self.assertEqual(now.rstrip(b"\n"), self.orig[n].rstrip(b"\n"), n)
            self.assertFalse(merlin.hook_state(n))

    def test_missing_files_are_created(self):
        for n in NAMES:
            os.unlink(os.path.join(BASE, "scripts", n))
        merlin.install_hooks()
        for n in NAMES:
            p = os.path.join(BASE, "scripts", n)
            self.assertTrue(open(p).read().startswith("#!/bin/sh"))
            self.assertTrue(os.access(p, os.X_OK))
        merlin.remove_hooks()

    def test_postconf_block_behaviour(self):
        merlin.install_hooks()
        pc = open(BASE + "/scripts/dnsmasq.postconf").read()
        conf = BASE + "/dnsmasq.conf"
        # run the *real* postconf logic in a sandbox: neutralise the other addons' lines and redirect CONF_FILE
        keep = []
        for l in pc.splitlines():
            if "AdGuardHome" in l:
                continue
            keep.append(l.replace('"/etc/dnsmasq.conf"', '"%s"' % conf))
        script = BASE + "/pc.sh"
        open(script, "w").write("\n".join(keep) + "\n")
        open(conf, "w").write("port=553\n")
        sh("sh %s %s" % (script, conf))
        self.assertNotIn("conf-file", open(conf).read())                      # no snippet -> nothing appended
        os.makedirs(paths.RUN, exist_ok=True)
        open(paths.DNSMASQ_CONF, "w").write("server=/a.test/1.1.1.1\n")
        sh("sh %s %s" % (script, conf))
        self.assertEqual(open(conf).read().count("conf-file=%s" % paths.DNSMASQ_CONF), 1)
        rc, out = sh("dnsmasq --test -C %s 2>&1" % conf)                     # dnsmasq accepts the result
        self.assertIn("syntax check OK", out, out)
        merlin.remove_hooks()

    def test_event_hook_dispatch(self):
        stub = paths.ENTRY
        open(stub, "w").write('#!/bin/sh\necho "$@" >> %s/calls\n' % BASE)
        os.chmod(stub, 0o755)
        merlin.install_hooks()
        ev = BASE + "/scripts/service-event-end"
        calls = BASE + "/calls"
        for args, expect in (("start gpvpn", True), ("restart httpd", False), ("start gpvpn_x", True),
                             ("restart_dnsmasq", False)):
            if os.path.exists(calls):
                os.unlink(calls)
            sh("sh %s %s; sleep 1" % (ev, args))
            self.assertEqual(os.path.exists(calls), expect, args)
            if expect:
                self.assertEqual(open(calls).read().strip(), "event " + args)
        merlin.remove_hooks()


class UiMountTests(unittest.TestCase):
    """mount_ui/umount_ui against a copy of the real menuTree.js (real `mount --bind`, scratch paths)."""

    def setUp(self):
        shutil.copyfile("/www/require/modules/menuTree.js", merlin.MENU_SRC)
        self.orig = open(merlin.MENU_SRC).read()
        open(paths.PAGE_SRC, "w").write("<html>page</html>")
        for f in os.listdir(merlin.USER_PAGES):
            os.unlink(os.path.join(merlin.USER_PAGES, f))
        if os.path.exists(merlin.MENU_TMP):
            os.unlink(merlin.MENU_TMP)
        if os.path.exists(merlin.PAGE_NAME_FILE):
            os.unlink(merlin.PAGE_NAME_FILE)

    def tearDown(self):
        while merlin._mounted(merlin.MENU_SRC):
            sh("umount %s" % merlin.MENU_SRC)

    def test_mount_remount_unmount(self):
        open(os.path.join(merlin.USER_PAGES, "user1.asp"), "w").write("someone else")
        page = merlin.mount_ui()
        self.assertEqual(page, "user2.asp")                                   # user1 is taken by another addon
        self.assertEqual(open(os.path.join(merlin.USER_PAGES, page)).read(), "<html>page</html>")
        self.assertTrue(merlin._mounted(merlin.MENU_SRC))
        self.assertIn('{url: "user2.asp", tabName: "GlobalProtect"},', open(merlin.MENU_SRC).read())
        self.assertEqual(merlin.mount_ui(), page)                              # idempotent, same slot, one mount
        self.assertEqual(open(merlin.MENU_SRC).read().count("GlobalProtect"), 1)
        self.assertEqual(sum(1 for l in open("/proc/mounts") if os.path.realpath(merlin.MENU_SRC) in l), 1)
        merlin.umount_ui()
        self.assertNotIn("GlobalProtect", open(merlin.MENU_SRC).read())
        self.assertFalse(os.path.exists(os.path.join(merlin.USER_PAGES, page)))
        self.assertTrue(os.path.exists(os.path.join(merlin.USER_PAGES, "user1.asp")))   # others untouched


class ChannelTests(unittest.TestCase):
    def put(self, obj, extra=""):
        b64 = base64.b64encode(json.dumps(obj).encode()).decode()
        chunks = [b64[i:i + 1000] for i in range(0, len(b64), 1000)]
        lines = ["other_addon_key some value\n"]
        lines.append("gpvpn_cn %d\n" % len(chunks))
        lines += ["gpvpn_c%d %s\n" % (i, c) for i, c in enumerate(chunks)]
        open(merlin.SETTINGS, "w").write("".join(lines) + extra)
        return len(chunks)

    def test_roundtrip_large_payload_and_cleanup(self):
        big = {"cmd": "saml_submit", "id": "1", "text": "é" * 5000 + "\n<saml>x</saml>"}
        n = self.put(big)
        self.assertGreater(n, 3)
        self.assertEqual(merlin.take_command(), big)
        s = open(merlin.SETTINGS).read()
        self.assertEqual(s, "other_addon_key some value\n")                   # callback data never left behind
        self.assertIsNone(merlin.take_command())

    def test_garbage(self):
        open(merlin.SETTINGS, "w").write("gpvpn_cn 2\ngpvpn_c0 !!!notbase64\n")
        self.assertEqual(merlin.take_command()["cmd"], "bad")
        self.assertEqual(open(merlin.SETTINGS).read(), "")
        open(merlin.SETTINGS, "w").write("gpvpn_cn 99999\n")
        self.assertIsNone(merlin.take_command())

    def test_dispatch_error_reporting(self):
        from gpvpn import ops
        ops.dispatch({"cmd": "bogus", "id": "77"})
        r = json.load(open(os.path.join(paths.RUN, "result.json")))
        self.assertEqual((r["id"], r["ok"]), ("77", False))
        ops.dispatch({"cmd": "config", "id": "78", "config": {"portal": "bad host"}})
        r = json.load(open(os.path.join(paths.RUN, "result.json")))
        self.assertFalse(r["ok"])
        ops.dispatch({"cmd": "refresh", "id": "79"})
        r = json.load(open(os.path.join(paths.RUN, "result.json")))
        self.assertTrue(r["ok"])


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        shutil.rmtree(BASE, ignore_errors=True)

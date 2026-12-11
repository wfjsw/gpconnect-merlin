"""End-to-end tests that run ON the router (they use a dummy tun device, the real
iptables/ip, a throw-away dnsmasq and a fake gpclient). They never touch the
firmware hooks, the real config, the real dnsmasq or any default route.

  PYTHONPATH=/jffs/addons/gpvpn /opt/bin/python3 e2e_router.py [-v] [TestName]
"""
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

def _live_session():
    """The tests use the same GPVPN_* chain names / ipset / rules as a real session and tear them down:
    never run them while the real VPN is up (or connecting)."""
    try:
        pid = int(open("/tmp/gpvpn/session.pid").read().strip())
        os.kill(pid, 0)
        return "a real gpvpn supervisor is running (pid %d)" % pid
    except (OSError, ValueError):
        pass
    p = subprocess.run("iptables -S 2>/dev/null; iptables -t mangle -S 2>/dev/null; iptables -t nat -S 2>/dev/null",
                       shell=True, stdout=subprocess.PIPE, universal_newlines=True)
    if "GPVPN_" in p.stdout:
        return "GPVPN_* firewall chains exist"
    return ""


if not os.environ.get("GPVPN_E2E_FORCE") and _live_session():
    sys.exit("refusing to run: %s. Disconnect first (or set GPVPN_E2E_FORCE=1 if you are sure)." % _live_session())

BASE = tempfile.mkdtemp(prefix="gpvpn-e2e-", dir="/opt/var/gpvpn/tmp")
RUN = "/tmp/gpvpn-e2e"
os.makedirs(RUN, exist_ok=True)
os.environ.update(GPVPN_CODE=BASE + "/code", GPVPN_DATA=BASE + "/data", GPVPN_RUN=RUN, GPVPN_WWW=BASE + "/www",
                  GPVPN_CONFIG=BASE + "/config.json", GPVPN_VPNC_SCRIPT=BASE + "/vpnc-script",
                  GPVPN_NO_DNSRELOAD="1")
os.makedirs(BASE + "/code")
sys.path.insert(0, os.environ.get("PYTHONPATH", "/jffs/addons/gpvpn").split(":")[0])
PKG_PARENT = os.environ.get("PYTHONPATH", "/jffs/addons/gpvpn").split(":")[0]

from gpvpn import config, ctl, dnsq, paths, saml, state, util  # noqa: E402

TUN = "gptest0"
PY = "/opt/bin/python3"


def sh(cmd, check=False):
    p = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    if check and p.returncode:
        raise RuntimeError("%s -> %s" % (cmd, p.stdout))
    return p.stdout


def write_cfg(**kw):
    base = config.validate({})
    base["tun"] = TUN
    for k, v in kw.items():
        if isinstance(v, dict):
            base[k].update(v)
        else:
            base[k] = v
    util.write_json(paths.CONFIG, config.validate(base))


def script_env(**kw):
    e = dict(os.environ, PYTHONPATH=PKG_PARENT, reason="connect", TUNDEV=TUN, VPNGATEWAY="203.0.113.9",
             INTERNAL_IP4_ADDRESS="10.77.0.2", INTERNAL_IP4_NETMASK="255.255.255.255",
             INTERNAL_IP4_DNS="10.77.0.1", CISCO_DEF_DOMAIN="corp.test", INTERNAL_IP4_MTU="1300",
             CISCO_SPLIT_INC="1", CISCO_SPLIT_INC_0_ADDR="10.77.0.0", CISCO_SPLIT_INC_0_MASKLEN="16")
    e.update(kw)
    return e


def run_script(**kw):
    return subprocess.run([PY, "-m", "gpvpn", "script"], env=script_env(**kw), stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, universal_newlines=True)


def routes():
    return sh("ip -4 route show dev %s" % TUN)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sh("ip link del %s 2>/dev/null" % TUN)
        sh("ip tuntap add dev %s mode tun" % TUN, check=True)
        sh("ip link set %s up" % TUN)

    @classmethod
    def tearDownClass(cls):
        run_script(reason="disconnect")
        sh("ip link del %s 2>/dev/null" % TUN)

    def setUp(self):
        run_script(reason="disconnect")


class ScriptTests(Base):
    def test_custom_mode(self):
        write_cfg(route={"mode": "custom", "include": ["10.77.1.0/24", "192.0.2.0/24"], "exclude": []},
                  dns={"domains": ["corp.example.test", "10.in-addr.arpa"]})
        r = run_script()
        self.assertEqual(r.returncode, 0, r.stdout)
        rt = routes()
        self.assertIn("10.77.1.0/24", rt)
        self.assertIn("192.0.2.0/24", rt)
        self.assertNotIn("10.77.0.0/16", rt)                       # pushed ignored in custom mode
        self.assertIn("10.77.0.1", rt)                              # host route to the VPN DNS
        self.assertIn("1300", sh("ip link show %s" % TUN))           # MTU applied
        self.assertIn("10.77.0.2", sh("ip -4 addr show dev %s" % TUN))
        with open(paths.DNSMASQ_CONF) as f:
            conf = f.read()
        self.assertIn("server=/corp.example.test/10.77.0.1\n", conf)
        self.assertIn("server=/corp.test/10.77.0.1\n", conf)        # pushed default domain
        self.assertIn("rebind-domain-ok=/10.in-addr.arpa/\n", conf)
        ipt = sh("iptables -S FORWARD; iptables -t nat -S POSTROUTING; iptables -t mangle -S FORWARD")
        self.assertEqual(ipt.count("GPVPN_"), 3, ipt)
        self.assertIn("-o %s -j MASQUERADE" % TUN, sh("iptables -t nat -S GPVPN_NAT"))
        self.assertIn("-i br0 -o %s -j ACCEPT" % TUN, sh("iptables -S GPVPN_FWD"))
        ap = util.read_json(paths.APPLIED)
        self.assertEqual(ap["iface"], TUN)
        self.assertTrue(ap["dnsmasq"] and ap["firewall"])
        # full teardown
        r = run_script(reason="disconnect")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("10.77.1.0/24", routes())
        self.assertNotIn("GPVPN_", sh("iptables-save"))
        self.assertFalse(os.path.exists(paths.DNSMASQ_CONF))
        self.assertFalse(os.path.exists(paths.APPLIED))
        self.assertNotIn("10.77.0.2", sh("ip -4 addr show dev %s" % TUN))
        r = run_script(reason="disconnect")                          # idempotent
        self.assertEqual(r.returncode, 0)

    def test_pushed_and_exclude(self):
        write_cfg(route={"mode": "pushed", "exclude": ["10.77.5.0/24"]}, dns={"enabled": False})
        r = run_script()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("10.77.0.0/16", routes())
        carve = sh("ip -4 route show 10.77.5.0/24")
        self.assertIn("10.77.5.0/24", carve)
        self.assertNotIn(TUN, carve)                                 # carve-out leaves via the old path
        self.assertFalse(os.path.exists(paths.DNSMASQ_CONF))         # dns disabled -> no snippet
        run_script(reason="disconnect")
        self.assertEqual(sh("ip -4 route show 10.77.5.0/24").strip(), "")

    def test_both_mode_and_nat_off(self):
        write_cfg(route={"mode": "both", "include": ["192.0.2.0/24"], "nat": False, "mss_clamp": False,
                         "lan_sources": ["192.168.50.0/26"]})
        r = run_script()
        self.assertEqual(r.returncode, 0, r.stdout)
        rt = routes()
        self.assertIn("10.77.0.0/16", rt)
        self.assertIn("192.0.2.0/24", rt)
        ipt = sh("iptables-save")
        fwd = [l for l in ipt.splitlines() if l.startswith("-A GPVPN_FWD") and "-o %s" % TUN in l and "-i br0" in l]
        self.assertEqual(len(fwd), 1, ipt)
        self.assertIn("-s 192.168.50.0/26", fwd[0])
        self.assertNotIn("GPVPN_NAT", ipt)
        self.assertNotIn("GPVPN_MSS", ipt)

    def test_conflicts_are_skipped(self):
        lan = sh("ip -4 route show dev br0 scope link").split()[0]    # e.g. 192.168.50.0/24
        inside = lan.split("/")[0].rsplit(".", 1)[0] + ".128/25"
        write_cfg(route={"mode": "custom", "include": [lan, inside, "192.0.2.0/24"]})
        r = run_script()
        self.assertEqual(r.returncode, 0, r.stdout)
        rt = routes()
        self.assertIn("192.0.2.0/24", rt)
        self.assertNotIn(lan, rt)
        self.assertNotIn(inside, rt)
        applied = util.read_json(paths.APPLIED)
        self.assertEqual(len([w for w in applied["warnings"] if "skipped" in w]), 1, applied["warnings"])
        self.assertIn(lan, sh("ip -4 route show dev br0"))             # LAN route untouched
        run_script(reason="disconnect")
        write_cfg(route={"mode": "custom", "include": [inside]})        # more specific than the LAN route
        run_script()
        self.assertNotIn(inside, routes())
        applied = util.read_json(paths.APPLIED)
        self.assertTrue(any("inside existing route" in w for w in applied["warnings"]), applied["warnings"])

    def test_dns_server_inside_other_route_warns(self):
        lan = sh("ip -4 route show dev br0 scope link").split()[0].split("/")[0].rsplit(".", 1)[0]
        write_cfg(route={"mode": "custom", "include": ["192.0.2.0/24"]})
        run_script(INTERNAL_IP4_DNS=lan + ".200")
        applied = util.read_json(paths.APPLIED)
        self.assertTrue(any("ignored: not reachable through the VPN" in w for w in applied["warnings"]),
                        applied["warnings"])
        self.assertEqual(applied["dns"], [])                          # never used for resolution
        self.assertFalse(os.path.exists(paths.DNSMASQ_CONF))

    def test_wildcard_include_marks_and_routes(self):
        write_cfg(route={"mode": "custom", "include": ["*.wild.test", "192.0.2.0/24"]},
                  dns={"domains": ["corp.example.test"]})
        r = run_script()
        self.assertEqual(r.returncode, 0, r.stdout)
        applied = util.read_json(paths.APPLIED)
        self.assertEqual(applied["wild"], ["wild.test"])
        conf = open(paths.DNSMASQ_CONF).read()
        self.assertIn("server=/wild.test/10.77.0.1\n", conf)       # wildcard domains always go to the VPN DNS
        self.assertIn("ipset=/wild.test/gpvpn_dst\n", conf)
        self.assertIn("ipset=" , conf)
        self.assertEqual(conf.count("ipset="), 1)
        self.assertIn("gpvpn_dst", sh("ipset list -n"))
        mang = sh("iptables -t mangle -S PREROUTING; iptables -t mangle -S GPVPN_MARK")
        self.assertIn("-A PREROUTING -j GPVPN_MARK", mang)
        self.assertIn("--match-set gpvpn_dst dst -j MARK --set-xmark 0x6a0000/0xff0000", mang)
        self.assertIn("-i br0", mang)
        rules = sh("ip rule")
        self.assertIn("6900:", rules)
        self.assertIn("suppress_prefixlength 0", rules)
        self.assertIn("6901:", rules)
        self.assertIn("default dev %s" % TUN, sh("ip route show table 106"))
        # what dnsmasq would learn: an address for foo.wild.test
        sh("ipset add gpvpn_dst 198.51.100.7", check=True)
        self.assertIn("dev " + TUN, sh("ip route get 198.51.100.7 mark 0x6a0000"))        # marked -> tunnel
        self.assertNotIn("dev " + TUN, sh("ip route get 198.51.100.7"))                    # unmarked -> as before
        lan = sh("ip -4 route show dev br0 scope link").split()[0].split("/")[0].rsplit(".", 1)[0] + ".199"
        self.assertIn("dev br0", sh("ip route get %s mark 0x6a0000" % lan))       # more specific main route wins
        self.assertIn("192.0.2.0/24", routes())                                      # ordinary include still routed
        # idempotent + watchdog view
        from gpvpn import fw
        fw.ensure(TUN, wild=True)
        fw.ensure(TUN, wild=True)
        self.assertEqual(sh("ip rule").count("6900:"), 1)
        self.assertEqual(sh("iptables -t mangle -S GPVPN_MARK").count("-A GPVPN_MARK"), 1)
        self.assertEqual(sh("iptables -t mangle -S PREROUTING").count("GPVPN_MARK"), 1)
        self.assertIn("198.51.100.7", sh("ipset list gpvpn_dst"))                    # re-ensure keeps learned addresses
        self.assertTrue(fw.present(wild=True))
        sh("ip rule del pref 6901")
        self.assertFalse(fw.present(wild=True))
        fw.ensure(TUN, wild=True)
        self.assertTrue(fw.present(wild=True))
        run_script(reason="disconnect")
        self.assertNotIn("gpvpn_dst", sh("ipset list -n"))
        self.assertNotIn("6900:", sh("ip rule"))
        self.assertNotIn("6901:", sh("ip rule"))
        self.assertEqual(sh("ip route show table 106").strip(), "")
        self.assertNotIn("GPVPN_", sh("iptables-save"))

    def test_dns_domains_wildcard_forwarding(self):
        write_cfg(route={"mode": "custom", "include": ["192.0.2.0/24"]},
                  dns={"domains": ["*.dept.example.test", "dept.example.test", "other.test"], "use_pushed_domain": False})
        r = run_script()
        self.assertEqual(r.returncode, 0, r.stdout)
        conf = open(paths.DNSMASQ_CONF).read()
        self.assertEqual(conf.count("server=/dept.example.test/10.77.0.1\n"), 1)     # "*.x" == "x", deduplicated
        self.assertIn("server=/other.test/10.77.0.1\n", conf)
        self.assertNotIn("*", conf)
        self.assertNotIn("ipset=", conf)                                              # forwarding only, no routing
        run_script(reason="disconnect")

    def test_wildcard_ignored_without_dns_or_in_pushed_mode(self):
        write_cfg(route={"mode": "custom", "include": ["*.wild.test", "192.0.2.0/24"]}, dns={"enabled": False})
        run_script()
        applied = util.read_json(paths.APPLIED)
        self.assertEqual(applied["wild"], [])
        self.assertTrue(any("wildcard" in w for w in applied["warnings"]), applied["warnings"])
        self.assertNotIn("gpvpn_dst", sh("ipset list -n"))
        self.assertNotIn("6900:", sh("ip rule"))
        run_script(reason="disconnect")
        write_cfg(route={"mode": "pushed", "include": ["*.wild.test"]})
        run_script()
        applied = util.read_json(paths.APPLIED)
        self.assertEqual(applied["wild"], [])
        self.assertTrue(any("wildcard" in w for w in applied["warnings"]), applied["warnings"])
        self.assertNotIn("gpvpn_dst", sh("ipset list -n"))

    def test_gateway_pin_when_covered(self):
        write_cfg(route={"mode": "custom", "include": ["203.0.113.0/24"]})
        run_script()
        self.assertIn("203.0.113.9", sh("ip -4 route show 203.0.113.9/32"))
        self.assertNotIn(TUN, sh("ip -4 route show 203.0.113.9/32"))   # gateway stays outside the tunnel
        run_script(reason="disconnect")
        self.assertEqual(sh("ip -4 route show 203.0.113.9/32").strip(), "")

    def test_firewall_idempotent(self):
        from gpvpn import fw
        fw.ensure(TUN)
        fw.ensure(TUN)
        self.assertEqual(sh("iptables -S FORWARD").count("GPVPN_FWD"), 1)
        self.assertTrue(fw.present())
        sh("iptables -F GPVPN_FWD")
        self.assertFalse(fw.present())
        fw.ensure(TUN)
        self.assertTrue(fw.present())
        fw.teardown()
        self.assertNotIn("GPVPN_", sh("iptables-save"))


class FakeDns(threading.Thread):
    def __init__(self, port, table):
        super().__init__(daemon=True)
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", port))
        self.table = table
        self.queries = []

    def run(self):
        while True:
            try:
                data, addr = self.s.recvfrom(512)
            except OSError:
                return
            qid = data[:2]
            i = 12
            labels = []
            while data[i]:
                labels.append(data[i + 1:i + 1 + data[i]].decode())
                i += 1 + data[i]
            name = ".".join(labels)
            self.queries.append(name)
            q = data[12:i + 5]
            ip = self.table.get(name)
            if ip:
                resp = qid + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q + b"\xc0\x0c" + \
                    struct.pack(">HHIH", 1, 1, 30, 4) + socket.inet_aton(ip)
            else:
                resp = qid + struct.pack(">HHHHH", 0x8183, 1, 0, 0, 0) + q
            self.s.sendto(resp, addr)


class DnsTests(unittest.TestCase):
    def test_resolver(self):
        d = FakeDns(5301, {"intra.corp.test": "10.77.9.9"})
        d.start()
        self.assertEqual(dnsq.resolve_a("intra.corp.test", ["127.0.0.1"], timeout=2, port=5301), ["10.77.9.9"])
        self.assertEqual(dnsq.resolve_a("nope.corp.test", ["127.0.0.1"], timeout=2, port=5301), [])
        d.s.close()

    def test_throwaway_dnsmasq_forwards_only_listed_domains(self):
        from gpvpn import dnsmasq
        up = FakeDns(5302, {"host.corp.test": "10.77.7.7", "host.other.test": "10.77.8.8"})
        up.start()
        conf = BASE + "/dm.conf"
        text = dnsmasq.render(["corp.test"], ["127.0.0.1"], True).replace("/127.0.0.1\n", "/127.0.0.1#5302\n")
        open(conf, "w").write("port=5399\nlisten-address=127.0.0.1\nbind-interfaces\nno-resolv\nno-hosts\n"
                              "stop-dns-rebind\nconf-file=%s\n" % (BASE + "/dm.snippet"))
        open(BASE + "/dm.snippet", "w").write(text)
        p = subprocess.Popen(["dnsmasq", "-C", conf, "-d", "-u", "nobody"], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, universal_newlines=True)
        try:
            time.sleep(1.5)
            self.assertIsNone(p.poll(), "dnsmasq failed to start with our snippet")
            got = dnsq.resolve_a("host.corp.test", ["127.0.0.1"], timeout=3, port=5399)
            self.assertEqual(got, ["10.77.7.7"])                    # private answer allowed by rebind-domain-ok
            self.assertEqual(dnsq.resolve_a("host.other.test", ["127.0.0.1"], timeout=3, port=5399), [])
            self.assertNotIn("host.other.test", up.queries)          # never leaked upstream
        finally:
            p.terminate()
            p.wait()
            up.s.close()

    def test_throwaway_dnsmasq_fills_ipset_for_wildcard_domain(self):
        from gpvpn import dnsmasq
        up = FakeDns(5304, {"wild.test": "198.51.100.10", "a.b.wild.test": "198.51.100.11",
                            "other.test": "198.51.100.12"})
        up.start()
        sh("ipset destroy gpvt_set 2>/dev/null; ipset create gpvt_set hash:ip family inet maxelem 1024", check=True)
        text = dnsmasq.render(["wild.test"], ["127.0.0.1"], True, ipset_domains=["wild.test"], ipset_name="gpvt_set")
        text = text.replace("/127.0.0.1\n", "/127.0.0.1#5304\n")
        open(BASE + "/dm3.snippet", "w").write(text)
        open(BASE + "/dm3.conf", "w").write("port=5397\nlisten-address=127.0.0.1\nbind-interfaces\nno-resolv\n"
                                           "no-hosts\nconf-file=%s/dm3.snippet\n" % BASE)
        p = subprocess.Popen(["dnsmasq", "-C", BASE + "/dm3.conf", "-d", "-u", "nobody"], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, universal_newlines=True)
        try:
            time.sleep(1.5)
            self.assertIsNone(p.poll(), "dnsmasq did not start with ipset lines")
            self.assertEqual(dnsq.resolve_a("wild.test", ["127.0.0.1"], timeout=3, port=5397), ["198.51.100.10"])
            self.assertEqual(dnsq.resolve_a("a.b.wild.test", ["127.0.0.1"], timeout=3, port=5397), ["198.51.100.11"])
            members = sh("ipset list gpvt_set")
            self.assertIn("198.51.100.10", members)                  # the domain itself
            self.assertIn("198.51.100.11", members)                  # and any subdomain
            self.assertEqual(dnsq.resolve_a("other.test", ["127.0.0.1"], timeout=3, port=5397), [])
            self.assertNotIn("198.51.100.12", sh("ipset list gpvt_set"))
        finally:
            p.terminate()
            p.wait()
            up.s.close()
            sh("ipset destroy gpvt_set")

    def test_rebind_blocked_without_option(self):
        from gpvpn import dnsmasq
        up = FakeDns(5303, {"host.corp.test": "10.77.7.7"})
        up.start()
        text = dnsmasq.render(["corp.test"], ["127.0.0.1"], False).replace("/127.0.0.1\n", "/127.0.0.1#5303\n")
        open(BASE + "/dm2.snippet", "w").write(text)
        open(BASE + "/dm2.conf", "w").write("port=5398\nlisten-address=127.0.0.1\nbind-interfaces\nno-resolv\n"
                                           "no-hosts\nstop-dns-rebind\nconf-file=%s/dm2.snippet\n" % BASE)
        p = subprocess.Popen(["dnsmasq", "-C", BASE + "/dm2.conf", "-d", "-u", "nobody"], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT)
        try:
            time.sleep(1.5)
            self.assertEqual(dnsq.resolve_a("host.corp.test", ["127.0.0.1"], timeout=3, port=5398), [])
        finally:
            p.terminate()
            p.wait()
            up.s.close()


FAKE_GPCLIENT = r'''#!/opt/bin/python3
import json, os, signal, subprocess, sys, time
args = sys.argv[1:]
open(os.environ["FAKE_ARGS"], "a").write(json.dumps(args) + "\n")
def log(level, msg):
    print(json.dumps({"level": level, "message": msg, "target": "fake", "timestamp": "x"}), flush=True)
log("INFO", "gpclient started: fake")
need_stdin = "--cookie-on-stdin" in args or "--passwd-on-stdin" in args
if need_stdin:
    line = sys.stdin.readline()
    open(os.environ["FAKE_ARGS"], "a").write("STDIN " + line)
    if "BADCOOKIE" in line or "badpass" in line:
        log("ERROR", "Gateway login failed: authentication failed")
        sys.exit(1)
if os.environ.get("FAKE_GATEWAY_SAML"):        # gpclient's own gateway sign-in step, via the gpauth helper
    r = subprocess.run([os.environ["GP_AUTH_BINARY"], "gw.example.test", "--gateway", "--saml-request",
                        "https://idp.example.test/gw?x=1", "--os", "Windows"], stdout=subprocess.PIPE)
    open(os.environ["FAKE_ARGS"], "a").write("GPAUTH rc=%d %s" % (r.returncode, r.stdout.decode()))
    if r.returncode != 0:
        log("ERROR", "gpauth failed: authentication cancelled")
        sys.exit(1)
for a in args:
    if a.startswith("--cookie-cache="):
        open(a.split("=", 1)[1], "w").write("{}")      # a real gpclient stores the refreshed cookie here
script = args[args.index("-s") + 1]
tun = args[args.index("-i") + 1]
open(os.environ["FAKE_ARGS"] + ".pid", "w").write(str(os.getpid()))
subprocess.call(["ip", "tuntap", "add", "dev", tun, "mode", "tun"])
subprocess.call(["ip", "link", "set", tun, "up"])
env = dict(os.environ, reason="connect", TUNDEV=tun, VPNGATEWAY="203.0.113.9", INTERNAL_IP4_ADDRESS="10.77.0.2",
           INTERNAL_IP4_DNS="10.77.0.1", CISCO_DEF_DOMAIN="corp.test", INTERNAL_IP4_MTU="1300")
subprocess.call([script], env=env)
log("INFO", "Connected")
def bye(*a):
    subprocess.call([script], env=dict(env, reason="disconnect"))
    subprocess.call(["ip", "link", "del", tun])
    sys.exit(0)
signal.signal(signal.SIGTERM, bye)
if os.environ.get("FAKE_CRASH_AFTER"):
    time.sleep(float(os.environ["FAKE_CRASH_AFTER"]))
    os.kill(os.getpid(), signal.SIGKILL)
while True:
    time.sleep(0.5)
'''


class SupervisorTests(unittest.TestCase):
    """Real supervisor + real vpnc-script + real SAML/prelogin code against a mock portal and a fake gpclient."""

    @classmethod
    def setUpClass(cls):
        sh("ip link del %s 2>/dev/null" % TUN)
        os.makedirs(os.path.join(paths.VERSIONS, "9.9.9", "bin"), exist_ok=True)
        gp = os.path.join(paths.DATA, "versions", "9.9.9", "bin", "gpclient")
        open(gp, "w").write(FAKE_GPCLIENT)
        os.chmod(gp, 0o755)
        os.symlink("versions/9.9.9", paths.CURRENT)
        with open(paths.VPNC_SCRIPT, "w") as f:
            f.write("#!/bin/sh\nexport PYTHONPATH=%s\nexec %s -m gpvpn script\n" % (PKG_PARENT, PY))
        os.chmod(paths.VPNC_SCRIPT, 0o755)
        with open(paths.GPAUTH, "w") as f:
            f.write("#!/bin/sh\nexport PYTHONPATH=%s\nexec %s -m gpvpn gpauth \"$@\"\n" % (PKG_PARENT, PY))
        os.chmod(paths.GPAUTH, 0o755)
        os.environ["FAKE_ARGS"] = BASE + "/fake_args.txt"
        sh("openssl req -x509 -newkey rsa:2048 -nodes -keyout %s/m.key -out %s/m.crt -days 2 -subj /CN=mock 2>/dev/null"
           % (BASE, BASE))
        here = os.path.dirname(os.path.abspath(__file__))
        cls.portal = subprocess.Popen([PY, os.path.join(here, "mock_portal.py"), BASE + "/m.crt", BASE + "/m.key",
                                       "8445", "--saml", "https://idp.example.test/sso?SAMLRequest=abc"],
                                      stderr=open(BASE + "/mock.log", "w"))
        time.sleep(1.5)

    @classmethod
    def tearDownClass(cls):
        cls.portal.terminate()
        sh("%s -m gpvpn cleanup; ip link del %s 2>/dev/null" % (PY, TUN))

    def setUp(self):
        from gpvpn import ops
        try:
            ops.disconnect()
        except Exception:
            pass
        for p in (paths.COOKIE_CACHE, os.environ["FAKE_ARGS"], paths.STATE):
            try:
                os.unlink(p)
            except OSError:
                pass
        os.environ.pop("FAKE_CRASH_AFTER", None)
        write_cfg(portal="127.0.0.1:8445", ignore_tls_errors=True, cookie_cache="ram",
                  route={"mode": "custom", "include": ["192.0.2.0/24"]}, dns={"domains": ["corp.example.test"]})

    def wait_state(self, want, timeout=30):
        end = time.time() + timeout
        st = None
        while time.time() < end:
            st = state.snapshot()
            if st["state"] in want:
                return st
            time.sleep(0.4)
        self.fail("state %s never reached %s; log:\n%s" % (st and st["state"], want, sh("tail -30 " + paths.LOG)))

    def callback(self):
        html = ("<saml-auth-status>1</saml-auth-status><saml-username>alice</saml-username>"
                "<prelogin-cookie>PRELOGIN0123456789</prelogin-cookie>"
                "<portal-userauthcookie>PORTAL0123456789</portal-userauthcookie>")
        import base64
        return "globalprotectcallback:" + base64.b64encode(html.encode()).decode()

    def test_gateway_saml_second_step(self):
        from gpvpn import ops
        os.environ["FAKE_GATEWAY_SAML"] = "1"
        try:
            st = ops.connect(wait=20)
            self.assertEqual(st["state"], "need_auth", st)
            first_url = st["saml_url"]
            ops.saml_submit(self.callback())
            st = self.wait_state(("need_auth", "connected", "error"))
            self.assertEqual(st["state"], "need_auth", st)       # the gateway asks again
            self.assertIn("gateway", st["message"])
            self.assertNotEqual(st["saml_url"], first_url)
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *a, **k):
                    return None
            try:
                urllib.request.build_opener(NoRedirect).open(st["saml_url"], timeout=5)
                self.fail("expected a redirect")
            except urllib.error.HTTPError as e:
                self.assertEqual(e.headers["Location"], "https://idp.example.test/gw?x=1")
            ops.saml_submit(self.callback())
            self.wait_state(("connected",))
            out = open(os.environ["FAKE_ARGS"]).read()
            self.assertIn("GPAUTH rc=0 ", out)
            self.assertIn('"username":"alice"', out)
        finally:
            os.environ.pop("FAKE_GATEWAY_SAML", None)
            ops.disconnect()

    def test_gateway_saml_disconnect_while_waiting(self):
        from gpvpn import ops
        os.environ["FAKE_GATEWAY_SAML"] = "1"
        try:
            ops.connect(wait=20)
            ops.saml_submit(self.callback())
            self.wait_state(("need_auth",))
            ops.disconnect()
            time.sleep(2.5)
            self.assertEqual(sh("ps w | grep 'gpvpn gpauth' | grep -v grep").strip(), "")
            self.assertEqual(state.snapshot()["state"], "idle")
        finally:
            os.environ.pop("FAKE_GATEWAY_SAML", None)

    def test_saml_flow_end_to_end(self):
        from gpvpn import ops
        st = ops.connect(wait=20)
        self.assertEqual(st["state"], "need_auth", st)
        self.assertEqual(st["auth_kind"], "saml")
        url = st["saml_url"]
        self.assertTrue(url.startswith("http://192.168.50.1:"), url)
        # the LAN listener must bounce the browser to the IdP and nothing else
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        op = urllib.request.build_opener(NoRedirect)
        try:
            op.open(url, timeout=5)
            self.fail("expected a redirect")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 302)
            self.assertEqual(e.headers["Location"], "https://idp.example.test/sso?SAMLRequest=abc")
        with self.assertRaises(urllib.error.HTTPError) as cm:
            op.open(url.rsplit("/", 1)[0] + "/wrongtoken", timeout=5)
        self.assertEqual(cm.exception.code, 404)
        # garbage paste is refused, state unchanged
        from gpvpn.util import GpvpnError
        with self.assertRaises(GpvpnError):
            ops.saml_submit("nonsense")
        self.assertEqual(state.snapshot()["state"], "need_auth")
        ops.saml_submit(self.callback())
        st = self.wait_state(("connected",))
        self.assertEqual(st["ip"], "10.77.0.2")
        self.assertEqual(st["iface"], TUN)
        self.assertIn("192.0.2.0/24", st["routes"])
        self.assertEqual(st["dns"], ["10.77.0.1"])
        self.assertIn("192.0.2.0/24", routes())
        # gpclient was invoked with the right switches and got the cookie JSON on stdin
        lines = open(os.environ["FAKE_ARGS"]).read().splitlines()
        args = json.loads(lines[0])
        self.assertEqual(args[:6], ["--log-format", "json", "--ignore-tls-errors", "--lock-file",
                                    RUN + "/gpclient.lock", "connect"])
        self.assertEqual(args[6], "127.0.0.1:8445")
        for flag in ("--auto-gateway", "--cookie-on-stdin", "--disable-ipv6", "--cookie-cache=" + paths.COOKIE_CACHE):
            self.assertIn(flag, args)
        cookie = json.loads(lines[1][len("STDIN "):])["success"]
        self.assertEqual(cookie["username"], "alice")
        self.assertEqual(cookie["preloginCookie"], "PRELOGIN0123456789")
        # status.json for the page
        doc = json.load(open(paths.STATUS_JSON))
        self.assertEqual(doc["status"]["state"], "connected")
        self.assertIn("config", doc)
        # connected again -> connect is a no-op that reports the state
        self.assertEqual(ops.connect()["state"], "connected")
        # disconnect: everything is undone, supervisor exits
        st = ops.disconnect()
        self.assertEqual(st["state"], "idle", st)
        self.assertNotIn("192.0.2.0/24", routes())
        self.assertNotIn("GPVPN_", sh("iptables-save"))
        self.assertFalse(os.path.exists(paths.DNSMASQ_CONF))
        self.assertFalse(ctl.alive())

    def test_reconnect_after_crash_reuses_cookie_without_new_signin(self):
        from gpvpn import ops
        ops.connect(wait=20)
        ops.saml_submit(self.callback())
        self.wait_state(("connected",))
        # simulate a dropped tunnel: kill the fake gpclient hard (no disconnect script of its own)
        pid = int(open(os.environ["FAKE_ARGS"] + ".pid").read())
        os.kill(pid, signal.SIGKILL)
        st = self.wait_state(("reconnecting",), 20)
        self.assertEqual(st["ip"], "")
        self.assertNotIn("192.0.2.0/24", routes())                  # supervisor cleaned up after the crash
        st = self.wait_state(("connected",), 40)                      # backoff 5 s, then straight back up
        self.assertIn("192.0.2.0/24", routes())
        lines = [l for l in open(os.environ["FAKE_ARGS"]).read().splitlines() if not l.startswith("STDIN")]
        self.assertEqual(len(lines), 2)
        second = json.loads(lines[1])
        self.assertNotIn("--cookie-on-stdin", second)               # cookie cache path, no stdin
        ops.disconnect()

    def test_rejected_cookie_asks_again(self):
        from gpvpn import ops
        ops.connect(wait=20)
        import base64
        bad = "<saml-auth-status>1</saml-auth-status><saml-username>a</saml-username><prelogin-cookie>BADCOOKIE123</prelogin-cookie>"
        ops.saml_submit("globalprotectcallback:" + base64.b64encode(bad.encode()).decode())
        st = self.wait_state(("need_auth",), 30)
        self.assertEqual(st["auth_kind"], "saml")
        self.assertIn("sign-in needed again", st["message"])
        ops.saml_submit(self.callback())
        self.wait_state(("connected",))
        ops.disconnect()

    def test_ntfy_notification_on_reauth(self):
        import base64
        import http.server
        from gpvpn import ops
        got = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                got.append((self.path, self.rfile.read(n).decode(), dict(self.headers)))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            write_cfg(portal="127.0.0.1:8445", ignore_tls_errors=True, cookie_cache="ram",
                      route={"mode": "custom", "include": ["192.0.2.0/24"]},
                      notify={"enabled": True, "url": "http://127.0.0.1:%d" % srv.server_port, "topic": "gp",
                              "token": "tk_e2e"})
            bad = ("<saml-auth-status>1</saml-auth-status><saml-username>a</saml-username>"
                   "<prelogin-cookie>BADCOOKIE123</prelogin-cookie>")
            st = ops.connect(wait=20)
            self.assertEqual(st["state"], "need_auth")
            time.sleep(1.5)
            self.assertEqual(got, [], "first interactive sign-in must not notify")
            ops.saml_submit("globalprotectcallback:" + base64.b64encode(bad.encode()).decode())
            self.wait_state(("need_auth",), 40)                       # re-authentication needed
            end = time.time() + 10
            while not got and time.time() < end:
                time.sleep(0.3)
            self.assertEqual(len(got), 1, got)
            path, body, hdr = got[0]
            self.assertEqual(path, "/gp")
            self.assertIn("re-authentication", body)
            self.assertEqual(hdr["Authorization"], "Bearer tk_e2e")
            self.assertTrue(hdr["Click"].startswith("http://192.168.50.1:"), hdr)
            ops.disconnect()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_rejected_signins_back_off_then_give_up(self):
        from gpvpn import ops
        import base64
        write_cfg(portal="127.0.0.1:8445", ignore_tls_errors=True, cookie_cache="ram", max_retries=2,
                  route={"mode": "custom", "include": ["192.0.2.0/24"]})
        bad = ("<saml-auth-status>1</saml-auth-status><saml-username>a</saml-username>"
               "<prelogin-cookie>BADCOOKIE123</prelogin-cookie>")
        bad = "globalprotectcallback:" + base64.b64encode(bad.encode()).decode()
        ops.connect(wait=20)
        t0 = time.time()
        ops.saml_submit(bad)
        st = self.wait_state(("reconnecting",), 20)                  # backing off before asking again
        self.assertIn("asking again in", st["message"])
        st = self.wait_state(("need_auth",), 30)
        self.assertGreaterEqual(time.time() - t0, 3.5)               # ~5 s +-20 %
        ops.saml_submit(bad)
        st = self.wait_state(("error",), 20)
        self.assertIn("giving up after 2 rejected sign-ins", st["message"])

    def post(self, url, obj):
        req = urllib.request.Request(url, data=json.dumps(obj).encode(), headers={"Content-Type": "text/plain"})
        with urllib.request.urlopen(req, timeout=5) as r:
            self.assertEqual(r.headers["Access-Control-Allow-Origin"], "*")
            return json.loads(r.read().decode())

    def test_malformed_requests_do_not_kill_supervisor(self):
        from gpvpn import ops
        from gpvpn.util import GpvpnError
        st = ops.connect(wait=20)
        self.assertEqual(st["state"], "need_auth")
        for bad in ({"cmd": "password", "user": "bob", "password": 5}, {"cmd": "saml_submit", "text": 5},
                    {"cmd": "saml_submit", "text": ["x"]}, {"cmd": "nope"}, {"cmd": None}):
            with self.assertRaises(GpvpnError):
                ctl.request(bad)
        for raw in (b"[1,2]\n", b"not json\n", b'"str"\n', b"{\n"):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(8)
            s.connect(paths.CTL_SOCK)
            s.sendall(raw)
            self.assertIn(b'"ok": false', s.recv(4096))
            s.close()
        self.assertTrue(ctl.alive())
        self.assertEqual(state.snapshot()["state"], "need_auth")
        ops.saml_submit(self.callback())                               # still fully functional
        self.wait_state(("connected",))
        ops.disconnect()

    def test_direct_post_submit_keeps_secret_off_flash(self):
        from gpvpn import ops
        st = ops.connect(wait=20)
        url = st["submit_url"]
        self.assertTrue(url.endswith("/submit"), url)
        self.assertFalse(self.post(url, {"text": "garbage"})["ok"])
        self.assertFalse(self.post(url, {"text": 5})["ok"])
        self.assertFalse(self.post(url, {"user": "bob", "password": "x"})["ok"])   # not a password sign-in
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(urllib.request.Request(url.rsplit("/", 2)[0] + "/wrong/submit", data=b"{}"), timeout=5)
        self.assertEqual(cm.exception.code, 404)
        self.assertTrue(self.post(url, {"text": self.callback()})["ok"])
        self.wait_state(("connected",))
        self.assertIn("PRELOGIN0123456789", open(os.environ["FAKE_ARGS"]).read())
        ops.disconnect()
        with self.assertRaises(Exception):
            self.post(url, {"text": "x"})                              # listener closed with the sign-in

    def test_sigkilled_supervisor_leaves_nothing_after_cleanup(self):
        from gpvpn import ops
        ops.connect(wait=20)
        ops.saml_submit(self.callback())
        self.wait_state(("connected",))
        gp = int(open(os.environ["FAKE_ARGS"] + ".pid").read())
        os.kill(util.read_pid(paths.SESSION_PID), signal.SIGKILL)       # no chance to clean up
        time.sleep(0.5)
        self.assertFalse(ctl.alive())
        self.assertTrue(util.pid_alive(gp))                             # the orphan keeps the tunnel up
        self.assertIn("192.0.2.0/24", routes())
        self.assertEqual(state.snapshot()["state"], "idle")
        ops.cleanup()
        time.sleep(1)
        self.assertFalse(util.pid_alive(gp))
        self.assertNotIn("192.0.2.0/24", routes())
        self.assertNotIn("GPVPN_", sh("iptables-save"))
        self.assertFalse(os.path.exists(paths.DNSMASQ_CONF))
        self.assertFalse(os.path.exists(paths.GPCLIENT_PID))

    def test_disconnect_while_waiting_for_signin(self):
        from gpvpn import ops
        st = ops.connect(wait=20)
        self.assertEqual(st["state"], "need_auth")
        url = st["saml_url"]
        st = ops.disconnect()
        self.assertEqual(st["state"], "idle")
        with self.assertRaises(Exception):                            # listener is gone
            urllib.request.urlopen(url, timeout=3)

    def test_bad_portal_gives_up_with_error(self):
        from gpvpn import ops
        write_cfg(portal="127.0.0.1:1", ignore_tls_errors=True)
        ops.connect(wait=3)
        st = self.wait_state(("reconnecting", "error"), 30)
        self.assertIn("cannot reach", (st["message"] or "") + sh("tail -5 " + paths.LOG))
        ops.disconnect()

    def test_connect_without_portal_is_a_clean_error(self):
        from gpvpn import ops
        from gpvpn.util import GpvpnError
        write_cfg(portal="")
        with self.assertRaises(GpvpnError):
            ops.connect()

    def test_password_direct_post(self):
        from gpvpn import ops
        here = os.path.dirname(os.path.abspath(__file__))
        p2 = subprocess.Popen([PY, os.path.join(here, "mock_portal.py"), BASE + "/m.crt", BASE + "/m.key", "8447"],
                              stderr=open(BASE + "/mock3.log", "w"))
        time.sleep(1.2)
        try:
            write_cfg(portal="127.0.0.1:8447", ignore_tls_errors=True, user="bob",
                      route={"mode": "custom", "include": ["192.0.2.0/24"]})
            st = ops.connect(wait=20)
            self.assertEqual(st["auth_kind"], "password")
            url = st["submit_url"]
            self.assertFalse(self.post(url, {"user": "bob", "password": ""})["ok"])
            self.assertFalse(self.post(url, {"user": "bob", "password": "a\nb"})["ok"])
            self.assertFalse(self.post(url, {"user": 7, "password": "x"})["ok"])
            self.assertFalse(self.post(url, {"user": "bo'b", "password": "x"})["ok"])
            self.assertTrue(self.post(url, {"user": "", "password": "s3cret"})["ok"])
            self.wait_state(("connected",))
            self.assertEqual(open(os.environ["FAKE_ARGS"]).read().splitlines()[1], "STDIN s3cret")
            ops.disconnect()
        finally:
            p2.terminate()

    def test_password_flow(self):
        from gpvpn import ops
        # a portal that does not offer SAML: second mock without --saml
        here = os.path.dirname(os.path.abspath(__file__))
        p2 = subprocess.Popen([PY, os.path.join(here, "mock_portal.py"), BASE + "/m.crt", BASE + "/m.key", "8446"],
                              stderr=open(BASE + "/mock2.log", "w"))
        time.sleep(1.2)
        try:
            write_cfg(portal="127.0.0.1:8446", ignore_tls_errors=True, user="bob",
                      route={"mode": "custom", "include": ["192.0.2.0/24"]})
            st = ops.connect(wait=20)
            self.assertEqual((st["state"], st["auth_kind"]), ("need_auth", "password"), st)
            ops.password("", "s3cret")                                 # user falls back to the configured one
            self.wait_state(("connected",))
            lines = open(os.environ["FAKE_ARGS"]).read().splitlines()
            args = json.loads(lines[0])
            self.assertIn("--passwd-on-stdin", args)
            self.assertEqual(args[args.index("-u") + 1], "bob")
            self.assertEqual(lines[1], "STDIN s3cret")
            ops.disconnect()
        finally:
            p2.terminate()


def cleanup():
    sh("iptables-save | grep -q GPVPN_ && %s -m gpvpn cleanup" % PY)
    shutil.rmtree(BASE, ignore_errors=True)
    shutil.rmtree(RUN, ignore_errors=True)


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        cleanup()

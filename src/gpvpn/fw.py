"""iptables plumbing for LAN clients that use the tunnel.

Own chains only (GPVPN_*), jumped to from the built-in chains, so the firmware's
firewall-start never has to be edited and teardown cannot hurt other rules:

  filter  FORWARD     -> GPVPN_FWD   accept br0 -> tunnel, and replies back
  nat     POSTROUTING -> GPVPN_NAT   masquerade what leaves through the tunnel
  mangle  FORWARD     -> GPVPN_MSS   clamp TCP MSS to the tunnel's path MTU
  mangle  PREROUTING  -> GPVPN_MARK  (wildcard split-tunnel entries) mark LAN packets whose
                                     destination is in ipset gpvpn_dst, which dnsmasq fills with
                                     the answers for the wildcard domains; two ip rules then send
                                     marked packets into routing table 106 (default via the tunnel)
                                     unless a more specific route in the main table exists

ensure() is idempotent; the supervisor calls it every ~30 s because the
firmware rebuilds its tables on WAN/firewall events.
"""
import time

from . import util
from .util import log

IPT = "iptables"
LAN_IF = "br0"
CHAINS = (("filter", "FORWARD", "GPVPN_FWD"), ("nat", "POSTROUTING", "GPVPN_NAT"),
          ("mangle", "FORWARD", "GPVPN_MSS"), ("mangle", "PREROUTING", "GPVPN_MARK"))
WILD_SET = "gpvpn_dst"
WILD_MARK = "0x6a0000/0xff0000"          # bits 16-23; the firmware and WireGuard use other bits
WILD_TABLE = "106"
WILD_PREFS = ("6900", "6901")            # after the firmware's "to <subnet> lookup main" rules (90)


def _ipt(table, *args):
    """iptables 1.4.15 here has no -w lock: retry when the kernel table is busy."""
    for i in range(5):
        p = util.run([IPT, "-t", table] + list(args), timeout=20)
        if p.returncode == 0 or "Resource temporarily unavailable" not in p.stdout:
            return p
        time.sleep(0.2 * (i + 1))
    return p


def _chain(table, parent, chain, rules):
    _ipt(table, "-N", chain)                          # exists already -> harmless error
    _ipt(table, "-F", chain)
    for r in rules:
        p = _ipt(table, "-A", chain, *r)
        if p.returncode != 0:
            log("iptables -t %s -A %s %s: %s", table, chain, " ".join(r), p.stdout.strip())
    if _ipt(table, "-C", parent, "-j", chain).returncode != 0:
        _ipt(table, "-I", parent, "1", "-j", chain)


def ensure(tun, nat=True, lan_sources=(), mss=True, wild=False):
    srcs = list(lan_sources) or [None]
    fwd, post = [], []
    for s in srcs:
        pre = ["-s", s] if s else []
        fwd.append(["-i", LAN_IF, "-o", tun] + pre + ["-j", "ACCEPT"])
        post.append(pre + ["-o", tun, "-j", "MASQUERADE"])
    fwd.append(["-i", tun, "-o", LAN_IF, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"])
    _chain("filter", "FORWARD", "GPVPN_FWD", fwd)
    if nat:
        _chain("nat", "POSTROUTING", "GPVPN_NAT", post)
    else:
        _drop("nat", "POSTROUTING", "GPVPN_NAT")
    if mss:
        _chain("mangle", "FORWARD", "GPVPN_MSS",
               [["-o", tun, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"]])
    else:
        _drop("mangle", "FORWARD", "GPVPN_MSS")
    if wild:
        ensure_wild(tun, lan_sources)
    try:                                              # loose reverse-path check for asymmetric corp routing
        with open("/proc/sys/net/ipv4/conf/%s/rp_filter" % tun, "w") as f:
            f.write("2")
    except OSError:
        pass


def _ip(*args):
    return util.run(["ip"] + list(args), timeout=20)


def _rules():
    return _ip("rule", "show").stdout


def ensure_wild(tun, lan_sources=()):
    """ipset + mark chain + policy routing for wildcard domains. Idempotent; never empties the set."""
    p = util.run(["ipset", "create", WILD_SET, "hash:ip", "family", "inet", "maxelem", "65536", "-exist"],
                 timeout=20)
    if p.returncode != 0:
        log("ipset create failed: %s", p.stdout.strip())
    rules = []
    for s in (list(lan_sources) or [None]):
        rules.append(["-i", LAN_IF] + (["-s", s] if s else []) +
                     ["-m", "set", "--match-set", WILD_SET, "dst", "-j", "MARK", "--set-xmark", WILD_MARK])
    _chain("mangle", "PREROUTING", "GPVPN_MARK", rules)
    r = _ip("route", "replace", "default", "dev", tun, "table", WILD_TABLE)
    if r.returncode != 0:
        log("ip route replace table %s: %s", WILD_TABLE, r.stdout.strip())
    have = _rules()
    if not any(l.startswith(WILD_PREFS[0] + ":") for l in have.splitlines()):
        # honour every more specific route the router already has (LAN, WireGuard, ...)
        _ip("rule", "add", "pref", WILD_PREFS[0], "fwmark", WILD_MARK, "lookup", "main", "suppress_prefixlength", "0")
    if not any(l.startswith(WILD_PREFS[1] + ":") for l in have.splitlines()):
        _ip("rule", "add", "pref", WILD_PREFS[1], "fwmark", WILD_MARK, "lookup", WILD_TABLE)


def wild_teardown():
    for pref in WILD_PREFS:
        for _ in range(4):
            if _ip("rule", "del", "pref", pref).returncode != 0:
                break
    _ip("route", "flush", "table", WILD_TABLE)
    _drop("mangle", "PREROUTING", "GPVPN_MARK")
    util.run(["ipset", "destroy", WILD_SET], timeout=20)


def _drop(table, parent, chain):
    while _ipt(table, "-D", parent, "-j", chain).returncode == 0:
        pass
    _ipt(table, "-F", chain)
    _ipt(table, "-X", chain)


def teardown():
    for table, parent, chain in CHAINS:
        if chain != "GPVPN_MARK":
            _drop(table, parent, chain)
    wild_teardown()


def present(nat=True, mss=True, wild=False):
    """All wanted chains still hooked in and populated (firmware flushes can remove them)."""
    for table, parent, chain in CHAINS:
        if (chain == "GPVPN_NAT" and not nat) or (chain == "GPVPN_MSS" and not mss) \
                or (chain == "GPVPN_MARK" and not wild):
            continue
        if _ipt(table, "-C", parent, "-j", chain).returncode != 0:
            return False
        if "-A " + chain not in _ipt(table, "-S", chain).stdout:
            return False
    if wild:
        have = _rules()
        if not all(any(l.startswith(p + ":") for l in have.splitlines()) for p in WILD_PREFS):
            return False
        if util.run(["ipset", "list", "-n", WILD_SET], timeout=20).returncode != 0:
            return False
    return True

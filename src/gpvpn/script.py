"""vpnc-script replacement, run by gpclient (libopenconnect) on tunnel events.

Environment (set by openconnect): reason, TUNDEV, VPNGATEWAY, INTERNAL_IP4_*,
CISCO_DEF_DOMAIN, CISCO_SPLIT_INC_*. Everything done here is recorded in
applied.json *as it happens*, so disconnect (or `gpvpn cleanup` after a crash)
can undo exactly that and nothing else.

It never writes /etc/hosts and never edits firmware files. DNS is delegated to
a dnsmasq conf-file (dnsmasq.py); the supervisor restarts dnsmasq afterwards.
"""
import ipaddress
import os
import re
import sys

from . import config, ctl, dnsmasq, dnsq, fw, netplan, paths, util
from .util import GpvpnError, log

IP = "ip"


def sh(*cmd, ok=False):
    p = util.run(list(cmd), timeout=30)
    if p.returncode != 0 and not ok:
        log("FAIL %s -> %s", " ".join(cmd), p.stdout.strip()[:300])
    return p


class Applied:
    """Journal of changes. Saved after every step."""

    def __init__(self, data=None):
        self.d = data or {"iface": "", "ip": "", "routes": [], "dnsmasq": False, "firewall": False,
                          "gateway_pin": None, "dns": [], "warnings": [], "wild": []}

    def save(self):
        util.write_json(paths.APPLIED, self.d)

    @staticmethod
    def load():
        d = util.read_json(paths.APPLIED)
        return Applied(d) if d else None


# ------------------------------------------------------------------ discovery
def existing_routes(tun):
    """Prefixes already routed by something other than our tunnel (no default)."""
    out = []
    p = sh(IP, "-4", "route", "show", "table", "main", ok=True)
    for line in p.stdout.splitlines():
        parts = line.split()
        if not parts or parts[0] in ("default", "unreachable", "blackhole", "prohibit", "broadcast",
                                     "local", "throw"):
            continue
        if "dev" in parts and parts[parts.index("dev") + 1] == tun:
            continue
        try:
            n = netplan.net(parts[0])
        except ValueError:
            continue
        if n.prefixlen > 0:
            out.append(n)
    return out


def path_to(addr, tun):
    """('via X dev D') argument list for how `addr` is reached *without* the tunnel."""
    p = sh(IP, "-4", "route", "get", addr, ok=True)
    m = re.search(r"^\S+(?: via (\S+))? dev (\S+)", p.stdout.strip().splitlines()[0] if p.stdout.strip() else "")
    if not m or m.group(2) == tun:
        return None
    args = []
    if m.group(1):
        args += ["via", m.group(1)]
    return args + ["dev", m.group(2)]


# --------------------------------------------------------------------- events
def env_netmasklen(env):
    ml = env.get("INTERNAL_IP4_NETMASKLEN")
    if ml:
        return int(ml)
    mask = env.get("INTERNAL_IP4_NETMASK")
    return ipaddress.IPv4Network("0.0.0.0/" + mask).prefixlen if mask else 32


def connect(env):
    cfg = config.load()
    r, d = cfg["route"], cfg["dns"]
    tun = env.get("TUNDEV") or cfg["tun"]
    ip = env.get("INTERNAL_IP4_ADDRESS", "")
    gw = env.get("VPNGATEWAY", "")
    if not ip:
        raise GpvpnError("gateway pushed no internal address")
    if Applied.load():                      # a connect without a disconnect: undo the earlier one first
        disconnect()
    ap = Applied()
    ap.d.update(iface=tun, ip=ip)
    ap.save()
    warn = ap.d["warnings"]

    mtu = int(env.get("INTERNAL_IP4_MTU") or 0) or cfg["mtu"] or 1400
    sh(IP, "link", "set", "dev", tun, "up", "mtu", str(mtu))
    sh(IP, "addr", "replace", ip + "/32", "dev", tun)

    # --- path to the gateway must stay outside the tunnel (needed in full mode, and
    #     whenever an included prefix happens to cover the gateway's address)
    orig_gw = path_to(gw, tun) if gw else None

    # --- which prefixes
    pushed = netplan.pushed_routes(env)
    literal = [x for x in r["include"] if re.fullmatch(r"[0-9./]+", x)]
    wild = [x[2:] for x in r["include"] if x.startswith("*.")]
    names = [x for x in r["include"] if x not in literal and not x.startswith("*.")]
    dns_servers = d["servers"] or env.get("INTERNAL_IP4_DNS", "").split()
    dns_servers = [s for s in dns_servers if config._is_ip(s)]

    # hostnames in `include` are resolved through the VPN DNS, so that DNS must
    # be reachable first: give each DNS server a /32 host route, then resolve.
    existing = existing_routes(tun)
    dns_nets, usable = [], []
    for s in dns_servers:
        n = netplan.net(s + "/32")
        ok, skipped = netplan.conflicts([n], existing)
        if skipped and not r["allow_conflicts"]:
            warn.append("DNS server %s ignored: not reachable through the VPN (%s)" % (s, skipped[0][1]))
            continue
        dns_nets.append(n)
        usable.append(s)
    dns_servers = usable                    # only servers we can really reach through the tunnel
    ap.d["dns"] = dns_servers
    resolved = []
    if names:
        for n in dns_nets:
            _add_route(ap, n, ["dev", tun], existing_check=False)
        for name in names:
            got = dnsq.resolve_a(name, dns_servers)
            if not got:
                warn.append("could not resolve %s through the VPN DNS" % name)
            resolved += [a + "/32" for a in got]

    routes, full = netplan.plan(r["mode"], pushed, literal + resolved, r["exclude"])
    if not routes:
        warn.append("no routes selected (mode %s): nothing is sent through the tunnel" % r["mode"])
    if full or (gw and netplan.covered(gw, routes)):
        if orig_gw and gw:
            if sh(IP, "route", "add", gw + "/32", *orig_gw, ok=True).returncode == 0:
                ap.d["gateway_pin"] = [gw + "/32"] + orig_gw
                ap.save()
        else:
            warn.append("cannot pin the route to the VPN gateway %s" % gw)
    carve = netplan.carve_outs(routes, r["exclude"])
    for e in carve:
        via = path_to(str(e.network_address + (1 if e.num_addresses > 2 else 0)), tun)
        if via and sh(IP, "route", "add", str(e), *via, ok=True).returncode == 0:
            ap.d["routes"].append([str(e)] + via)
            ap.save()
    ok, skipped = netplan.conflicts(routes, existing_routes(tun), r["allow_conflicts"])
    for n, why in skipped:
        warn.append("route %s skipped: %s" % (n, why))
    for n in ok:
        _add_route(ap, n, ["dev", tun])
    for n in dns_nets:                      # DNS hosts not covered by a route yet
        if not any(n.subnet_of(x) for x in ok):
            _add_route(ap, n, ["dev", tun])
    ap.save()

    # --- wildcard entries: resolved through the VPN DNS as clients ask (dnsmasq ipset) and routed
    #     by mark; they need the DNS forwarding below, so they are dropped with a warning without it
    if wild:
        if r["mode"] not in ("custom", "both"):
            warn.append("wildcard include entries are used only in mode custom/both - ignored")
            wild = []
        elif not (d["enabled"] and dns_servers):
            warn.append("wildcard include entries need dns.enabled and a reachable VPN DNS server - ignored")
            wild = []
    ap.d["wild"] = wild
    ap.save()

    # --- DNS through dnsmasq
    changed = False
    if d["enabled"] and dns_servers:
        domains = []
        for x in [config.bare_domain(y) for y in d["domains"]] + wild:    # "*.x" and "x" mean the same to dnsmasq
            if x not in domains:
                domains.append(x)
        pd = env.get("CISCO_DEF_DOMAIN", "").strip().lower()
        if d["use_pushed_domain"] and pd and config.is_domain(pd) and pd not in domains:
            domains.append(pd)
        if domains:
            changed = dnsmasq.write(domains, dns_servers, d["rebind_ok"], ipset_domains=wild)
            ap.d["dnsmasq"] = True
            ap.d["dns_domains"] = domains
            ap.save()
        else:
            warn.append("dns.domains is empty: nothing is forwarded to the VPN DNS")

    # --- LAN clients through the tunnel
    fw.ensure(tun, nat=r["nat"], lan_sources=r["lan_sources"], mss=r["mss_clamp"], wild=bool(wild))
    ap.d["firewall"] = True
    ap.save()

    shown = [str(n) for n in ok] + [x[0] for x in ap.d["routes"] if x[0] not in [str(n) for n in ok]]
    shown += ["*." + w + " (dynamic)" for w in wild]
    _notify({"reason": "connect", "iface": tun, "ip": ip, "dns": dns_servers, "routes": shown,
             "warnings": warn, "dnsmasq_changed": changed, "gateway": gw})
    log("connected: %s %s routes=%d dns=%s warnings=%d", tun, ip, len(ok), dns_servers, len(warn))


def _add_route(ap, n, via, existing_check=True):
    p = sh(IP, "route", "add", str(n), *via, ok=True)
    if p.returncode == 0:
        ap.d["routes"].append([str(n)] + via)
        ap.save()
    elif "File exists" not in p.stdout:
        ap.d["warnings"].append("route %s failed: %s" % (n, p.stdout.strip()[:120]))
    return p.returncode == 0


def disconnect(env=None):
    """Undo everything recorded in applied.json. Safe to call repeatedly."""
    ap = Applied.load()
    changed = False
    if ap:
        for rt in reversed(ap.d.get("routes", [])):
            sh(IP, "route", "del", *rt, ok=True)
        if ap.d.get("gateway_pin"):
            sh(IP, "route", "del", *ap.d["gateway_pin"], ok=True)
        if ap.d.get("iface"):
            sh(IP, "addr", "flush", "dev", ap.d["iface"], ok=True)
    fw.teardown()
    changed = dnsmasq.remove() or changed
    try:
        os.unlink(paths.APPLIED)
    except FileNotFoundError:
        pass
    return changed


def _notify(msg):
    msg = dict(msg, cmd="script")
    try:
        ctl.request(msg, timeout=5)
    except GpvpnError as e:
        log("supervisor not told (%s)", e)


def main(env=None):
    env = env if env is not None else os.environ
    reason = env.get("reason", "")
    log("vpnc-script reason=%s", reason)
    try:
        if reason == "connect":
            connect(env)
        elif reason == "disconnect":
            changed = disconnect(env)
            _notify({"reason": "disconnect", "dnsmasq_changed": changed})
        elif reason in ("reconnect", "attempt-reconnect"):
            _notify({"reason": reason})
        # pre-init and unknown reasons: nothing to do
    except GpvpnError as e:
        log("vpnc-script %s failed: %s", reason, e)
        if reason == "connect":
            disconnect()
            return 1
    except Exception as e:                    # noqa - never crash silently inside openconnect
        log("vpnc-script %s crashed: %r", reason, e)
        if reason == "connect":
            disconnect()
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

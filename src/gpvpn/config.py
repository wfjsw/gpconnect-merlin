"""Configuration: defaults, strict validation, dotted-path get/set.

The config is the only thing a user (or the web page) can influence, and parts
of it end up in a dnsmasq config file, iptables arguments and a command line,
so every field is validated against a whitelist grammar before it is stored.
Nothing here ever holds a password or a cookie.
"""
import copy
import ipaddress
import os
import re

from . import paths, util
from .util import GpvpnError

DEFAULTS = {
    "portal": "",                 # GlobalProtect portal host[:port] (or gateway, see connect_as)
    "connect_as": "portal",       # portal | gateway
    "gateway": "",                # preferred gateway name/address (-g); "" = automatic
    "user": "",                   # default username when the portal asks for a password
    "os": "Linux",                # profile presented to the portal: Linux | Windows | Mac
    "client_version": "",
    "hip": False,
    "ignore_tls_errors": False,
    "legacy_tls": False,                 # old portals (PAN-OS) without secure renegotiation; set automatically
    "saml_browser": "external",   # external: portal ends with a globalprotectcallback: link (launches a locally
                                  # installed GP client!); embedded: final page shows the result as text/comment
    "no_dtls": False,
    "mtu": 0,                     # 0 = let the gateway decide
    "reconnect": True,            # keep the tunnel up, re-auth only if the cookie expired
    "reconnect_timeout": 300,
    "max_retries": 5,             # consecutive failed attempts / rejected sign-ins before giving up (0 = never)
    "autostart": False,           # connect on boot (needs a usable cookie or password auth)
    "cookie_cache": "ram",        # off | ram | disk: remember the portal cookie so reconnects/boot need no new SAML
    "tun": "gp0",
    "route": {
        # custom: only `include`; pushed: what the gateway pushes; both: union;
        # full: everything except `exclude`
        "mode": "custom",
        "include": [],            # CIDR | IPv4 | hostname (resolved through the VPN DNS)
        "exclude": [],            # CIDR | IPv4 (kept off the tunnel in full/pushed modes)
        "nat": True,              # masquerade LAN clients going into the tunnel
        "lan_sources": [],        # [] = every br0 client; else only these CIDRs
        "mss_clamp": True,
        "allow_conflicts": False, # allow routes overlapping existing non-VPN routes (wireguard...)
    },
    "notify": {                   # ntfy (own server): tell the admin when a sign-in is needed
        "enabled": False,
        "url": "",                # https://ntfy.example.com (no topic)
        "topic": "",
        "token": "",              # optional access token (page: write-only field; CLI: gpvpn config set notify.token tk_...)
        "events": "reauth",       # reauth: sign-in needed again / unattended start; all: every sign-in prompt
        "priority": "high",       # min | low | default | high | max
        "include_link": True,     # put the (LAN-only, one-time) sign-in link in the message
        "insecure_tls": False,    # self-signed ntfy server
    },
    "dns": {
        "enabled": True,
        "domains": [],            # forwarded to the VPN DNS while connected (suffix match)
        "servers": [],            # override; [] = what the gateway pushes
        "use_pushed_domain": True,
        "rebind_ok": True,        # corp names answer with private IPs: allow them
    },
}

ENUMS = {
    "connect_as": ("portal", "gateway"),
    "cookie_cache": ("off", "ram", "disk"),
    "os": ("Linux", "Windows", "Mac"),
    "saml_browser": ("external", "embedded"),
}
ROUTE_MODES = ("custom", "pushed", "both", "full")

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)\Z")
_HOSTPORT = re.compile(r"^[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?\Z")
_NTFY_URL = re.compile(r"^https?://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?\Z")
_NTFY_TOPIC = re.compile(r"^[A-Za-z0-9_-]{1,64}\Z")
_NTFY_TOKEN = re.compile(r"^[A-Za-z0-9_.~-]{1,200}\Z")
_USER = re.compile(r"^[^\s\x00-\x1f\x7f'\"\\;|&$`<>]{1,128}\Z")
_VERSION = re.compile(r"^[0-9][0-9A-Za-z._-]{0,31}\Z")
_IFNAME = re.compile(r"^[a-z][a-z0-9_]{0,10}\Z")
RESERVED_IFACES = ("lo", "br0", "eth0", "eth1", "eth2", "eth3", "eth4", "eth5")


def is_domain(s):
    """DNS name (no trailing dot). Reverse zones like 10.in-addr.arpa are accepted."""
    s = s.lower()
    if not s or len(s) > 253 or s.startswith(".") or s.endswith("."):
        return False
    return all(_LABEL.match(p) for p in s.split("."))


def is_host(s):
    return bool(_HOSTPORT.match(s)) and (is_domain(s.split(":")[0]) or _is_ip(s.split(":")[0]))


def _is_ip(s):
    try:
        ipaddress.IPv4Address(s)
        return True
    except ValueError:
        return False


def norm_net(s, what):
    """'10.0.0.0/8' | '10.1.2.3' -> canonical 'a.b.c.d/len'; refuses non-IPv4 and 0/0."""
    s = str(s).strip()
    try:
        n = ipaddress.IPv4Network(s if "/" in s else s + "/32", strict=False)
    except ValueError as e:
        raise GpvpnError("%s: %r is not an IPv4 address or CIDR" % (what, s)) from e
    return str(n)


def _bool(v, what):
    if isinstance(v, bool):
        return v
    raise GpvpnError("%s must be true or false" % what)


def _int(v, what, lo, hi):
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise GpvpnError("%s must be an integer %d..%d" % (what, lo, hi))
    return v


def _str_list(v, what, item, maxn=64):
    if not isinstance(v, list) or len(v) > maxn:
        raise GpvpnError("%s must be a list (max %d)" % (what, maxn))
    out = []
    for x in v:
        if not isinstance(x, str):
            raise GpvpnError("%s: entries must be strings" % what)
        y = item(x.strip())
        if y not in out:
            out.append(y)
    return out


def _include_item(x):
    if re.fullmatch(r"[0-9./]+", x):
        n = norm_net(x, "route.include")
        if n == "0.0.0.0/0":
            raise GpvpnError('route.include: 0.0.0.0/0 is not allowed here, use mode "full"')
        return n
    if x.startswith("*."):                      # wildcard: the domain and all its subdomains
        if is_domain(x[2:].lower()):
            return "*." + x[2:].lower()
    elif is_domain(x.lower()):
        return x.lower()
    raise GpvpnError("route.include: %r is not a CIDR, IPv4 address, hostname or *.wildcard domain" % x)


def _exclude_item(x):
    return norm_net(x, "route.exclude")


def bare_domain(x):
    """'*.corp.example.com' -> 'corp.example.com' (dnsmasq's server=/dom/ already covers subdomains)."""
    return x[2:] if x.startswith("*.") else x


def _domain_item(x):
    x = x.lower()
    if not is_domain(bare_domain(x)):
        raise GpvpnError("dns.domains: %r is not a valid domain (or *.wildcard domain)" % x)
    return x


def _dns_server_item(x):
    if not _is_ip(x):
        raise GpvpnError("dns.servers: %r is not an IPv4 address" % x)
    return x


def validate(cfg):
    """Return a fully normalised copy of cfg (missing keys -> defaults) or raise."""
    if not isinstance(cfg, dict):
        raise GpvpnError("config must be an object")
    out = copy.deepcopy(DEFAULTS)
    known = set(DEFAULTS)
    for k in cfg:
        if k not in known:
            raise GpvpnError("unknown setting %r" % k)
    for k, dv in DEFAULTS.items():
        if k not in cfg:
            continue
        v = cfg[k]
        if isinstance(dv, dict):
            if not isinstance(v, dict):
                raise GpvpnError("%s must be an object" % k)
            for sk in v:
                if sk not in dv:
                    raise GpvpnError("unknown setting %s.%s" % (k, sk))
            out[k].update(v)
        else:
            out[k] = v

    portal = out["portal"]
    if not isinstance(portal, str) or (portal.strip() and not is_host(portal.strip())):
        raise GpvpnError("portal must be a host name or IPv4 address, optionally :port")
    out["portal"] = portal.strip()
    for k, vals in ENUMS.items():
        if out[k] not in vals:
            raise GpvpnError("%s must be one of %s" % (k, ", ".join(vals)))
    gw = out["gateway"]
    if not isinstance(gw, str) or (gw.strip() and not is_host(gw.strip())):
        raise GpvpnError("gateway must be a host name/address (optionally :port) or empty")
    out["gateway"] = gw.strip()
    u = out["user"]
    if not isinstance(u, str) or (u and not _USER.match(u)):
        raise GpvpnError("user contains characters that are not allowed")
    cv = out["client_version"]
    if not isinstance(cv, str) or (cv and not _VERSION.match(cv)):
        raise GpvpnError("client_version must look like 6.3.3-619")
    for k in ("hip", "ignore_tls_errors", "legacy_tls", "no_dtls", "reconnect", "autostart"):
        out[k] = _bool(out[k], k)
    out["mtu"] = _int(out["mtu"], "mtu", 0, 9000)
    if out["mtu"] and out["mtu"] < 576:
        raise GpvpnError("mtu must be 0 or 576..9000")
    out["reconnect_timeout"] = _int(out["reconnect_timeout"], "reconnect_timeout", 0, 86400)
    out["max_retries"] = _int(out["max_retries"], "max_retries", 0, 1000)
    t = out["tun"]
    if not isinstance(t, str) or not _IFNAME.match(t) or t in RESERVED_IFACES \
            or not re.match(r"^(gp|vpn)[a-z0-9_]*\Z", t):
        raise GpvpnError("tun must be a dedicated interface name starting with gp or vpn, such as gp0")

    r = out["route"]
    if r["mode"] not in ROUTE_MODES:
        raise GpvpnError("route.mode must be one of %s" % ", ".join(ROUTE_MODES))
    r["include"] = _str_list(r["include"], "route.include", _include_item, 256)
    r["exclude"] = _str_list(r["exclude"], "route.exclude", _exclude_item, 256)
    r["lan_sources"] = _str_list(r["lan_sources"], "route.lan_sources",
                                 lambda x: norm_net(x, "route.lan_sources"), 32)
    for k in ("nat", "mss_clamp", "allow_conflicts"):
        r[k] = _bool(r[k], "route." + k)

    nt = out["notify"]
    for k in ("enabled", "include_link", "insecure_tls"):
        nt[k] = _bool(nt[k], "notify." + k)
    if nt["events"] not in ("reauth", "all"):
        raise GpvpnError("notify.events must be reauth or all")
    if nt["priority"] not in ("min", "low", "default", "high", "max"):
        raise GpvpnError("notify.priority must be min, low, default, high or max")
    if not isinstance(nt["url"], str) or (nt["url"].strip() and not _NTFY_URL.match(nt["url"].strip())):
        raise GpvpnError("notify.url must look like https://ntfy.example.com (http/https, no query)")
    nt["url"] = nt["url"].strip().rstrip("/")
    if not isinstance(nt["topic"], str) or (nt["topic"] and not _NTFY_TOPIC.match(nt["topic"])):
        raise GpvpnError("notify.topic: 1-64 letters, digits, - or _")
    if not isinstance(nt["token"], str) or (nt["token"] and not _NTFY_TOKEN.match(nt["token"])):
        raise GpvpnError("notify.token contains characters that are not allowed")
    if nt["enabled"] and not (nt["url"] and nt["topic"]):
        raise GpvpnError("notify.enabled needs notify.url and notify.topic")

    d = out["dns"]
    d["enabled"] = _bool(d["enabled"], "dns.enabled")
    d["use_pushed_domain"] = _bool(d["use_pushed_domain"], "dns.use_pushed_domain")
    d["rebind_ok"] = _bool(d["rebind_ok"], "dns.rebind_ok")
    d["domains"] = _str_list(d["domains"], "dns.domains", _domain_item, 256)
    d["servers"] = _str_list(d["servers"], "dns.servers", _dns_server_item, 4)
    return out


# ---------------------------------------------------------------- persistence
def load():
    """Config as stored; a missing/corrupt file yields the defaults."""
    raw = util.read_json(paths.CONFIG, {})
    if isinstance(raw, dict):
        # a setting this code version does not know (file written by a newer/older version)
        # is ignored, not a reason to throw the whole config away
        raw = {k: v for k, v in raw.items() if k in DEFAULTS}
        for k, dv in DEFAULTS.items():
            if isinstance(dv, dict) and isinstance(raw.get(k), dict):
                raw[k] = {sk: sv for sk, sv in raw[k].items() if sk in dv}
    try:
        return validate(raw)
    except GpvpnError as e:
        util.log("config.json invalid (%s) - using defaults for this run (file kept as .invalid)", e)
        try:
            import shutil
            shutil.copyfile(paths.CONFIG, paths.CONFIG + ".invalid")
            os.chmod(paths.CONFIG + ".invalid", 0o600)
        except OSError:
            pass
        return validate({})


def save(cfg):
    cfg = validate(cfg)
    util.write_json(paths.CONFIG, cfg, 0o600)
    return cfg


def _walk(cfg, dotted):
    parts = dotted.split(".")
    node = cfg
    for p in parts[:-1]:
        if not isinstance(node, dict) or p not in node:
            raise GpvpnError("no such setting: %s" % dotted)
        node = node[p]
    if not isinstance(node, dict) or parts[-1] not in node:
        raise GpvpnError("no such setting: %s" % dotted)
    return node, parts[-1]


def get(dotted, cfg=None):
    cfg = cfg if cfg is not None else load()
    node, k = _walk(cfg, dotted)
    return node[k]


def parse_value(raw, like):
    """Turn a CLI string into the type of the existing value."""
    if isinstance(like, bool):
        if raw.lower() in ("1", "true", "yes", "on"):
            return True
        if raw.lower() in ("0", "false", "no", "off"):
            return False
        raise GpvpnError("expected true/false")
    if isinstance(like, int):
        try:
            return int(raw)
        except ValueError as e:
            raise GpvpnError("expected a number") from e
    if isinstance(like, list):
        return [x for x in re.split(r"[\s,]+", raw.strip()) if x]
    return raw


def set_value(dotted, value, cfg=None):
    cfg = copy.deepcopy(cfg if cfg is not None else load())
    node, k = _walk(cfg, dotted)
    if isinstance(DEFAULTS_AT(dotted), dict):
        raise GpvpnError("%s is a group; set its fields" % dotted)
    node[k] = parse_value(value, node[k]) if isinstance(value, str) else value
    return validate(cfg)


def DEFAULTS_AT(dotted):
    node = DEFAULTS
    for p in dotted.split("."):
        node = node[p]
    return node


def public_view(cfg):
    """What the web page may see: the config without the ntfy token (only whether one is set)."""
    out = copy.deepcopy(cfg)
    out["notify"]["token_set"] = bool(out["notify"].get("token"))
    out["notify"]["token"] = ""
    return out

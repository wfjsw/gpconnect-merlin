"""Pure routing logic: decide which prefixes go into the tunnel.

Nothing in here touches the system, so it can be unit-tested anywhere. The
vpnc-script (script.py) feeds it the gateway's pushed split routes, the
configured include/exclude lists and the router's existing routes.
"""
import ipaddress

from .util import GpvpnError


def net(s):
    return ipaddress.IPv4Network(s, strict=False)


def pushed_routes(env):
    """Split-include prefixes from the vpnc-script environment (CISCO_SPLIT_INC_*)."""
    out = []
    try:
        n = int(env.get("CISCO_SPLIT_INC", "0") or 0)
    except ValueError:
        n = 0
    for i in range(min(n, 4096)):
        addr = env.get("CISCO_SPLIT_INC_%d_ADDR" % i)
        ml = env.get("CISCO_SPLIT_INC_%d_MASKLEN" % i)
        if not addr:
            continue
        try:
            out.append(net("%s/%s" % (addr, ml if ml not in (None, "") else
                                      env.get("CISCO_SPLIT_INC_%d_MASK" % i, "32"))))
        except ValueError:
            continue
    return out


def collapse(nets):
    return list(ipaddress.collapse_addresses(nets))


def plan(mode, pushed, include, exclude):
    """Return (routes, full) where routes are IPv4Network objects to send into the
    tunnel and full says the default route is taken. A default is always installed
    as 0.0.0.0/1 + 128.0.0.0/1 so the router's own default route is never replaced.

    exclude entries never go into the tunnel: a more specific carve-out route over
    the original path is added by the caller (see carve_outs)."""
    include = [net(x) for x in include]
    pushed = list(pushed)
    if mode == "custom":
        routes = include
    elif mode == "pushed":
        routes = pushed
    elif mode == "both":
        routes = pushed + include
    elif mode == "full":
        routes = [net("0.0.0.0/1"), net("128.0.0.0/1")] + include
    else:
        raise GpvpnError("bad route mode %r" % mode)
    routes = collapse(routes)
    routes = [h for r in routes for h in (r.subnets(prefixlen_diff=1) if r.prefixlen == 0 else [r])]
    excl = [net(x) for x in exclude]
    # a prefix that lies completely inside an exclusion is simply not routed
    routes = [r for r in routes if not any(r.subnet_of(e) for e in excl)]
    halves = {str(net("0.0.0.0/1")), str(net("128.0.0.0/1"))}
    return routes, halves <= {str(r) for r in routes}


def carve_outs(routes, exclude):
    """Exclusions that sit inside a routed prefix and therefore need an explicit
    route over the original path."""
    out = []
    for e in (net(x) for x in exclude):
        if any(e.subnet_of(r) and e != r for r in routes) and e not in out:
            out.append(e)
    return out


def conflicts(candidates, existing, allow_more_specific=False):
    """Split candidates into (ok, skipped[(net, reason)]).

    existing: IPv4Networks already routed by something else than the tunnel
    (connected LAN, WireGuard, WARP, static routes) - default route excluded.
    A candidate equal to an existing prefix would shadow it; a more specific
    one would steal part of its traffic. Less specific ones are harmless:
    the existing, longer prefix keeps winning."""
    ok, skipped = [], []
    for c in candidates:
        why = None
        for e in existing:
            if c == e:
                why = "same prefix as existing route %s" % e
                break
            if c.subnet_of(e) and not allow_more_specific:
                why = "inside existing route %s (would take over its traffic)" % e
                break
        if why:
            skipped.append((c, why))
        else:
            ok.append(c)
    return ok, skipped


def covered(addr, nets):
    a = ipaddress.IPv4Address(addr)
    return any(a in n for n in nets)

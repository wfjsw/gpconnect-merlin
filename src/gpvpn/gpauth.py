"""`gpauth` stand-in: lets gpclient's own SAML step (the gateway sign-in that follows the portal
sign-in) use the same LAN link + paste flow as the first one.

gpclient runs  gpauth <server> [--gateway] --saml-request <redirect-url | POST-binding html> ...
and reads the result JSON (the same object `--cookie-on-stdin` takes) from stdout. We hand the
request to the supervisor, which shows the sign-in link in the web page / CLI, and poll it until
the pasted result arrives."""
import os
import sys
import time

from . import config, ctl, saml
from .util import GpvpnError


def parse(argv):
    server, gateway, req = None, False, None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--saml-request" and i + 1 < len(argv):
            req, i = argv[i + 1], i + 2
            continue
        if a.startswith("--saml-request="):
            req = a.split("=", 1)[1]
        elif a == "--gateway":
            gateway = True
        elif not a.startswith("-") and server is None:
            server = a
        i += 1
    return server, gateway, req


def main(argv):
    server, gateway, req = parse(argv)
    try:
        if req is None:                              # asked to do the prelogin as well
            if not server:
                raise GpvpnError("gpauth: no server given")
            cfg = config.load()
            info = saml.prelogin(server, cfg["os"], gateway=gateway, ignore_tls=cfg["ignore_tls_errors"],
                                 legacy_tls=cfg["legacy_tls"], embedded=cfg["saml_browser"] == "embedded")
            if info["kind"] != "saml":
                raise GpvpnError("the server does not use SAML")
            req = info["request"]
        info = saml.saml_info(req)
        ctl.request({"cmd": "gpauth_begin", "request": info["request"], "gateway": gateway})
        while True:
            if os.getppid() == 1:                    # gpclient is gone
                try:
                    ctl.request({"cmd": "gpauth_cancel"})
                except GpvpnError:
                    pass
                return 1
            rep = ctl.request({"cmd": "gpauth_poll"})
            if rep.get("state") == "done":
                sys.stdout.write(rep["line"])
                sys.stdout.flush()
                return 0
            if rep.get("state") == "cancelled":
                print("gpauth: sign-in cancelled or timed out", file=sys.stderr)
                return 1
            time.sleep(1)
    except GpvpnError as e:
        print("gpauth: %s" % e, file=sys.stderr)
        return 1

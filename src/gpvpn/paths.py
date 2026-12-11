"""Filesystem layout. Everything is overridable through GPVPN_* env vars so the
logic can be exercised in a scratch directory.

  CODE  /jffs/addons/gpvpn symlink -> DATA/code (on the USB disk; see tools/deploy.sh)
                           code, the page, vpnc-script                   (small)
  CFG   flash (/jffs)      config.json lives next to the symlink so settings survive a USB failure
  DATA  USB (Entware)      sysroot, installed gpclient versions, staging (big)
  RUN   tmpfs              state, logs, fifo, dnsmasq snippet, caches    (volatile)
  WWW   tmpfs (httpd)      status.json served to the web page            (volatile)
"""
import os

CODE = os.environ.get("GPVPN_CODE", "/jffs/addons/gpvpn")
DATA = os.environ.get("GPVPN_DATA", "/opt/var/gpvpn")
RUN = os.environ.get("GPVPN_RUN", "/tmp/gpvpn")
WWW = os.environ.get("GPVPN_WWW", "/www/ext/gpvpn")

CONFIG = os.environ.get("GPVPN_CONFIG", os.path.join(os.path.dirname(CODE.rstrip("/")), "gpvpn.config.json"))
PAGE_SRC = os.path.join(CODE, "gpvpn.asp")
VPNC_SCRIPT = os.environ.get("GPVPN_VPNC_SCRIPT", os.path.join(CODE, "vpnc-script"))
GPAUTH = os.environ.get("GPVPN_GPAUTH", os.path.join(CODE, "gpauth"))
ENTRY = os.path.join(CODE, "gpvpn.sh")

SYSROOT = os.path.join(DATA, "sysroot")
VERSIONS = os.path.join(DATA, "versions")
CURRENT = os.path.join(DATA, "current")          # symlink -> versions/<ver>
STAGING = os.path.join(DATA, "tmp")              # NEVER stage in /tmp: it is RAM

STATE = os.path.join(RUN, "state.json")
SESSION_PID = os.path.join(RUN, "session.pid")
GPCLIENT_LOG = os.path.join(RUN, "gpclient.log")
GPCLIENT_PID = os.path.join(RUN, "gpclient.pid")
LOG = os.path.join(RUN, "gpvpn.log")
CMD_FIFO = os.path.join(RUN, "session.cmd")      # web/CLI -> supervisor
LOCK = os.path.join(RUN, "gpvpn.lock")
CACHE = os.path.join(RUN, "cache")
COOKIE_CACHE = os.path.join(RUN, "cookie.cache")       # cookie_cache = ram
COOKIE_CACHE_DISK = os.path.join(DATA, "cookie.cache")  # cookie_cache = disk (0600, USB)
CTL_SOCK = os.path.join(RUN, "ctl.sock")
DNSMASQ_CONF = os.path.join(RUN, "dnsmasq.conf")  # conf-file= included by dnsmasq
APPLIED = os.path.join(RUN, "applied.json")       # what the vpnc-script changed

STATUS_JSON = os.path.join(WWW, "status.json")

PYTHON = os.environ.get("GPVPN_PYTHON", "/opt/bin/python3")
PATCHELF = "/opt/bin/patchelf"

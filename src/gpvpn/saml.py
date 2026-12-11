"""GlobalProtect pre-login and SAML hand-off, done by us instead of gpauth.

Upstream gpclient runs the `gpauth` GUI helper (WebKitGTK) for SAML. We do not
ship that. Instead:

  1. prelogin()  asks the portal how to authenticate (SAML or password);
  2. AuthServer  serves, on the LAN, a one-shot URL that sends *your* browser
                 to the identity provider (the only thing the router does);
  3. parse_callback() turns what you paste back (the globalprotectcallback:
                 link, or the page source of the final page) into the JSON
                 line `gpclient connect --cookie-on-stdin` accepts.
"""
import base64
import contextlib
import html
import http.server
import json
import os
import re
import secrets
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from . import util
from .util import GpvpnError, log

CLIENT_VER = "4100"
GP_VERSION = "6.3.3-619"
OS_VERSION = {"Linux": "Linux Ubuntu 24.04.3 LTS", "Windows": "Microsoft Windows 11 Pro , 64-bit",
              "Mac": "Apple Mac OS X 14.5.0"}
DEFAULT_BROWSER_EXTERNAL = "4"
CAS_DATA = "eyJjYXNfZW1iZWRkZWRfYnJvd3NlciI6InllcyJ9"   # {"cas_embedded_browser":"yes"}
CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
MAX_PASTE = 256 * 1024


def user_agent(os_name):
    return "PAN GlobalProtect/%s (%s)" % (GP_VERSION, OS_VERSION.get(os_name, OS_VERSION["Linux"]))


OP_LEGACY_SERVER_CONNECT = getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)


def _is_legacy_reneg(exc):
    return "UNSAFE_LEGACY_RENEGOTIATION" in str(exc) or "unsafe legacy renegotiation" in str(exc).lower()


def _ctx(ignore_tls, legacy=False):
    c = _ctx_base(ignore_tls)
    if legacy:                                   # OpenSSL 3 refuses servers without secure renegotiation
        c.options |= OP_LEGACY_SERVER_CONNECT
    return c


def _ctx_base(ignore_tls):
    if ignore_tls:
        c = ssl.create_default_context()
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
        return c
    if os.path.exists(CA_BUNDLE):
        return ssl.create_default_context(cafile=CA_BUNDLE)
    return ssl.create_default_context()


def _host_id(os_name):
    import uuid
    # stable per router; the portal uses it to recognise "this device"
    try:
        with open("/proc/sys/kernel/hostname") as f:
            name = f.read().strip()
    except OSError:
        name = "router"
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, "gpvpn." + name))


# ------------------------------------------------------------------ prelogin
def prelogin(server, os_name="Linux", gateway=False, ignore_tls=False, timeout=20, legacy_tls=False,
             embedded=False):
    """Return {'kind': 'saml'|'password', ..., 'legacy_tls': bool}. Raises GpvpnError on protocol errors.

    legacy_tls says the portal only works with legacy TLS renegotiation: it is tried
    automatically (and reported back) when the first, strict attempt is refused that way."""
    host = server.strip()
    path = "/ssl-vpn/prelogin.esp" if gateway else "/global-protect/prelogin.esp"
    params = [("tmp", "tmp"), ("kerberos-support", "yes"), ("ipv6-support", "yes"),
              ("clientVer", CLIENT_VER), ("clientos", os_name),
              ("os-version", OS_VERSION.get(os_name, OS_VERSION["Linux"])),
              ("host-id", _host_id(os_name)), ("default-browser", "0" if embedded else DEFAULT_BROWSER_EXTERNAL),
              ("cas-support", "yes"), ("data", CAS_DATA)]
    q = urllib.parse.urlencode(params)
    url = "https://%s%s" % (host, path)
    if os_name == "Windows":                       # the Windows client puts them in the query
        req = urllib.request.Request(url + "?" + q, data=b"", method="POST")
    else:
        req = urllib.request.Request(url, data=q.encode(), method="POST")
    req.add_header("User-Agent", user_agent(os_name))
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    legacy = bool(legacy_tls)
    while True:
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_ctx(ignore_tls, legacy)) as r:
                body = r.read(1 << 20)
            break
        except urllib.error.HTTPError as e:
            raise GpvpnError("portal %s answered HTTP %d to prelogin" % (host, e.code)) from e
        except (urllib.error.URLError, OSError, ssl.SSLError) as e:
            if not legacy and _is_legacy_reneg(getattr(e, "reason", e)):
                log("portal %s needs legacy TLS renegotiation - retrying with it enabled", host)
                legacy = True
                continue
            raise GpvpnError("cannot reach %s: %s" % (host, getattr(e, "reason", e))) from e
    info = parse_prelogin(body)
    info["legacy_tls"] = legacy
    return info


def parse_prelogin(body):
    try:
        root = ET.fromstring(body)
    except ET.ParseError as e:
        raise GpvpnError("portal did not return GlobalProtect XML (is the address right?)") from e

    def t(tag):
        el = root.find(".//" + tag)
        return (el.text or "").strip() if el is not None else ""

    if root.tag != "prelogin-response":
        raise GpvpnError("unexpected portal reply <%s>" % root.tag)
    if t("status").lower() != "success":
        raise GpvpnError("portal prelogin failed: %s" % (t("msg") or t("status") or "no reason given"))
    method, req = t("saml-auth-method"), t("saml-request")
    if method and req:
        try:
            decoded = base64.b64decode(req + "=" * (-len(req) % 4)).decode("utf-8", "replace")
        except ValueError as e:
            raise GpvpnError("portal sent an undecodable SAML request") from e
        method = method.upper()
        if method not in ("REDIRECT", "POST"):
            raise GpvpnError("unsupported SAML binding %r" % method)
        if method == "REDIRECT" and (not re.match(r"^https?://", decoded) or not decoded.isascii()
                                     or re.search(r"[\x00-\x20\x7f]", decoded.strip())):
            raise GpvpnError("portal SAML redirect is not a plain http(s) URL")
        decoded = decoded.strip() if method == "REDIRECT" else decoded
        return {"kind": "saml", "method": method, "request": decoded,
                "default_browser": t("saml-default-browser").lower() == "yes"}
    return {"kind": "password", "label_user": t("username-label") or "Username",
            "label_pass": t("password-label") or "Password", "message": t("authentication-message")}


def saml_info(request):
    """Sign-in description for a SAML request handed over by gpclient: a redirect URL or the
    POST-binding HTML page (same shape as parse_prelogin's SAML result, validated the same way)."""
    if not isinstance(request, str) or not request.strip() or len(request) > MAX_PASTE:
        raise GpvpnError("empty or oversized SAML request")
    r = request.strip()
    if re.match(r"(?i)https?://", r) and "\n" not in r:
        if not r.isascii() or re.search(r"[\x00-\x20\x7f]", r):
            raise GpvpnError("SAML redirect is not a plain http(s) URL")
        return {"kind": "saml", "method": "REDIRECT", "request": r, "default_browser": True}
    return {"kind": "saml", "method": "POST", "request": request, "default_browser": True}


# ---------------------------------------------------------- callback parsing
_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}


def _field(text, *tags):
    """Text of the first <tag>value</tag> (value without markup). Linear time: no
    backtracking regex, so a hostile paste cannot stall the supervisor."""
    low = text.translate(_ASCII_LOWER)             # same length as `text` (str.lower() can change it)
    for tag in tags:
        o, c = "<%s>" % tag.lower(), "</%s>" % tag.lower()
        pos = 0
        while True:
            j = low.find(c, pos)
            if j < 0:
                break
            i = low.rfind(o, pos, j)
            if i >= 0:
                v = text[i + len(o):j]
                if "<" not in v:
                    return html.unescape(v.strip())
            pos = j + len(c)
    return ""


def _valid_cookie(c):
    return bool(c) and len(c) > 5


def _first(d, *keys):
    for k in keys:
        v = d.get(k)
        if v:
            return v[0] if isinstance(v, list) else v
    return ""


def _result(user, prelogin_cookie, portal_cookie, token=""):
    if not user:
        raise GpvpnError("callback carries no username")
    if not (_valid_cookie(prelogin_cookie) or _valid_cookie(portal_cookie)):
        raise GpvpnError("callback carries no usable cookie - sign-in probably did not complete")
    d = {"username": user}
    if _valid_cookie(prelogin_cookie):
        d["preloginCookie"] = prelogin_cookie
    if _valid_cookie(portal_cookie):
        d["portalUserauthcookie"] = portal_cookie
    if token:
        d["token"] = token
    return {"success": d}


def _from_html(text):
    status = _field(text, "saml-auth-status")
    if status != "1":
        msg = _field(text, "saml-auth-message") or "saml-auth-status=%r" % status
        raise GpvpnError("SAML sign-in was not successful: %s" % msg)
    user = _field(text, "saml-username", "username")
    return _result(user, _field(text, "prelogin-cookie"), _field(text, "portal-userauthcookie"),
                   _field(text, "token"))


def parse_callback(raw):
    """Accept whatever the user pasted; return the JSON object for gpclient."""
    s = (raw or "").strip()
    if not s:
        raise GpvpnError("nothing pasted")
    if len(s) > MAX_PASTE:
        raise GpvpnError("pasted text is too large")
    if "<saml-auth-status" in s or "<prelogin-cookie" in s:       # raw page source / XML
        return _from_html(s)
    m = re.search(r"globalprotectcallback:\S*", s, re.I)
    if m:
        s = m.group(0)[len("globalprotectcallback:"):]
    s = s.lstrip("/")
    if s.startswith("cas-as"):
        if "%3D" in s[:12].upper():                 # the whole query was percent-encoded once
            s = urllib.parse.unquote(s)
        q = urllib.parse.parse_qs(s, keep_blank_values=False)
        return _result(_first(q, "un", "username", "user"),
                       _first(q, "preloginCookie", "prelogin-cookie", "pc"),
                       _first(q, "portalUserauthcookie", "portal-userauthcookie", "puc"),
                       _first(q, "token"))
    try:
        raw_b = base64.b64decode(urllib.parse.unquote(s) + "=" * (-len(s) % 4), validate=False)
        text = raw_b.decode("utf-8", "replace")
    except ValueError as e:
        raise GpvpnError("pasted text is neither a callback link nor page source") from e
    if "<saml-auth-status" not in text:
        raise GpvpnError("pasted text does not contain a GlobalProtect SAML result")
    return _from_html(text)


def to_stdin_line(result):
    return json.dumps(result, separators=(",", ":")) + "\n"


# ----------------------------------------------------------------- auth server
class AuthServer:
    """LAN web server alive only while a sign-in is pending (random port, secret path).

      GET  /<token>          send the browser to the identity provider (SAML only)
      POST /<token>/submit   body {"text": ...} (SAML paste) or {"user":..,"password":..};
                             the secret goes straight into the supervisor's memory, so the
                             web page never has to route it through the router's settings
                             file on flash.

    on_submit(dict) is called on a server thread and raises GpvpnError to reject."""

    def __init__(self, listen_ip, prelogin_info, on_submit=None, port=0):
        self.token = secrets.token_urlsafe(18)
        self.info = prelogin_info
        self.on_submit = on_submit
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            timeout = 10                                   # idle/trickling clients are dropped

            def _path(self):
                return urllib.parse.urlparse(self.path).path.strip("/")

            def _cors(self):
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Headers", "content-type")

            def _serve(self, head):
                if self._path() != outer.token or outer.info["kind"] != "saml":
                    self.send_error(404)
                    return
                if outer.info["method"] == "REDIRECT":
                    self.send_response(302)
                    self.send_header("Location", outer.info["request"])
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    b = outer.info["request"].encode("utf-8", "replace")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    # the portal's page must not get script access to the router's web origin
                    self.send_header("Content-Security-Policy", "sandbox allow-forms allow-scripts")
                    self.send_header("Content-Length", str(len(b)))
                    self.end_headers()
                    if not head:
                        self.wfile.write(b)

            def do_GET(self):
                self._serve(False)

            def do_HEAD(self):
                self._serve(True)

            def do_OPTIONS(self):
                self.send_response(204)
                self._cors()
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self):
                if self._path() != outer.token + "/submit" or not outer.on_submit:
                    self.send_error(404)
                    return
                try:
                    n = int(self.headers.get("Content-Length", "-1"))
                except ValueError:
                    n = -1
                if n < 0 or n > MAX_PASTE + 4096:
                    self.send_error(413)
                    return
                try:
                    req = json.loads(self.rfile.read(n).decode("utf-8"))
                    if not isinstance(req, dict):
                        raise ValueError
                    outer.on_submit(req)
                    rep = {"ok": True}
                except GpvpnError as e:
                    rep = {"ok": False, "error": str(e)}
                except Exception:                          # noqa - includes RecursionError on hostile JSON
                    rep = {"ok": False, "error": "malformed request"}
                b = json.dumps(rep).encode()
                self.send_response(200)
                self._cors()
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def log_message(self, *a):
                pass

        self.httpd = http.server.ThreadingHTTPServer((listen_ip, port), H)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.ip = listen_ip
        self._t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._t.start()

    @property
    def url(self):
        return "http://%s:%d/%s" % (self.ip, self.port, self.token)

    @property
    def submit_url(self):
        return self.url + "/submit"

    def close(self):
        with contextlib.suppress(Exception):
            self.httpd.shutdown()
            self.httpd.server_close()


def lan_ip(iface="br0"):
    """IPv4 address of the LAN bridge (where the admin's browser lives)."""
    p = util.run(["ip", "-4", "-o", "addr", "show", "dev", iface], timeout=5)
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", p.stdout)
    if not m:
        raise GpvpnError("cannot find the IPv4 address of %s" % iface)
    return m.group(1)

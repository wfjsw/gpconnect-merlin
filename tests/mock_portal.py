"""Fake GlobalProtect portal+gateway (HTTPS, self-signed) used to exercise the
manager without a real VPN.  Listens on 127.0.0.1:PORT.

  python3 mock_portal.py CERT KEY PORT [--saml IDP_URL] [--gateway-saml]

Portal   prelogin.esp -> SAML REDIRECT (with --saml) or plain login form
         getconfig.esp -> config listing this same server as the gateway
Gateway  prelogin.esp -> plain (or SAML with --gateway-saml)
         login.esp    -> JNLP with an authcookie
         anything else (tunnel) -> 502, so the connection fails after login
Every request line is written to stderr as `MOCK <method> <path>`.
"""
import base64
import http.server
import ssl
import sys

args = sys.argv[1:]
cert, key, port = args[0], args[1], int(args[2])
idp = None
gw_saml = "--gateway-saml" in args
if "--saml" in args:
    idp = args[args.index("--saml") + 1]


def prelogin(saml):
    if saml:
        req = base64.b64encode((idp or "https://idp.invalid/saml?SAMLRequest=abc").encode()).decode()
        extra = ("<saml-auth-method>REDIRECT</saml-auth-method><saml-request>%s</saml-request>"
                 "<saml-default-browser>no</saml-default-browser>" % req)
    else:
        extra = ""
    return ('<?xml version="1.0" encoding="UTF-8"?><prelogin-response><status>Success</status>'
            '<authentication-message>Enter login credentials</authentication-message>'
            '<username-label>Username</username-label><password-label>Password</password-label>'
            '<panos-version>1</panos-version><region>US</region>%s<is-gateway>no</is-gateway>'
            '</prelogin-response>' % extra)


CONFIG = ('<?xml version="1.0" encoding="UTF-8"?><policy><portal-name>mock</portal-name>'
          '<portal-userauthcookie>PUAC0123456789</portal-userauthcookie>'
          '<portal-prelogonuserauthcookie>empty</portal-prelogonuserauthcookie>'
          '<gateways><external><list><entry name="127.0.0.1:%d"><description>mock-gw</description>'
          '<priority>1</priority></entry></list></external></gateways></policy>' % port)

LOGIN = ('<?xml version="1.0" encoding="utf-8"?><jnlp><application-desc>'
         '<argument>(null)</argument><argument>AUTHCOOKIE0123456789abcdef0123456</argument>'
         '<argument>PERSIST0123456789abcdef0123456789abcdef01</argument>'
         '<argument>mock-gw</argument><argument>alice</argument><argument>AD_Authentication</argument>'
         '<argument>vsys1</argument><argument>corp.example.com</argument><argument>(null)</argument>'
         '<argument></argument><argument></argument><argument></argument><argument>tunnel</argument>'
         '<argument>-1</argument><argument>4100</argument><argument></argument><argument>xxxxxx</argument>'
         '<argument>aaaaaa</argument><argument></argument><argument>4</argument><argument>unknown</argument>'
         '<argument></argument></application-desc></jnlp>')


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def _do(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        sys.stderr.write("MOCK %s %s\n" % (self.command, self.path))
        sys.stderr.flush()
        p = self.path.split("?")[0]
        code, body = 200, None
        if p == "/global-protect/prelogin.esp":
            body = prelogin(idp is not None)
        elif p == "/ssl-vpn/prelogin.esp":
            body = prelogin(gw_saml)
        elif p == "/global-protect/getconfig.esp":
            body = CONFIG
        elif p == "/ssl-vpn/login.esp":
            body = LOGIN
        else:
            code, body = 502, "mock: no tunnel"
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)

    do_GET = do_POST = do_HEAD = do_CONNECT = _do

    def log_message(self, *a):
        pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()

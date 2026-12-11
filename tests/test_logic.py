import base64
import json
import os
import unittest

import _env  # noqa
from gpvpn import config, dnsmasq, dnsq, gpauth, merlin, netplan, notify, ops, saml, session, state
from gpvpn.util import GpvpnError


class ConfigTests(unittest.TestCase):
    def test_defaults_valid(self):
        c = config.validate({})
        self.assertEqual(c["route"]["mode"], "custom")
        self.assertEqual(c["tun"], "gp0")

    def test_normalises(self):
        c = config.validate({"portal": " vpn.example.com ",
                             "route": {"include": ["10.1.2.3", "10.0.0.0/8", "Corp.Example.COM", "10.1.2.3"]},
                             "dns": {"domains": ["Corp.Example.com", "10.in-addr.arpa"]}})
        self.assertEqual(c["portal"], "vpn.example.com")
        self.assertEqual(c["route"]["include"], ["10.1.2.3/32", "10.0.0.0/8", "corp.example.com"])
        self.assertEqual(c["dns"]["domains"], ["corp.example.com", "10.in-addr.arpa"])

    def test_rejects(self):
        bad = [{"portal": "a b"}, {"portal": "x;rm"}, {"bogus": 1}, {"route": {"mode": "x"}},
               {"route": {"include": ["0.0.0.0/0"]}}, {"route": {"include": ["1.2.3.4/33"]}},
               {"route": {"include": ["foo bar"]}}, {"route": {"exclude": ["host.name"]}},
               {"dns": {"domains": ["a\nserver=/x/1.1.1.1"]}}, {"dns": {"domains": ["-bad.com"]}},
               {"dns": {"servers": ["dns.example.com"]}}, {"tun": "br0"}, {"tun": "eth1"}, {"tun": "wg2"},
               {"tun": "gp0;x"}, {"mtu": 100}, {"mtu": "1400"}, {"os": "BeOS"}, {"cookie_cache": "yes"},
               {"user": "a;b"}, {"route": {"nat": "yes"}}, {"dns": {"domains": "corp.com"}},
               {"client_version": "1;2"}, {"portal": "vpn.example.com:99999x"}]
        for b in bad:
            with self.assertRaises(GpvpnError, msg=str(b)):
                config.validate(b)

    def test_set_get(self):
        c = config.validate({})
        c = config.set_value("route.include", "10.0.0.0/8, corp.example.com", c)
        self.assertEqual(c["route"]["include"], ["10.0.0.0/8", "corp.example.com"])
        c = config.set_value("route.nat", "off", c)
        self.assertFalse(c["route"]["nat"])
        with self.assertRaises(GpvpnError):
            config.set_value("route.nope", "1", c)
        with self.assertRaises(GpvpnError):
            config.set_value("route", "1", c)


class PlanTests(unittest.TestCase):
    def test_modes(self):
        pushed = [netplan.net("10.0.0.0/8"), netplan.net("172.16.0.0/12")]
        r, full = netplan.plan("custom", pushed, ["192.0.2.0/24"], [])
        self.assertEqual([str(x) for x in r], ["192.0.2.0/24"])
        r, _ = netplan.plan("pushed", pushed, ["192.0.2.0/24"], [])
        self.assertEqual([str(x) for x in r], ["10.0.0.0/8", "172.16.0.0/12"])
        r, _ = netplan.plan("both", pushed, ["10.5.0.0/16", "192.0.2.0/24"], [])
        self.assertEqual([str(x) for x in r], ["10.0.0.0/8", "172.16.0.0/12", "192.0.2.0/24"])
        r, full = netplan.plan("full", [], [], [])
        self.assertTrue(full)
        self.assertEqual([str(x) for x in r], ["0.0.0.0/1", "128.0.0.0/1"])

    def test_exclude(self):
        r, _ = netplan.plan("custom", [], ["10.1.0.0/16", "10.2.0.0/16"], ["10.1.0.0/16"])
        self.assertEqual([str(x) for x in r], ["10.2.0.0/16"])
        r, _ = netplan.plan("pushed", [netplan.net("10.0.0.0/8")], [], ["10.1.0.0/16"])
        self.assertEqual(netplan.carve_outs(r, ["10.1.0.0/16", "11.0.0.0/8"]), [netplan.net("10.1.0.0/16")])

    def test_pushed_env(self):
        env = {"CISCO_SPLIT_INC": "2", "CISCO_SPLIT_INC_0_ADDR": "10.0.0.0", "CISCO_SPLIT_INC_0_MASKLEN": "8",
               "CISCO_SPLIT_INC_1_ADDR": "192.0.2.0", "CISCO_SPLIT_INC_1_MASK": "255.255.255.0"}
        self.assertEqual([str(x) for x in netplan.pushed_routes(env)], ["10.0.0.0/8", "192.0.2.0/24"])
        self.assertEqual(netplan.pushed_routes({}), [])

    def test_conflicts(self):
        existing = [netplan.net(x) for x in ("192.168.50.0/24", "10.0.0.0/16", "10.1.0.0/16")]
        cands = [netplan.net(x) for x in ("10.0.0.0/8", "10.0.5.0/24", "10.1.0.0/16", "172.16.0.0/12",
                                          "192.168.50.7/32")]
        ok, skipped = netplan.conflicts(cands, existing)
        self.assertEqual([str(x) for x in ok], ["10.0.0.0/8", "172.16.0.0/12"])
        self.assertEqual(len(skipped), 3)
        ok, skipped = netplan.conflicts(cands, existing, allow_more_specific=True)
        self.assertEqual(len(skipped), 1)                      # only the identical prefix stays refused


class WildcardTests(unittest.TestCase):
    def test_config_accepts_wildcards(self):
        c = config.validate({"route": {"include": ["*.Corp.Example.com", "10.0.0.0/8", "host.example.com", "*.corp.example.com"]}})
        self.assertEqual(c["route"]["include"], ["*.corp.example.com", "10.0.0.0/8", "host.example.com"])
        for bad in ("*", "*.", "**.example.com", "*example.com", "a.*.example.com", "*.exa mple.com",
                    "*.-bad.com"):
            with self.assertRaises(GpvpnError, msg=bad):
                config.validate({"route": {"include": [bad]}})
        with self.assertRaises(GpvpnError):
            config.validate({"route": {"exclude": ["*.example.com"]}})

    def test_dns_domains_accept_wildcard(self):
        c = config.validate({"dns": {"domains": ["*.Corp.Example.com", "10.in-addr.arpa"]}})
        self.assertEqual(c["dns"]["domains"], ["*.corp.example.com", "10.in-addr.arpa"])
        self.assertEqual(config.bare_domain("*.corp.example.com"), "corp.example.com")
        self.assertEqual(config.bare_domain("corp.example.com"), "corp.example.com")
        for bad in ("*", "*.", "a.*.com", "*corp.com", "**.corp.com"):
            with self.assertRaises(GpvpnError, msg=bad):
                config.validate({"dns": {"domains": [bad]}})

    def test_render_ipset_lines(self):
        t = dnsmasq.render(["corp.example.com", "other.test"], ["10.0.0.1"], True, ipset_domains=["corp.example.com"])
        self.assertIn("server=/corp.example.com/10.0.0.1\n", t)
        self.assertIn("ipset=/corp.example.com/gpvpn_dst\n", t)
        self.assertNotIn("ipset=/other.test", t)
        self.assertNotIn("ipset=", dnsmasq.render(["a.test"], ["10.0.0.1"]))
        for bad in (["a.com\n"], ["a.com/b"], ["a b"]):
            with self.assertRaises(GpvpnError):
                dnsmasq.render(["x.test"], ["10.0.0.1"], True, ipset_domains=bad)
        with self.assertRaises(GpvpnError):
            dnsmasq.render(["x.test"], ["10.0.0.1"], True, ipset_domains=["x.test"], ipset_name="a;b")


class DnsTests(unittest.TestCase):
    def test_render(self):
        t = dnsmasq.render(["corp.example.com", "10.in-addr.arpa"], ["10.9.0.2", "10.9.0.3"], True)
        self.assertIn("server=/corp.example.com/10.9.0.2\n", t)
        self.assertIn("server=/corp.example.com/10.9.0.3\n", t)
        self.assertIn("rebind-domain-ok=/10.in-addr.arpa/\n", t)
        self.assertNotIn("rebind", dnsmasq.render(["a.com"], ["1.1.1.1"], False))
        for bad in (["a.com\nserver=/x/8.8.8.8"], ["a b"], [""]):
            with self.assertRaises(GpvpnError):
                dnsmasq.render(bad, ["1.1.1.1"])
        with self.assertRaises(GpvpnError):
            dnsmasq.render(["a.com"], ["1.1.1.1\nx"])

    def test_write_change_detect(self):
        p = os.path.join(os.environ["GPVPN_RUN"], "x.conf")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        self.assertTrue(dnsmasq.write(["a.com"], ["1.1.1.1"], path=p))
        self.assertFalse(dnsmasq.write(["a.com"], ["1.1.1.1"], path=p))
        self.assertTrue(dnsmasq.write(["b.com"], ["1.1.1.1"], path=p))
        self.assertTrue(dnsmasq.remove(p))
        self.assertFalse(dnsmasq.remove(p))

    def test_dns_wire(self):
        import struct
        q = dnsq._query("corp.example.com", 0x1234)
        resp = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0) + q[12:]
        resp += b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, 2) + b"\xc0\x0c"          # CNAME-ish noise
        resp += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([10, 1, 2, 3])
        self.assertEqual(dnsq.parse_answers(resp, 0x1234), ["10.1.2.3"])
        self.assertEqual(dnsq.parse_answers(resp, 0x9999), [])
        self.assertEqual(dnsq.parse_answers(b"\x00\x01", 1), [])


HTML = ("<html><!-- <saml-auth-status>1</saml-auth-status><saml-username>alice@corp.com</saml-username>"
        "<prelogin-cookie>PRELOGINCOOKIE123</prelogin-cookie>"
        "<portal-userauthcookie>PORTALCOOKIE456</portal-userauthcookie> --></html>")


class SamlTests(unittest.TestCase):
    def test_prelogin_saml(self):
        url = "https://idp.example.com/sso?SAMLRequest=abc"
        xml = ("<prelogin-response><status>Success</status><saml-auth-method>REDIRECT</saml-auth-method>"
               "<saml-request>%s</saml-request></prelogin-response>" % base64.b64encode(url.encode()).decode())
        r = saml.parse_prelogin(xml.encode())
        self.assertEqual((r["kind"], r["method"], r["request"]), ("saml", "REDIRECT", url))

    def test_prelogin_rejects(self):
        for body in (b"<html>nope</html>", b"not xml", b"<prelogin-response><status>Error</status>"
                     b"<msg>bad</msg></prelogin-response>"):
            with self.assertRaises(GpvpnError):
                saml.parse_prelogin(body)
        evil = base64.b64encode(b"javascript:alert(1)").decode()
        with self.assertRaises(GpvpnError):
            saml.parse_prelogin(("<prelogin-response><status>Success</status><saml-auth-method>REDIRECT"
                                 "</saml-auth-method><saml-request>%s</saml-request></prelogin-response>" % evil).encode())

    def test_prelogin_password(self):
        r = saml.parse_prelogin(b"<prelogin-response><status>Success</status>"
                                b"<username-label>User</username-label></prelogin-response>")
        self.assertEqual(r["kind"], "password")

    def test_callback_base64(self):
        link = "globalprotectcallback:" + base64.b64encode(HTML.encode()).decode()
        r = saml.parse_callback(link)["success"]
        self.assertEqual((r["username"], r["preloginCookie"], r["portalUserauthcookie"]),
                         ("alice@corp.com", "PRELOGINCOOKIE123", "PORTALCOOKIE456"))
        self.assertEqual(saml.parse_callback("  " + link + "\n"), saml.parse_callback(link))
        self.assertEqual(saml.parse_callback("globalprotectcallback:/" + base64.b64encode(HTML.encode()).decode()),
                         saml.parse_callback(link))

    def test_callback_html_and_cas(self):
        self.assertEqual(saml.parse_callback(HTML)["success"]["username"], "alice@corp.com")
        r = saml.parse_callback("globalprotectcallback:cas-as=1&un=bob&token=TOKEN12345&pc=PCOOKIE999")["success"]
        self.assertEqual((r["username"], r["preloginCookie"], r["token"]), ("bob", "PCOOKIE999", "TOKEN12345"))
        r = saml.parse_callback("globalprotectcallback:cas-as%3D1%26un%3Dbob%26pc%3DPCOOKIE999")["success"]
        self.assertEqual(r["username"], "bob")

    def test_callback_failures(self):
        for bad in ("", "   ", "hello", "globalprotectcallback:", "globalprotectcallback:aGVsbG8=",
                    HTML.replace("<saml-auth-status>1", "<saml-auth-status>0"),
                    HTML.replace("PRELOGINCOOKIE123", "x").replace("PORTALCOOKIE456", "y"),
                    HTML.replace("<saml-username>alice@corp.com</saml-username>", "")):
            with self.assertRaises(GpvpnError, msg=bad[:40]):
                saml.parse_callback(bad)

    def test_hostile_paste_is_linear_time(self):
        import time
        for evil in ("<saml-auth-status>" + " " * 200000 + "x", "<saml-auth-status>" * 10000,
                     "<saml-auth-status>1</saml-auth-status><saml-username>" * 5000,
                     "</prelogin-cookie>" * 10000 + "<prelogin-cookie>"):
            t = time.time()
            with self.assertRaises(GpvpnError):
                saml.parse_callback(evil)
            self.assertLess(time.time() - t, 1.0)

    def test_non_ascii_before_tags(self):
        page = ("<title>\u0130\u015f</title><saml-auth-status>1</saml-auth-status><saml-username>alice</saml-username>"
                "<prelogin-cookie>PRELOGIN0123456789</prelogin-cookie>")
        self.assertEqual(saml.parse_callback(page)["success"]["username"], "alice")

    def test_prelogin_redirect_must_be_ascii(self):
        body = ("<prelogin-response><status>Success</status><saml-auth-method>REDIRECT</saml-auth-method>"
                "<saml-request>%s</saml-request></prelogin-response>"
                % base64.b64encode("https://idp/\u00e9".encode()).decode()).encode()
        with self.assertRaises(GpvpnError):
            saml.parse_prelogin(body)

    def test_cas_token_not_double_decoded(self):
        r = saml.parse_callback("globalprotectcallback:cas-as=1&un=bob&token=ab%2Bcd%2Fe%3D%3D&pc=PCOOKIE999")["success"]
        self.assertEqual(r["token"], "ab+cd/e==")

    def test_prelogin_redirect_rejects_control_chars(self):
        for url in (b"https://idp/x\r\nSet-Cookie: a=b", b"https://idp/x y", b"https://idp/x\x00"):
            body = ("<prelogin-response><status>Success</status><saml-auth-method>REDIRECT</saml-auth-method>"
                    "<saml-request>%s</saml-request></prelogin-response>" % base64.b64encode(url).decode()).encode()
            with self.assertRaises(GpvpnError):
                saml.parse_prelogin(body)

    def test_prelogin_falls_back_to_legacy_renegotiation(self):
        import io
        import ssl
        import urllib.error
        import urllib.request
        calls = []

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake(req, timeout=None, context=None):
            calls.append(bool(context.options & saml.OP_LEGACY_SERVER_CONNECT))
            if not calls[-1]:
                raise urllib.error.URLError(ssl.SSLError(1, "[SSL: UNSAFE_LEGACY_RENEGOTIATION_DISABLED] unsafe legacy "
                                                            "renegotiation disabled (_ssl.c:1006)"))
            return Resp(b"<prelogin-response><status>Success</status></prelogin-response>")

        real = urllib.request.urlopen
        urllib.request.urlopen = fake
        try:
            info = saml.prelogin("portal.example.com")
            self.assertEqual(calls, [False, True])
            self.assertTrue(info["legacy_tls"])
            calls.clear()
            self.assertTrue(saml.prelogin("portal.example.com", legacy_tls=True)["legacy_tls"])
            self.assertEqual(calls, [True])                       # configured: no strict attempt first
            def other(req, timeout=None, context=None):
                raise urllib.error.URLError(ssl.SSLError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"))
            urllib.request.urlopen = other
            with self.assertRaises(GpvpnError):
                saml.prelogin("portal.example.com")
        finally:
            urllib.request.urlopen = real

    def test_load_ignores_unknown_settings(self):
        import tempfile
        from gpvpn import paths, util
        old = paths.CONFIG
        d = tempfile.mkdtemp()
        try:
            paths.CONFIG = os.path.join(d, "c.json")
            with open(paths.CONFIG, "w") as f:
                json.dump({"portal": "p.example.com", "future_key": 1, "route": {"mode": "both", "nope": 2}}, f)
            c = config.load()
            self.assertEqual(c["portal"], "p.example.com")
            self.assertEqual(c["route"]["mode"], "both")
            self.assertFalse(os.path.exists(paths.CONFIG + ".invalid"))
        finally:
            paths.CONFIG = old

    def test_gpauth_args_and_saml_info(self):
        html = "<html>\n<body onload='f.submit()'><form name=f action='https://idp.example.test/x'></form></body></html>"
        self.assertEqual(gpauth.parse(["vpn.example.edu", "--gateway", "--saml-request", html, "--os", "Windows"]),
                         ("vpn.example.edu", True, html))
        self.assertEqual(gpauth.parse(["h.example", "--saml-request=https://idp.example.test/s?a=b"]),
                         ("h.example", False, "https://idp.example.test/s?a=b"))
        self.assertEqual(saml.saml_info(html)["method"], "POST")
        self.assertEqual(saml.saml_info(" https://idp.example.test/s ")["method"], "REDIRECT")
        for bad in ("", "   ", None, "https://idp.example.test/s t", "https://idp.example.test/\x01"):
            with self.assertRaises(GpvpnError):
                saml.saml_info(bad)

    def test_supervisor_gateway_saml_handoff(self):
        sup = session.Supervisor()
        sup.st["state"] = "connecting"
        sup.gp_begin({"request": "https://idp.example.test/s", "gateway": True})
        self.assertEqual(sup.st["state"], "need_auth")
        self.assertEqual(sup.st["auth_kind"], "saml")
        self.assertEqual(sup.gp_poll(), {"state": "pending"})
        html = ("<saml-auth-status>1</saml-auth-status><saml-username>alice</saml-username>"
                "<prelogin-cookie>PRELOGIN0123456789</prelogin-cookie>")
        with self.assertRaises(GpvpnError):
            sup.submit_saml("nonsense")
        self.assertEqual(sup.gp_poll(), {"state": "pending"})
        sup.submit_saml(html)
        self.assertTrue(sup.inbox.empty())                      # not delivered to acquire()
        r = sup.gp_poll()
        self.assertEqual(r["state"], "done")
        self.assertEqual(json.loads(r["line"])["success"]["username"], "alice")
        self.assertEqual(sup.gp_poll(), {"state": "cancelled"})  # one-shot
        sup.st["state"] = "connecting"
        sup.gp_begin({"request": "https://idp.example.test/s"})
        sup.stop.set()
        self.assertEqual(sup.gp_poll(), {"state": "cancelled"})
        self.assertIsNone(sup.gp)

    def test_backoff_jitter_range(self):
        for base in (5, 10, 120):
            vals = {session.Supervisor.jitter(base) for _ in range(200)}
            self.assertTrue(all(base * 0.8 - 1 <= v <= base * 1.2 + 1 for v in vals), vals)
            self.assertGreater(len(vals), 1)
        self.assertEqual(config.validate({"max_retries": 0})["max_retries"], 0)
        self.assertEqual(config.validate({})["max_retries"], 5)
        with self.assertRaises(GpvpnError):
            config.validate({"max_retries": -1})

    def test_config_locked_while_connected(self):
        import tempfile
        from gpvpn import paths
        old = paths.CONFIG
        paths.CONFIG = os.path.join(tempfile.mkdtemp(), "c.json")
        os.makedirs(paths.RUN, exist_ok=True)
        with open(paths.SESSION_PID, "w") as f:
            f.write("%d\n" % os.getpid())                         # a live "supervisor"
        try:
            cfg = config.validate({"portal": "a.example.com"})
            for st in ("connected", "connecting", "reconnecting"):
                snap = state._blank()
                snap["state"] = st
                state.write(snap)
                with self.assertRaises(GpvpnError) as cm:
                    ops.config_apply(cfg)
                self.assertIn("locked", str(cm.exception))
                self.assertFalse(os.path.exists(paths.CONFIG))
            ops.config_apply(cfg, force=True)                    # explicit CLI override
            self.assertTrue(os.path.exists(paths.CONFIG))
            for st in ("idle", "need_auth", "error"):
                snap = state._blank()
                snap["state"] = st
                state.write(snap)
                ops.config_apply(dict(cfg, portal="b.example.com"))
            self.assertEqual(config.load()["portal"], "b.example.com")
            snap = state._blank()
            snap["state"] = "connected"
            state.write(snap)
            os.unlink(paths.SESSION_PID)                          # supervisor died: a stale file must not lock
            ops.config_apply(dict(cfg, portal="c.example.com"))
        finally:
            paths.CONFIG = old
            with open(paths.SESSION_PID, "w"):
                pass

    def test_notify_config_validation(self):
        ok = config.validate({"notify": {"enabled": True, "url": "https://ntfy.example.com/sub/", "topic": "gp_vpn-1",
                                         "token": "tk_abc123"}})["notify"]
        self.assertEqual(ok["url"], "https://ntfy.example.com/sub")
        for bad in ({"enabled": True}, {"url": "ftp://x.example"}, {"url": "https://x.example/?a=b"},
                    {"url": "https://x.example\nHost: evil"}, {"topic": "a b"}, {"topic": "a/b"}, {"token": "a\r\nX: y"},
                    {"events": "sometimes"}, {"priority": "urgent"}, {"enabled": "yes"}):
            with self.assertRaises(GpvpnError, msg=bad):
                config.validate({"notify": bad})
        pv = config.public_view(ok and config.validate({"notify": {"token": "tk_abc123"}}))
        self.assertEqual(pv["notify"]["token"], "")
        self.assertTrue(pv["notify"]["token_set"])

    def test_notify_send_headers_and_errors(self):
        import http.server
        import threading
        seen = {}

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                seen.update(path=self.path, body=self.rfile.read(n).decode(), hdr=dict(self.headers))
                code, body = getattr(H, "reply", None) or (401 if self.headers.get("Authorization") == "Bearer bad"
                                                            else 200, b"{}")
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            n = config.validate({"notify": {"enabled": True, "url": "http://127.0.0.1:%d" % srv.server_port,
                                            "topic": "gpvpn", "token": "tk_good", "priority": "max"}})["notify"]
            notify.send(n, "T\u00e9st title", "h\u00e9llo", click="http://192.168.50.1:1/x", tags="key")
            self.assertEqual(seen["path"], "/gpvpn")
            self.assertEqual(seen["body"], "h\u00e9llo")
            self.assertEqual(seen["hdr"]["Authorization"], "Bearer tk_good")
            self.assertEqual(seen["hdr"]["Priority"], "max")
            self.assertEqual(seen["hdr"]["Click"], "http://192.168.50.1:1/x")
            self.assertEqual(seen["hdr"]["Title"], "T?st title")
            with self.assertRaises(GpvpnError) as cm:
                notify.send(dict(n, token="bad"), "t", "b")
            self.assertIn("HTTP 401", str(cm.exception))
            self.assertIn("gpvpn-router", seen["hdr"]["User-Agent"])
            for code, body, want in ((403, b'{"code":40301,"http":403,"error":"forbidden"}', "forbidden [40301]"),
                                     (403, b"<html><title>Attention Required! | Cloudflare</title>error code: 1010</html>",
                                      "Cloudflare")):
                H.reply = (code, body)
                with self.assertRaises(GpvpnError) as cm:
                    notify.send(n, "t", "b")
                self.assertIn(want, str(cm.exception))
        finally:
            srv.shutdown()
            srv.server_close()
        with self.assertRaises(GpvpnError):
            notify.send(dict(n, url="http://127.0.0.1:1"), "t", "b")

    def test_notify_gating_in_supervisor(self):
        sent = []
        real = notify.send_async
        notify.send_async = lambda n, title, body, click="", tags="key": sent.append((title, body, click))
        try:
            sup = session.Supervisor()
            sup.cfg = config.validate({"portal": "gp.example.com", "notify": {
                "enabled": True, "url": "https://ntfy.example.com", "topic": "gp"}})
            dl = session.util.now() + 900
            sup.notify_auth("SAML sign-in", "http://192.168.50.1:9/tok", dl)       # first interactive login
            self.assertEqual(sent, [])
            sup.notice = "sign-in needed again: expired"
            sup.notify_auth("SAML sign-in", "http://192.168.50.1:9/tok", dl)
            self.assertEqual(len(sent), 1)
            self.assertEqual(sent[0][2], "http://192.168.50.1:9/tok")
            self.assertIn("re-authentication", sent[0][1])
            sup.notify_auth("SAML sign-in", "http://192.168.50.1:9/tok", dl)       # rate limited
            self.assertEqual(len(sent), 1)
            sup.last_notify = 0
            sup.cfg["notify"]["include_link"] = False
            sup.notify_auth("SAML sign-in", "http://192.168.50.1:9/tok", dl)
            self.assertEqual(sent[1][2], "")
            self.assertIn("router page", sent[1][1])
            sup.last_notify, sup.notice = 0, ""
            sup.cfg["notify"]["events"] = "all"
            sup.notify_auth("password", "", dl)
            self.assertEqual(len(sent), 3)
            sup.last_notify = 0
            sup.cfg["notify"]["enabled"] = False
            sup.notify_auth("password", "", dl)
            self.assertEqual(len(sent), 3)
        finally:
            notify.send_async = real

    def test_page_save_keeps_stored_ntfy_token(self):
        import tempfile
        from gpvpn import paths
        old = paths.CONFIG
        paths.CONFIG = os.path.join(tempfile.mkdtemp(), "c.json")
        try:
            config.save({"notify": {"enabled": True, "url": "https://n.example.com", "topic": "t", "token": "tk_keep"}})
            page = config.public_view(config.load())
            page["notify"].pop("token", None)
            page["notify"].pop("token_set", None)
            ops.config_apply(page)
            self.assertEqual(config.load()["notify"]["token"], "tk_keep")
            ops.config_apply(dict(page, notify=dict(page["notify"], token="tk_new")))   # explicit (CLI/import)
            self.assertEqual(config.load()["notify"]["token"], "tk_new")
            ops.config_apply(dict(page, notify=dict(page["notify"], token="")))         # page "remove token"
            self.assertEqual(config.load()["notify"]["token"], "")
        finally:
            paths.CONFIG = old

    def test_wildcard_gets_rebind_ok(self):
        txt = dnsmasq.render([], ["10.1.1.1"], True, ipset_domains=["corp.example.com"])
        self.assertIn("rebind-domain-ok=/corp.example.com/", txt)
        self.assertNotIn("rebind-domain-ok", dnsmasq.render([], [], False, ipset_domains=["corp.example.com"]))

    def test_prelogin_embedded_sets_default_browser_0(self):
        import io
        import urllib.request
        seen = []

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake(req, timeout=None, context=None):
            seen.append(req.full_url + "?" + (req.data or b"").decode())
            return Resp(b"<prelogin-response><status>Success</status></prelogin-response>")

        real = urllib.request.urlopen
        urllib.request.urlopen = fake
        try:
            saml.prelogin("p.example.com", "Windows", embedded=True)
            saml.prelogin("p.example.com", "Windows")
        finally:
            urllib.request.urlopen = real
        self.assertIn("default-browser=0", seen[0])
        self.assertIn("default-browser=4", seen[1])
        self.assertEqual(config.validate(dict(config.DEFAULTS, saml_browser="embedded"))["saml_browser"], "embedded")
        with self.assertRaises(GpvpnError):
            config.validate(dict(config.DEFAULTS, saml_browser="popup"))

    def test_stdin_line(self):
        line = saml.to_stdin_line(saml.parse_callback(HTML))
        self.assertTrue(line.endswith("\n") and line.count("\n") == 1)
        d = json.loads(line)["success"]
        self.assertNotIn("token", d)


class StrictnessTests(unittest.TestCase):
    def test_trailing_newline_rejected(self):
        self.assertFalse(config.is_domain("a.com\n"))
        self.assertFalse(config.is_domain("corp\n.example.com"))
        for k, v in (("tun", "gp0\n"), ("user", "bob\n"), ("client_version", "6.3.3\n")):
            with self.assertRaises(GpvpnError, msg=k):
                config.validate({k: v})
        self.assertEqual(config.validate({"portal": "vpn.example.com\n"})["portal"], "vpn.example.com")

    def test_tun_name_rule(self):
        for ok in ("gp0", "vpn1", "gptest0"):
            self.assertEqual(config.validate({"tun": ok})["tun"], ok)
        for bad in ("wgs1", "wgc1", "dummy0", "ifb0", "lan1", "eth9", "br1", "tun21", "lo"):
            with self.assertRaises(GpvpnError, msg=bad):
                config.validate({"tun": bad})


class HookTests(unittest.TestCase):
    def test_orphan_begin_marker_does_not_swallow_user_lines(self):
        text = "#!/bin/sh\n# gpvpn BEGIN (managed - do not edit)\necho user-code\nexit 0\n"
        new = merlin._insert(text, merlin.EVENT_BLOCK, False)
        before, cur, after = merlin._split(new)
        self.assertEqual(cur, merlin.EVENT_BLOCK)
        self.assertIn("echo user-code", before)
        self.assertEqual((before + after).count("echo user-code"), 1)
        gone = (before + after)
        self.assertIn("exit 0", gone)

    def test_boot_block_waits_for_usb(self):
        self.assertIn("sleep 2", merlin.BOOT_BLOCK)
        self.assertIn("-x " + merlin.paths.ENTRY, merlin.BOOT_BLOCK)

    def test_split_insert_roundtrip(self):
        text = "#!/bin/sh\necho hi\nexit 0\n"
        blk = merlin._block("dnsmasq.postconf", None)
        new = merlin._insert(text, blk, True)
        self.assertLess(new.index("gpvpn BEGIN"), new.index("exit 0"))
        before, cur, after = merlin._split(new)
        self.assertEqual(cur, blk)
        self.assertEqual(before + after, text)
        self.assertIn("conf-file=", blk)
        self.assertIn('[ -f "', blk)                       # guarded: a missing file would break dnsmasq
        new2 = merlin._insert("#!/bin/sh\necho hi\n", merlin.BOOT_BLOCK, False)
        self.assertTrue(new2.endswith(merlin.BOOT_BLOCK))

    def test_menu(self):
        menu = 'x\nindex: "menu_VPN",\ntab: [\n{url: "Advanced_GRE_Content.asp", tabName: "GRE"},/*u*/\n' \
               '{url: "NULL", tabName: "__INHERIT__"}\n]\n'
        a = merlin._menu_insert(menu, "user3.asp")
        self.assertIn('{url: "user3.asp", tabName: "GlobalProtect"},', a)
        self.assertEqual(merlin._menu_insert(a, "user4.asp").count("GlobalProtect"), 1)   # idempotent
        self.assertEqual(merlin._menu_remove(a), menu)
        fb = menu.replace("Advanced_GRE_Content.asp", "Other.asp")
        self.assertIn("GlobalProtect", merlin._menu_insert(fb, "user3.asp"))
        with self.assertRaises(GpvpnError):
            merlin._menu_insert("nothing here", "user3.asp")


if __name__ == "__main__":
    unittest.main()

"""ntfy notifications (https://docs.ntfy.sh/publish/) to the user's own server: "sign-in needed".

One HTTP POST to <url>/<topic>; the message body is the text, everything else goes in headers
(Title, Priority, Tags, Click, Authorization). Never raises into the session: failures are logged.
The access token lives in config.json only (mode 0600) - the web page never sees or sends it."""
import json
import re
import socket
import ssl
import threading
import urllib.error
import urllib.request

from .util import GpvpnError, log

PRIORITIES = ("min", "low", "default", "high", "max")
TIMEOUT = 8


def _ascii(s, limit=120):
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in str(s))[:limit]


def _why(e):
    """The server's own explanation (ntfy answers {"error": "..."}; a proxy answers HTML), shortened."""
    try:
        raw = e.read(2048).decode("utf-8", "replace")
    except Exception:                                  # noqa
        return ""
    try:
        j = json.loads(raw)
        text = str(j.get("error") or j.get("message") or "")
        if j.get("code"):
            text = "%s [%s]" % (text, j["code"])
    except (ValueError, AttributeError):
        text = re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", raw)).strip()
    if "cloudflare" in raw.lower():
        text = "blocked by Cloudflare in front of the server: " + text
    text = "".join(c for c in text if 32 <= ord(c) < 127 or ord(c) > 160)[:160]
    return ": " + text if text else ""


def endpoint(n):
    if not n.get("url") or not n.get("topic"):
        raise GpvpnError("notify.url and notify.topic are required")
    return n["url"].rstrip("/") + "/" + n["topic"]


def send(n, title, body, click="", tags="key"):
    """Publish one message; raises GpvpnError on failure (callers that must not fail use send_async)."""
    req = urllib.request.Request(endpoint(n), data=body.encode("utf-8"), method="POST")
    # proxies/WAFs (Cloudflare...) often refuse urllib's default "Python-urllib" agent
    req.add_header("User-Agent", "gpvpn-router/1.0 (ntfy publish)")
    req.add_header("Title", _ascii(title))
    req.add_header("Priority", n.get("priority", "high") if n.get("priority") in PRIORITIES else "high")
    req.add_header("Tags", _ascii(tags, 60))
    if click:
        req.add_header("Click", _ascii(click, 400))
    if n.get("token"):
        req.add_header("Authorization", "Bearer " + n["token"])
    ctx = ssl.create_default_context()
    if n.get("insecure_tls"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as r:
            r.read(4096)
    except urllib.error.HTTPError as e:
        raise GpvpnError("ntfy server answered HTTP %d%s%s" % (
            e.code, " (token/topic not accepted?)" if e.code in (401, 403) else "", _why(e))) from e
    except (urllib.error.URLError, OSError, socket.timeout, ssl.SSLError) as e:
        raise GpvpnError("cannot reach the ntfy server: %s" % getattr(e, "reason", e)) from e


def send_async(n, title, body, click="", tags="key"):
    def run():
        try:
            send(n, title, body, click, tags)
            log("notification sent: %s", title)
        except GpvpnError as e:
            log("notification failed: %s", e)
    threading.Thread(target=run, name="ntfy", daemon=True).start()

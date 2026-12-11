# gpvpn – design

Manager for [yuezk/GlobalProtect-openconnect](https://github.com/yuezk/GlobalProtect-openconnect)
(`gpclient`) on an Asuswrt-Merlin router. Target: RT-BE88U (aarch64, glibc-less firmware,
2 GB RAM, `/` read-only squashfs, `/tmp` = RAM, USB disk with Entware).

## Goals → mechanisms

| Requirement | Mechanism |
|---|---|
| 1 manage the gpclient version | `versions.py`: GitHub releases → sha256-verified tarball → only `gpclient`+`gpservice` kept → patched to a private Debian sysroot → `current` symlink. Several versions side by side, `use`/`remove`/`check`. |
| 2 configure & view through the router UI | `gpvpn.asp` (one Merlin user page + a tab under *VPN*), status from `/ext/gpvpn/status.json`, commands over Merlin's `amng_custom` channel. No extra port, no extra daemon. |
| 3 split tunnels | `netplan.py` (pure planning) + `script.py` (vpnc-script): modes `custom`/`pushed`/`both`/`full`, include/exclude, hostnames resolved through the VPN DNS, `*.wildcard` domains via dnsmasq ipset + fwmark policy routing (`fw.ensure_wild`), conflict protection against existing routes. |
| 4 SAML through the same interface | `saml.py` does the portal prelogin itself; the page shows a LAN-only one-shot link; the admin pastes back the callback; the cookie JSON goes to `gpclient --cookie-on-stdin`. |
| 5 dnsmasq integration without /etc/hosts | `dnsmasq.py`: snippet `/tmp/gpvpn/dnsmasq.conf` (`server=/dom/ip`, `rebind-domain-ok=/dom/`) included by a guarded `conf-file=` line that `dnsmasq.postconf` adds only while the snippet exists. |

## Why not the upstream GUI

`gpclient` delegates SAML to `gpauth`/`gpgui` (Tauri + WebKitGTK, needs a desktop, refuses to run as
root). That cannot run – and must not be installed – on the router. What the binary offers instead
and what was verified on the device (v3.7.1, mock portal):

* openconnect runs **inside `gpclient`** (as root, no `gpservice`, no daemon, no D-Bus);
* `--cookie-on-stdin` takes one JSON line `{"success":{"username","preloginCookie","portalUserauthcookie","token"}}`;
* `-s <script>` / `-i <iface>` select our vpnc-script and tunnel name;
* `--cookie-cache=PATH` stores the refreshed portal cookie so reconnects skip SAML;
* `GP_*_BINARY` env vars / sibling lookup locate helper binaries (so no `/usr/bin` writes are needed – `/` is read-only).

## Runtime without bloat

```
/jffs/addons/gpvpn      (flash: symlink) -> /opt/var/gpvpn/code (USB, ~200 KB): code, page, vpnc-script shim
/jffs/addons/gpvpn.config.json (flash)   settings (no secrets); kept on flash so they survive a USB failure
/opt/var/gpvpn          (USB)             sysroot (≈11 MB Debian libs), versions/<v>/bin/{gpclient,gpservice} (≈13 MB each version), cookie.cache (only if cookie_cache=disk)
/tmp/gpvpn              (RAM, ≈ KBs)      state.json, ctl.sock, logs (capped), dnsmasq.conf, applied.json, cookie.cache (cookie_cache=ram)
/www/ext/gpvpn          (RAM)             status.json
```
No resident process while disconnected. While connected: one Python supervisor (~15 MB RSS) + gpclient.
Binaries are patched with `patchelf --set-interpreter <sysroot>/lib/ld-linux-aarch64.so.1 --force-rpath
--set-rpath <sysroot>/lib` (`--force-rpath` is needed: DT_RUNPATH is not transitive, libgnutls→libidn2 fails
otherwise). A musl rebuild is possible later; the sysroot is simply the cheaper path today.

## Components

```
cli.py ─┬─ ops.py ─┬─ session.py  (supervisor: worker thread = state machine, main thread = unix-socket server)
        │          ├─ versions.py / sysroot.py
        │          └─ config.py
        └─ merlin.py (hooks, page/menu mount, command channel)
gpclient ──vpnc-script──> script.py ──> netplan.py, fw.py, dnsmasq.py, dnsq.py, ctl.py(→ supervisor)
```

### State machine (session.py)

`idle → starting → prelogin → need_auth → connecting → connected ⇄ reconnecting → (error | idle)`

* `need_auth` (SAML or password) waits ≤ 15 min, then ends the session (`error`).
* connected tunnel dropped: backoff 5 s ×2 up to 120 s; **cookie cache first** (no stdin), else the
  in-memory credential; an authentication failure clears both and goes back to `need_auth`.
* Never connected: gives up after 8 consecutive failures (`error` state is sticky, with the reason).
* `disconnect`: SIGTERM to gpclient (it runs vpnc-script `disconnect`), SIGKILL after 15 s, then
  `script.disconnect()` again (idempotent) – cleanup never depends on gpclient behaving.

### Route safety (script.py / netplan.py)

1. Existing non-tunnel routes (connected LAN, wg2c1, static) are read from the main table.
2. A candidate prefix **equal to** an existing one, or **more specific than** one, is skipped with a
   warning (it would shadow/steal traffic). Less specific prefixes are fine (longest match keeps the old route).
   `allow_conflicts` permits only the more-specific case.
3. A default route is always installed as `0.0.0.0/1` + `128.0.0.0/1`; the router's own default is never replaced.
4. The gateway gets a `/32` pin over the original path whenever it would otherwise be routed into the tunnel.
5. Excludes inside a routed prefix become carve-out routes over the original path.
6. Everything added is journalled in `applied.json` *as it happens*; `disconnect`/`gpvpn cleanup` undo exactly that.

### LAN clients (fw.py)

Own chains only: `GPVPN_FWD` (filter FORWARD, position 1), `GPVPN_NAT` (nat POSTROUTING), `GPVPN_MSS`
(mangle FORWARD). Optional source restriction. The supervisor re-checks them every 30 s because the
firmware rebuilds its tables on WAN events; `firewall-start` is not edited. iptables 1.4.15 has no `-w`:
retries on "Resource temporarily unavailable".

### DNS (dnsmasq.py)

Only domains the user lists (plus the gateway's default domain if enabled) are forwarded; everything else
keeps using the firmware's upstream (AdGuardHome → dnsmasq:553 → WAN resolvers, untouched).
`stop-dns-rebind` is on in the firmware config, hence `rebind-domain-ok` for those domains. dnsmasq only
re-reads `conf-file` on restart: applying a change = `service restart_dnsmasq` (≈1 s of no DNS/DHCP answers
on connect and on disconnect; skipped when the snippet did not change). Domains/servers are re-validated
right before rendering (no newline can reach the file).

### Merlin integration (merlin.py)

* Hooks are marker blocks appended to `services-start`, `service-event-end`, `dnsmasq.postconf`
  (the latter *before* its final `exit 0`), with timestamped `.bak-gpvpn-*` backups; `uninstall` removes exactly the blocks.
* Page: copied to `/www/user/userN.asp` (RAM) on every boot; tab added to `menuTree.js` through the
  `/tmp/menuTree.js` + `mount -o bind` convention shared by other addons.
* Commands: JS base64-encodes `{"cmd":…,"id":…}` into `amng_custom` chunks (`gpvpn_cn`, `gpvpn_c0..`),
  `action_script=start_gpvpn` → `service-event-end start gpvpn` → `gpvpn.sh event` reads, **deletes** the keys,
  runs the command, writes `result.json`, and republishes `status.json`. Nothing secret uses this channel:
  the SAML paste / password go straight from the browser (XHR POST) to the one-time LAN sign-in listener
  `http://<br0-ip>:<random port>/<token>/submit` (memory only). Only if the browser cannot reach it (admin page
  over https → mixed content) does the page offer, after an explicit confirm(), the settings-file route, which
  writes the secret to flash briefly (JFFS2 may keep stale nodes); the CLI (`gpvpn saml` / `gpvpn password`) is the alternative.
* The code directory lives on USB, so the `services-start` hook waits (up to 5 min) for it to appear.

### Notifications (notify.py)

`session.notify_auth()` runs when the supervisor enters `need_auth` (portal sign-in in `acquire`, gateway sign-in in `gp_begin`):
for `events=reauth` only if it is a re-authentication (`connected_once`, a "sign-in needed again" notice, or a boot-hook start,
`GPVPN_UNATTENDED`). One async ntfy POST (8 s timeout, failures only logged), at most one per 60 s. The token is read from
config.json only; `config.public_view()` hides it from status.json and the page can set or clear it (password field; it travels once through the `amng_custom` channel, like the rest of the
config it is saved in) but never receives it back, and `ops.config_apply` keeps the stored one when the page sends none.

### Retries, locking

`max_retries` caps consecutive failed attempts and rejected sign-ins (reset after a session that stayed up >= 60 s); both share
a 5 s x2 (max 120 s) +-20 % backoff. `ops.config_apply` refuses while the state is connecting/connected/reconnecting (a stale state
file with a dead supervisor counts as idle); only the router CLI has `--force`.

### gpclient's own SAML step (gpauth.py)

After the portal sign-in a gateway may demand its own SAML round; gpclient then runs `$GP_AUTH_BINARY` (our `gpauth` shim,
not the GUI helper): it passes the request to the supervisor (`gpauth_begin`), which shows the same LAN link / paste flow, and the
shim polls (`gpauth_poll`) and prints the result JSON. `route`: with `connect_as=gateway` only one sign-in is needed when the
gateway accepts direct logins.

## Security notes

* Control socket `/tmp/gpvpn/ctl.sock` is created under umask 0177 (root only). The sign-in listener is bound to
  the br0 address only, lives only while a sign-in is pending, uses one random 144-bit path, drops idle clients
  after 10 s, and only 302s to the IdP URL taken from the portal (control characters are rejected; POST-binding
  pages are served with `Content-Security-Policy: sandbox` so they cannot touch the router's web origin).
* A malformed control request can never stop the supervisor, and any supervisor exit (crash included) stops
  gpclient and undoes routes/firewall/dnsmasq; after a SIGKILL, `gpvpn connect`/`disconnect`/the page's
  *Clean up* do the same from the recorded journal (`applied.json`) and gpclient pid file.
* Config fields are validated against strict grammars (domains, IPv4/CIDR, host names, interface names);
  nothing from config or pasted text is ever passed through a shell.
* Cookies: held in memory; optional cache file mode 0600 in RAM (default) or on the USB disk (opt-in).
  The portal's callback text is not logged. gpclient's own log redacts credentials.
* No password is ever stored; password auth keeps it in supervisor memory for reconnects only.

## Known limits (v1)

* MFA/OTP challenge prompts in password mode are not supported (gpclient would prompt on a TTY).
* No IPv6 through the tunnel (`--disable-ipv6`).
* Host names in `route.include` are resolved once per connect; the routes go stale if the addresses change (use a `*.wildcard` entry for dynamic names).
* Wildcard entries (IPv4 only; the learned set is rebuilt after each reconnect, cached client DNS answers are not re-learned until they expire): modes custom/both, LAN (br0) forwarded traffic only, need dns.enabled + a VPN DNS server; clients bypassing the router dnsmasq (DoH/DoT) are not covered. Mark bits 16-23, table 106, prefs 6900/6901 are reserved for gpvpn.
* Route conflicts are checked at connect time only; a route added later by something else (e.g. a WireGuard
  client with an identical prefix) is not re-checked.
* Full tunnel (`route.mode=full`) sends everything not more specific than a /1 into the VPN, including the
  WireGuard/WARP endpoints and the router's own traffic; only the VPN gateway is pinned. Use `route.exclude`.
* dnsmasq is restarted on connect and disconnect (about a second of DNS/DHCP blip; AdGuardHome's upstream blips too).
* The tarball and Debian `Packages` downloads are integrity-checked (sha256) but not authenticated (no signature).
* Host aliases (`name=ip`) are not supported by design (they would need /etc/hosts or `address=`
  lines; `address=` could be added to the same snippet later).
* `legacy_tls` is global and sticky (cert verification stays on); it only affects our prelogin - gpclient (rustls + GnuTLS) is untested against portals without secure renegotiation.
* Live GlobalProtect login was **not** verified (no portal/credentials available); see README "Verified".

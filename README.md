# gpvpn – GlobalProtect VPN manager for Asuswrt-Merlin

Runs the upstream [GlobalProtect-openconnect](https://github.com/yuezk/GlobalProtect-openconnect)
CLI (`gpclient`) on a router **without the GUI, without chroot and without a resident daemon**, and
adds what a router needs around it:

* version management (install / switch / remove / update-check of upstream releases)
* a page in the router web UI (VPN → GlobalProtect): status, connect/disconnect, SAML sign-in, all settings
* configurable split tunnels (custom list, gateway-pushed, both, or full tunnel; excludes; host names)
* SAML sign-in through that page (LAN link + paste-back; no browser on the router)
* dnsmasq integration: chosen domains are resolved by the VPN's DNS while connected –
  through a generated dnsmasq config file, never `/etc/hosts`

Design and rationale: [docs/DESIGN.md](docs/DESIGN.md).

Tested target: ASUS RT-BE88U, Asuswrt-Merlin 3006.102.7, Entware with `python3` (3.11) on a USB disk.
Needs: Entware `python3`, `patchelf` (auto-installed with `opkg`), outbound HTTPS to github.com and deb.debian.org (install time only).

## Install

Download `gpvpn-X.Y.Z.tar.gz` from the [releases page](../../releases) (check it against the `.sha256` file), then on the router:

```sh
tar -xzf gpvpn-X.Y.Z.tar.gz && cd gpvpn-X.Y.Z
sh install.sh                                      # ~230 KB to /opt/var/gpvpn/code; /jffs/addons/gpvpn is a symlink to it
/jffs/addons/gpvpn/gpvpn.sh sysroot install        # ~11 MB of Debian libs on the USB disk
/jffs/addons/gpvpn/gpvpn.sh version install latest # ~13 MB, sha256-verified
/jffs/addons/gpvpn/gpvpn.sh install                # hooks + web page (backups of every touched script)
ln -s /jffs/addons/gpvpn/gpvpn.sh /opt/bin/gpvpn   # optional shortcut used below
```

From a source checkout on a PC with ssh key access to the router: `sh tools/deploy.sh admin@192.168.50.1`, then the same commands.
To upgrade, repeat `install.sh` with the new release (your config is kept) and then `gpvpn restart` if connected.

`gpvpn install` appends marker blocks to `/jffs/scripts/{services-start,service-event-end,dnsmasq.postconf}`
(timestamped `.bak-gpvpn-*` copies are kept) and mounts the page. `gpvpn uninstall` removes exactly those blocks.

## Use

```sh
gpvpn config set portal vpn.example.com
gpvpn config set route.mode custom
gpvpn config add route.include 10.20.0.0/16 intranet.example.com "*.corp.example.com"
gpvpn config add dns.domains corp.example.com 10.in-addr.arpa
gpvpn connect            # prints the sign-in link when SAML is required
gpvpn saml               # paste the globalprotectcallback:... link (Ctrl-D)
gpvpn status
gpvpn disconnect
```

Everything above is also available in the web UI. Sign-in flow: open the printed/shown link from any
device on your LAN, sign in at your identity provider, copy the `globalprotectcallback:` link that the
browser tries to open (or *View page source* of the last page and copy everything) and paste it into the page/CLI.

### Settings (config.json, validated)

| key | meaning |
|---|---|
| `portal`, `connect_as`, `gateway` | where to connect; `gateway` empty = automatic by portal priority |
| `os`, `client_version`, `hip` | how the client presents itself |
| `route.mode` | `custom` (only `route.include`), `pushed` (gateway's split list), `both`, `full` |
| `route.include` | CIDR, address, host name (resolved through the VPN DNS once, at connect) or a `*.wildcard.domain` (see below) |
| `route.exclude` | CIDR or address kept off the tunnel |
| `route.nat`, `route.lan_sources`, `route.mss_clamp` | let LAN clients use the tunnel (masquerade, optional source restriction, MSS clamp) |
| `route.allow_conflicts` | allow prefixes that are more specific than existing routes (WireGuard etc.); equal prefixes are always refused |
| `dns.enabled`, `dns.domains` (a name covers its subdomains; `*.name` is accepted and means the same), `dns.servers`, `dns.use_pushed_domain`, `dns.rebind_ok` | which domains go to which DNS server while connected |
| `cookie_cache` | `off`, `ram` (default) or `disk`: remember the portal cookie so reconnects/boot skip SAML |
| `reconnect`, `autostart`, `tun`, `mtu`, `no_dtls`, `ignore_tls_errors`, `legacy_tls` (old portals without secure TLS renegotiation: enabled automatically when the portal needs it; affects only gpvpn's own prelogin, gpclient uses rustls/GnuTLS), `saml_browser` (`external` = portal ends with a `globalprotectcallback:` link; `embedded` = last page shows the result as text, use this if a GlobalProtect client on your PC grabs the callback link) | session behaviour (`tun` must be a dedicated name starting with `gp` or `vpn`) |

| `notify.*` | ntfy notification when a sign-in is needed: `enabled`, `url` (your server, no topic), `topic`, `token` (optional; write-only on the page), `events` (`reauth` = sign-in needed again / unattended start, `all` = every prompt), `priority`, `include_link` (sign-in link in the message, LAN-only and one-time), `insecure_tls` |
| `max_retries` | consecutive failed attempts or rejected sign-ins before giving up (default 5, 0 = never); retries back off 5 s, 10 s, ... up to 120 s (+-20 %) |

Settings are locked while the VPN is connecting/connected/reconnecting (page and CLI; `gpvpn config --force ...` on the router overrides).

Routing/DNS changes apply on the next connect (`gpvpn restart`). Routes that would shadow or steal
traffic from existing routes (LAN, WireGuard, …) are skipped with a warning.

### Notifications (ntfy)

```sh
gpvpn config set notify.url https://ntfy.example.com
gpvpn config set notify.topic gpvpn
gpvpn config set notify.token tk_xxxxxxxx      # only if the topic needs one (also settable on the page); stored in config.json (mode 0600), never shown again
gpvpn config set notify.enabled true
gpvpn notify test                              # or the "Send test notification" button on the page
```

When a sign-in is needed again (cookie rejected/expired, gateway asks for its own sign-in, or a boot-time autostart cannot
reuse a cookie) the router POSTs one message to `<url>/<topic>` with a tap-to-open link to the LAN sign-in page. At most one message per
minute. The very first sign-in after you pressed Connect yourself does not notify (set `notify.events all` for that).
The link only works from your LAN; set `notify.include_link false` if you do not want it to leave the router.

### Wildcard domains (`*.corp.example.com`)

A wildcard entry means "this domain and every subdomain". Addresses cannot be known in advance, so it works
dynamically: the domain is forwarded to the VPN DNS (dnsmasq `server=/…/` plus `ipset=/…/gpvpn_dst`); every address
dnsmasq returns for it lands in the ipset `gpvpn_dst`; LAN packets to those addresses get a firewall mark
(`0x6a0000/0xff0000`, mangle chain `GPVPN_MARK`) and two ip rules (pref 6900/6901) send them into routing table 106
(default via the tunnel). Existing more-specific routes (LAN, WireGuard, …) always win. Everything is created on
connect and removed on disconnect. Limits: used in modes `custom`/`both` only; needs `dns.enabled` and a reachable
VPN DNS server (otherwise ignored with a warning); only LAN (br0) clients' forwarded traffic is covered, not
traffic originated by the router itself; clients that bypass the router's dnsmasq (DoH/DoT, hard-coded DNS) are
not routed because dnsmasq never sees their lookups; learned addresses stay in the set until disconnect, and are lost at a disconnect/reconnect (a client that still holds a cached DNS answer keeps using the WAN path until its cache expires); IPv4 only.

## Footprint

Flash: a symlink and config.json (a few KB). USB ≈ 200 KB code + ≈ 11 MB sysroot + ≈ 13 MB per installed gpclient version (2 kept). RAM: nothing while
disconnected; ≈ 15 MB Python supervisor + gpclient while connected. No extra listening ports except the
one-shot sign-in listener (LAN address only, random port/path, only while a sign-in is pending; it also receives the pasted cookie / password directly from your browser).

## Tests

```sh
python3 tests/test_logic.py                                   # pure logic, runs anywhere
sh tools/deploy.sh && tar -cf - tests | ssh router 'cd /opt/var/gpvpn/tmp && tar -xf -'
# on the router:
cd /opt/var/gpvpn/tmp/tests
PYTHONPATH=/jffs/addons/gpvpn TMPDIR=/opt/tmp python3 -W ignore e2e_router.py      # dummy tun, real ip/iptables, throw-away dnsmasq, fake gpclient + mock portal
PYTHONPATH=/jffs/addons/gpvpn TMPDIR=/opt/tmp python3 -W ignore test_merlin_router.py  # hook installer on copies of your scripts
```

## Verification status

**Verified on the target router (RT-BE88U, 3006.102.7)** — unit tests (44), end-to-end tests (29) and
firmware-integration tests (8), all passing, plus independent code reviews (findings fixed):
sysroot + patched gpclient start natively; vpnc-script logic for custom/pushed/both modes, exclusions,
conflict skipping, gateway pin and idempotent teardown (dummy tun, real `ip`/`iptables`); firewall chains
idempotent; dnsmasq snippet forwards only the listed domains in a throw-away dnsmasq (rebind allowed/blocked);
supervisor flows against a mock portal and fake gpclient (SAML sign-in incl. LAN one-shot listener, password
mode, crash → reconnect from cookie cache, rejected cookie → sign-in again, disconnect while waiting, bad
portal); hook install/uninstall on copies of the real `/jffs/scripts` files (byte-identical restore,
`dnsmasq --test`); menu bind-mount; page → router command channel round-trip; wildcard routing
(ipset/mangle mark/ip rules/table 106 created, idempotent, fully removed; a throw-away dnsmasq fills the real ipset;
`ip route get … mark` goes through the tunnel); `dns.domains` wildcards; legacy-TLS retry (unit test with a patched
opener, and a read-only prelogin from the router against the real portal, which needs it).
The ntfy request format is verified against a local HTTP server only (not against a real ntfy server yet). `gpvpn install` has been run on the real router (hooks, page, menu) and one `service restart_dnsmasq` was checked.

**NOT RUN** (needs a real portal/credentials or changes the live router): a live GlobalProtect login and
tunnel; gpclient's own TLS handshake with a legacy-renegotiation portal (gpclient uses rustls/GnuTLS; only the Python prelogin was
verified); the `saml_browser=embedded` flow against the real portal; the POST-binding sign-in page against a real identity provider; wildcard routing with real LAN client
traffic and the live dnsmasq (restart with the ipset lines); the page's JavaScript beyond loading in a browser;
`route.mode=full` live; MFA/OTP prompts (unsupported); IPv6; `--ignore-tls-errors` behaviour at the openconnect stage.

## License

MIT, see [LICENSE](LICENSE). gpvpn downloads the upstream `gpclient` (GPL-3.0) at install time; it is not part of this repository.

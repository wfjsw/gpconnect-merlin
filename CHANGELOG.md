# Changelog

## 0.1.0

First release.

- Manage upstream `gpclient` releases (install / switch / remove / update check, sha256-verified) with a private Debian sysroot; no GUI, no chroot, no resident daemon while disconnected.
- Page in the Merlin web UI (VPN > GlobalProtect): status, connect/disconnect, SAML sign-in, all settings; CLI `gpvpn` with the same functions.
- Split tunnels: `custom` / `pushed` / `both` / `full`, includes/excludes, host names, `*.wildcard.domain` entries (dnsmasq ipset + fwmark policy routing), conflict protection against existing routes.
- SAML through the router page: LAN-only one-shot sign-in link, paste-back (direct to the supervisor, not via flash); `saml_browser=embedded` mode for portals whose callback link launches a local GlobalProtect client; a `gpauth` stand-in so the gateway's own SAML step uses the same flow.
- dnsmasq integration through a generated conf-file (never `/etc/hosts`); `*.` wildcards accepted in `dns.domains`.
- Legacy TLS renegotiation fallback for old PAN-OS portals (prelogin).
- `max_retries` cap with jittered backoff; settings locked while connected.
- ntfy notification (own server, optional token) when a re-authentication is needed.
- Hook installer with backups and exact uninstall; firewall watchdog; crash cleanup from a journal.

Not verified: a live GlobalProtect login/tunnel against every portal type; MFA/OTP prompts (unsupported); IPv6.

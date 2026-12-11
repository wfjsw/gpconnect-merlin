<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<html xmlns:v>
<head>
<meta http-equiv="X-UA-Compatible" content="IE=Edge"/>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta HTTP-EQUIV="Pragma" CONTENT="no-cache">
<meta HTTP-EQUIV="Expires" CONTENT="-1">
<link rel="shortcut icon" href="images/favicon.png">
<link rel="icon" href="images/favicon.png">
<title>GlobalProtect VPN</title>
<link rel="stylesheet" type="text/css" href="index_style.css">
<link rel="stylesheet" type="text/css" href="form_style.css">
<script language="JavaSCript" type="text/javascript" src="/js/jquery.js"></script>
<script language="JavaScript" type="text/javascript" src="/state.js"></script>
<script language="JavaScript" type="text/javascript" src="/general.js"></script>
<script language="JavaScript" type="text/javascript" src="/popup.js"></script>
<style>
#gp .sect { margin: 14px 0 6px; font-weight: bold; font-size: 13px; color: #FFCC00; }
#gp table.FormTable td, #gp table.FormTable th { padding: 5px 8px; }
#gp input[type=text], #gp input[type=password], #gp select { margin: 1px 0; }
#gp textarea { width: 95%; font-family: monospace; font-size: 12px; }
#gp .badge { display: inline-block; padding: 2px 10px; border-radius: 10px; font-weight: bold; color: #fff; background: #777; }
#gp .badge.connected { background: #2e9e4f; }
#gp .badge.connecting, #gp .badge.starting, #gp .badge.prelogin, #gp .badge.reconnecting { background: #d98a00; }
#gp .badge.need_auth { background: #1b75bb; }
#gp .badge.error { background: #c0392b; }
#gp .warn { color: #ffb347; }
#gp .err { color: #ff7b7b; }
#gp .muted { color: #aaa; }
#gp .row-btn { margin-left: 4px; }
#gp .help { color: #aaa; font-size: 11px; display: block; }
#gp pre { white-space: pre-wrap; word-break: break-all; font-size: 11px; max-height: 220px; overflow: auto; margin: 0; }
#gp a { color: #5bc0ff; word-break: break-all; }
</style>
<script>
var POLL_MS = 2000;
var doc = null, dirty = false, saveWaiting = false, lastCfg = "", lastSeenResult = "", pendingId = "";

function initial() {
    show_menu();
    var mark = function (e) { if (e.target && e.target.id && e.target.id.indexOf("c_") == 0) dirty = true; };
    g("gp").addEventListener("input", mark);
    g("gp").addEventListener("change", mark);
    // highlight whichever userN.asp slot we were given
    document.form.current_page.value = document.form.next_page.value = location.pathname.split("/").pop() || "";
    poll();
    setInterval(poll, POLL_MS);
}

/* ---------------------------------------------------------- transport */
function b64utf8(s) { return btoa(unescape(encodeURIComponent(s))); }

function sendCmd(obj, quiet) {
    obj.id = String(Date.now()) + Math.floor(Math.random() * 1000);
    pendingId = obj.id;
    var b64 = b64utf8(JSON.stringify(obj));
    var chunks = [];
    for (var i = 0; i < b64.length; i += 1000) chunks.push(b64.substr(i, 1000));
    if (chunks.length > 300) { toast("command too large", true); return; }
    var c = { gpvpn_cn: String(chunks.length) };
    for (var j = 0; j < chunks.length; j++) c["gpvpn_c" + j] = chunks[j];
    document.getElementById("amng_custom").value = JSON.stringify(c);
    document.form.action_script.value = "start_gpvpn";
    document.form.action_wait.value = "1";
    document.form.submit();
    if (!quiet) toast("sent: " + obj.cmd, false);
    setTimeout(poll, 1200);
}

function poll() {
    var x = new XMLHttpRequest();
    x.open("GET", "/ext/gpvpn/status.json?_=" + Date.now(), true);
    x.onreadystatechange = function () {
        if (x.readyState != 4) return;
        if (x.status != 200) { setBanner("status not available yet (is the service installed and booted?)"); return; }
        try { doc = JSON.parse(x.responseText); } catch (e) { return; }
        setBanner("");
        render();
    };
    x.send();
}

function setBanner(t) { document.getElementById("banner").textContent = t; }
function toast(t, bad) { var e = document.getElementById("toast"); e.textContent = t; e.className = bad ? "err" : "muted"; }
function g(id) { return document.getElementById(id); }
function txt(id, v) { g(id).textContent = v; }

function fmtBytes(n) {
    if (!n) return "0 B";
    var u = ["B", "KB", "MB", "GB", "TB"], i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return n.toFixed(i ? 1 : 0) + " " + u[i];
}
function fmtDur(s) {
    var d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
    return (d ? d + "d " : "") + (h || d ? h + "h " : "") + m + "m " + (s % 60) + "s";
}

/* -------------------------------------------------------------- render */
function render() {
    var st = doc.status || {}, cfg = doc.config || {};
    var b = g("badge");
    b.className = "badge " + (st.state || "idle");
    b.textContent = (st.state || "idle").replace("_", " ");
    txt("msg", st.message || "");
    var age = Math.round(Date.now() / 1000 - doc.ts);
    txt("age", age > 30 ? "(status is " + age + "s old)" : "");
    var connected = st.state == "connected";
    g("details").style.display = connected ? "" : "none";
    if (connected) {
        txt("d_gw", st.gateway || "-");
        txt("d_ip", (st.ip || "-") + " on " + (st.iface || ""));
        txt("d_up", fmtDur(st.uptime || 0) + "   down " + fmtBytes(st.rx_bytes) + " / up " + fmtBytes(st.tx_bytes));
        txt("d_dns", (st.dns || []).join(", ") || "-");
        txt("d_routes", (st.routes || []).join("  ") || "-");
    }
    var w = g("warnings"); w.textContent = "";
    (st.warnings || []).forEach(function (t) { var d = document.createElement("div"); d.className = "warn"; d.textContent = "! " + t; w.appendChild(d); });

    var active = ["starting", "prelogin", "need_auth", "connecting", "connected", "reconnecting", "disconnecting"].indexOf(st.state) >= 0;
    g("btn_connect").disabled = active;
    g("btn_disconnect").disabled = !active;
    g("btn_restart").disabled = !active;

    // settings are locked while the tunnel is being built / up (they apply on the next connect anyway)
    var locked = ["connecting", "connected", "reconnecting"].indexOf(st.state) >= 0;
    g("lock_note").style.display = locked ? "" : "none";
    var els = g("gp").getElementsByTagName("*");
    for (var i = 0; i < els.length; i++) {
        if (els[i].id && els[i].id.indexOf("c_") == 0) els[i].disabled = locked;
    }
    g("btn_save").disabled = locked;

    var needSaml = st.state == "need_auth" && st.auth_kind == "saml";
    var needPw = st.state == "need_auth" && st.auth_kind == "password";
    g("saml_box").style.display = needSaml ? "" : "none";
    g("pw_box").style.display = needPw ? "" : "none";
    if (needSaml) {
        var a = g("saml_link"); a.href = st.saml_url; a.textContent = st.saml_url;
        txt("saml_left", Math.max(0, Math.round((st.saml_deadline - Date.now() / 1000) / 60)) + " min left");
    }
    if (needPw && !g("pw_user").value) g("pw_user").value = cfg.user || "";

    var r = doc.last_result;
    if (saveWaiting && r && r.id == pendingId && !r.busy) {
        saveWaiting = false;
        dirty = !r.ok;                       // saved: show what was stored; failed: keep the user's edits
    }
    if (r && r.id) {
        var line = (r.busy ? "working: " : (r.ok ? "done: " : "failed: ")) + r.message;
        if (r.id == pendingId || r.id != lastSeenResult) toast(line, !r.ok && !r.busy);
        if (!r.busy) lastSeenResult = r.id;
    }
    txt("logtail", doc.log || "");
    // refill the form only from a changed stored config and never over unsaved edits
    if (!dirty && JSON.stringify(cfg) != lastCfg) fillForm(cfg);
    renderVersions();
}

/* ------------------------------------------------------------- config */
var F_BOOL = ["hip", "ignore_tls_errors", "legacy_tls", "no_dtls", "reconnect", "autostart"];
var F_STR = ["portal", "gateway", "user", "client_version", "tun"];
var F_SEL = ["connect_as", "os", "cookie_cache", "saml_browser"];

function lines(v) { return (v || []).join("\n"); }
function fillForm(cfg) {
    F_STR.forEach(function (k) { g("c_" + k).value = cfg[k] || ""; });
    F_SEL.forEach(function (k) { g("c_" + k).value = cfg[k]; });
    F_BOOL.forEach(function (k) { g("c_" + k).checked = !!cfg[k]; });
    g("c_mtu").value = cfg.mtu || 0;
    g("c_reconnect_timeout").value = cfg.reconnect_timeout;
    g("c_max_retries").value = (cfg.max_retries === undefined ? 5 : cfg.max_retries);   // older supervisor: field not published yet
    var r = cfg.route || {}, d = cfg.dns || {};
    g("c_route_mode").value = r.mode;
    g("c_route_include").value = lines(r.include);
    g("c_route_exclude").value = lines(r.exclude);
    g("c_route_lan_sources").value = lines(r.lan_sources);
    ["nat", "mss_clamp", "allow_conflicts"].forEach(function (k) { g("c_route_" + k).checked = !!r[k]; });
    g("c_dns_enabled").checked = !!d.enabled;
    g("c_dns_domains").value = lines(d.domains);
    g("c_dns_servers").value = lines(d.servers);
    g("c_dns_use_pushed_domain").checked = !!d.use_pushed_domain;
    g("c_dns_rebind_ok").checked = !!d.rebind_ok;
    var n = cfg.notify || {};
    g("c_notify_enabled").checked = !!n.enabled;
    g("c_notify_url").value = n.url || "";
    g("c_notify_topic").value = n.topic || "";
    g("c_notify_events").value = n.events || "reauth";
    g("c_notify_priority").value = n.priority || "high";
    g("c_notify_include_link").checked = n.include_link !== false;
    g("c_notify_insecure_tls").checked = !!n.insecure_tls;
    txt("notify_token_state", n.token_set ? "set" : "not set");
    g("c_notify_token").value = "";
    g("c_notify_token_clear").checked = false;
    dirty = false;
    lastCfg = JSON.stringify(cfg);
}
function list(id) { return g(id).value.split(/[\s,]+/).filter(function (x) { return x; }); }
function collectForm() {
    var c = {};
    F_STR.forEach(function (k) { c[k] = g("c_" + k).value.trim(); });
    F_SEL.forEach(function (k) { c[k] = g("c_" + k).value; });
    F_BOOL.forEach(function (k) { c[k] = g("c_" + k).checked; });
    c.mtu = parseInt(g("c_mtu").value || "0", 10);
    c.reconnect_timeout = parseInt(g("c_reconnect_timeout").value || "0", 10);
    c.max_retries = parseInt(g("c_max_retries").value || "0", 10);
    c.route = { mode: g("c_route_mode").value, include: list("c_route_include"), exclude: list("c_route_exclude"),
        lan_sources: list("c_route_lan_sources"), nat: g("c_route_nat").checked,
        mss_clamp: g("c_route_mss_clamp").checked, allow_conflicts: g("c_route_allow_conflicts").checked };
    c.dns = { enabled: g("c_dns_enabled").checked, domains: list("c_dns_domains"), servers: list("c_dns_servers"),
        use_pushed_domain: g("c_dns_use_pushed_domain").checked, rebind_ok: g("c_dns_rebind_ok").checked };
    c.notify = { enabled: g("c_notify_enabled").checked, url: g("c_notify_url").value.trim(),
        topic: g("c_notify_topic").value.trim(), events: g("c_notify_events").value,
        priority: g("c_notify_priority").value, include_link: g("c_notify_include_link").checked,
        insecure_tls: g("c_notify_insecure_tls").checked };
    // the stored token is never sent to the page; a typed one replaces it, "remove" clears it, empty keeps it
    if (g("c_notify_token_clear").checked) c.notify.token = "";
    else if (g("c_notify_token").value.trim()) c.notify.token = g("c_notify_token").value.trim();
    return c;
}
function saveConfig() { dirty = true; saveWaiting = true; sendCmd({ cmd: "config", config: collectForm() }); }

/* ------------------------------------------------------------ actions */
function doConnect() { sendCmd({ cmd: "connect" }); }
function doDisconnect() { sendCmd({ cmd: "disconnect" }); }
function doRestart() { sendCmd({ cmd: "reconnect" }); }
/* Secrets go straight from this browser to the router's one-time sign-in listener
   (memory only). Only if that is impossible (e.g. this page was opened over https and
   the listener is plain http) do we offer, with an explicit confirmation, the settings
   file route, which touches flash for a moment. */
function directSubmit(body, fallbackCmd, onSent) {
    var url = doc && doc.status && doc.status.submit_url;
    var fallback = function () {
        if (confirm("The browser cannot reach the router's sign-in listener directly (admin page over https?).\n\n" +
                "Send it through the router's settings file instead? It is written to flash briefly and removed once processed.\n\n" +
                "Cancel to use the command line instead:  gpvpn saml  /  gpvpn password")) {
            sendCmd(fallbackCmd);
            onSent();
        }
    };
    if (!url) { fallback(); return; }
    try {
        var x = new XMLHttpRequest();
        x.open("POST", url, true);
        x.setRequestHeader("Content-Type", "text/plain");
        x.timeout = 15000;
        x.onreadystatechange = function () {
            if (x.readyState != 4) return;
            var r = null;
            if (x.status == 200) { try { r = JSON.parse(x.responseText); } catch (e) { r = null; } }
            if (!r) { fallback(); return; }
            if (r.ok) { onSent(); toast("sent - connecting", false); setTimeout(poll, 800); }
            else toast("rejected: " + r.error, true);
        };
        x.send(JSON.stringify(body));
    } catch (e) { fallback(); }
}
function submitSaml() {
    var t = g("saml_text").value;
    if (!t.trim()) { toast("paste the callback link or page source first", true); return; }
    directSubmit({ text: t }, { cmd: "saml_submit", text: t }, function () { g("saml_text").value = ""; });
}
function submitPw() {
    var u = g("pw_user").value, p = g("pw_pass").value;
    directSubmit({ user: u, password: p }, { cmd: "password", user: u, password: p }, function () { g("pw_pass").value = ""; });
}

/* ----------------------------------------------------------- versions */
function renderVersions() {
    var v = doc.versions || {}, tb = g("ver_rows");
    tb.textContent = "";
    (v.installed || []).forEach(function (it) {
        var tr = document.createElement("tr");
        var td = document.createElement("td"); td.textContent = it.version + (it.current ? "  (active)" : ""); tr.appendChild(td);
        td = document.createElement("td"); td.className = "muted";
        td.textContent = it.installed ? new Date(it.installed * 1000).toISOString().slice(0, 10) : ""; tr.appendChild(td);
        td = document.createElement("td");
        if (!it.current) {
            var u = document.createElement("input"); u.type = "button"; u.className = "button_gen row-btn"; u.value = "Use";
            u.onclick = function () { sendCmd({ cmd: "version_use", version: it.version }); }; td.appendChild(u);
            var r = document.createElement("input"); r.type = "button"; r.className = "button_gen row-btn"; r.value = "Remove";
            r.onclick = function () { if (confirm("Remove version " + it.version + "?")) sendCmd({ cmd: "version_remove", version: it.version }); };
            td.appendChild(r);
        }
        tr.appendChild(td); tb.appendChild(tr);
    });
    if (!(v.installed || []).length) { var e = document.createElement("tr"); e.innerHTML = "<td colspan=3 class=err>no gpclient installed</td>"; tb.appendChild(e); }
    var c = v.check;
    g("ver_check").textContent = !c ? "not checked yet" : (c.error ? "check failed: " + c.error :
        (c.update ? "update available: " + c.latest : "up to date (latest " + c.latest + ")"));
    g("btn_ver_latest").value = c && c.update ? "Install " + c.latest : "Install latest";
}
function installVersion(ver) { sendCmd({ cmd: "version_install", version: ver || "latest" }); }
</script>
</head>
<body onload="initial();" onunLoad="return unload_body();" class="bg">
<div id="TopBanner"></div>
<div id="Loading" class="popup_bg"></div>
<iframe name="hidden_frame" id="hidden_frame" src="" width="0" height="0" frameborder="0"></iframe>
<form method="post" name="form" id="ruleForm" action="/start_apply.htm" target="hidden_frame" onsubmit="return false;">
<input type="hidden" name="current_page" value="">
<input type="hidden" name="next_page" value="">
<input type="hidden" name="modified" value="0">
<input type="hidden" name="action_mode" value="apply">
<input type="hidden" name="action_script" value="start_gpvpn">
<input type="hidden" name="action_wait" value="1">
<input type="hidden" name="first_time" value="">
<input type="hidden" name="SystemCmd" value="">
<input type="hidden" name="preferred_lang" id="preferred_lang" value="<% nvram_get("preferred_lang"); %>">
<input type="hidden" name="firmver" value="<% nvram_get("firmver"); %>">
<input type="hidden" name="amng_custom" id="amng_custom" value="">
<table class="content" align="center" cellpadding="0" cellspacing="0">
<tr>
<td width="17">&nbsp;</td>
<td valign="top" width="202">
<div id="mainMenu"></div>
<div id="subMenu"></div></td>
<td valign="top">
<div id="tabMenu" class="submenuBlock"></div>
<table width="98%" border="0" align="left" cellpadding="0" cellspacing="0">
<tr>
<td valign="top">
<table width="760px" border="0" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTitle" id="FormTitle">
<tbody>
<tr bgcolor="#4D595D">
<td valign="top">
<div id="gp">
<div>&nbsp;</div>
<div class="formfonttitle">VPN - GlobalProtect</div>
<div style="margin:0 5px;" class="splitLine"></div>
<div id="banner" class="err"></div>

<div class="sect">Status</div>
<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
<tr><th width="25%">State</th><td><span id="badge" class="badge">idle</span> <span id="msg"></span> <span id="age" class="muted"></span></td></tr>
<tbody id="details" style="display:none">
<tr><th>Gateway</th><td id="d_gw"></td></tr>
<tr><th>Tunnel</th><td id="d_ip"></td></tr>
<tr><th>Session</th><td id="d_up"></td></tr>
<tr><th>VPN DNS</th><td id="d_dns"></td></tr>
<tr><th>Routes into VPN</th><td id="d_routes" style="word-break:break-all"></td></tr>
</tbody>
<tr><th>Actions</th><td>
<input type="button" id="btn_connect" class="button_gen" value="Connect" onclick="doConnect()">
<input type="button" id="btn_disconnect" class="button_gen row-btn" value="Disconnect" onclick="doDisconnect()">
<input type="button" id="btn_restart" class="button_gen row-btn" value="Reconnect" onclick="doRestart()">
<input type="button" id="btn_cleanup" class="button_gen row-btn" value="Clean up" title="Remove leftover routes, firewall rules and DNS entries after a crash" onclick="sendCmd({cmd:'cleanup'})">
<div id="warnings"></div>
<div id="toast" class="muted"></div>
</td></tr>
</table>

<div id="saml_box" style="display:none">
<div class="sect">Sign in (SAML)</div>
<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
<tr><td>
<ol style="margin:0 0 6px 18px">
<li>Open <a id="saml_link" href="#" target="_blank" rel="noopener"></a> <span id="saml_left" class="muted"></span> and sign in with your company account.</li>
<li>When it finishes, the browser tries to open a <code>globalprotectcallback:</code> link (or shows a page). Copy that link - or use <i>View page source</i> on the last page and copy everything - and paste it below.</li>
</ol>
<textarea id="saml_text" rows="4" placeholder="globalprotectcallback:... or page source"></textarea><br>
<input type="button" class="button_gen" value="Submit" onclick="submitSaml()">
<span class="help">The pasted text contains a login cookie. It goes straight from this browser to the router's one-time sign-in listener and is kept in memory only.</span>
</td></tr>
</table>
</div>

<div id="pw_box" style="display:none">
<div class="sect">Sign in</div>
<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
<tr><th width="25%">Username</th><td><input type="text" id="pw_user" class="input_25_table" autocomplete="off"></td></tr>
<tr><th>Password</th><td><input type="password" id="pw_pass" class="input_25_table" autocomplete="off">
<input type="button" class="button_gen row-btn" value="Sign in" onclick="submitPw()">
<span class="help">Sent straight to the router's one-time sign-in listener and kept in memory only (for reconnects).</span></td></tr>
</table>
</div>

<div id="lock_note" class="warn" style="display:none">Settings are locked while the VPN is connected. Disconnect to change them.</div>
<div class="sect">Connection</div>
<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
<tr><th width="25%">Portal</th><td><input type="text" id="c_portal" class="input_25_table" maxlength="260" placeholder="vpn.example.com">
<select id="c_connect_as"><option value="portal">portal</option><option value="gateway">gateway</option></select></td></tr>
<tr><th>Preferred gateway</th><td><input type="text" id="c_gateway" class="input_25_table" maxlength="260" placeholder="automatic">
<span class="help">Leave empty to try the gateways in the portal's priority order.</span></td></tr>
<tr><th>Username</th><td><input type="text" id="c_user" class="input_25_table" maxlength="128" autocomplete="off">
<span class="help">Only used when the portal asks for a password instead of SAML.</span></td></tr>
<tr><th>Present as</th><td><select id="c_os"><option>Linux</option><option>Windows</option><option>Mac</option></select>
client version <input type="text" id="c_client_version" size="10" maxlength="32" placeholder="default"></td></tr>
<tr><th>Sign-in result</th><td><select id="c_saml_browser"><option value="external">callback link (globalprotectcallback:)</option><option value="embedded">page text (no client launch)</option></select>
<span class="help">If a GlobalProtect client on your PC grabs the callback link, choose "page text". After signing in, leave the last page open, press F12, open Console and run <code>copy(new XMLSerializer().serializeToString(document))</code>, then paste here (Ctrl+U does not work: that page was a POST answer and is not cached). Alternative: open F12 &rarr; Network <i>before</i> signing in, tick "Preserve log", then copy the last request's Response.</span></td></tr>
<tr><th>Remember sign-in</th><td><select id="c_cookie_cache"><option value="off">no</option><option value="ram">in RAM (lost at reboot)</option><option value="disk">on the USB disk</option></select>
<span class="help">Lets reconnects (and boot, with autostart) skip the SAML step while the portal still accepts the cookie.</span></td></tr>
<tr><th>Options</th><td>
<label><input type="checkbox" id="c_reconnect"> keep reconnecting</label>
<label><input type="checkbox" id="c_autostart"> connect at boot</label>
<label><input type="checkbox" id="c_hip"> send HIP report</label>
<label><input type="checkbox" id="c_no_dtls"> no DTLS/ESP</label>
<label><input type="checkbox" id="c_ignore_tls_errors"> ignore TLS errors</label>
<label><input type="checkbox" id="c_legacy_tls"> allow legacy TLS renegotiation (old portals; set automatically when needed)</label><br>
tunnel <input type="text" id="c_tun" size="5" maxlength="11"> MTU <input type="text" id="c_mtu" size="5" maxlength="4">
reconnect timeout <input type="text" id="c_reconnect_timeout" size="5" maxlength="5"> s
max retries <input type="text" id="c_max_retries" size="3" maxlength="4"> <span class="help">consecutive failed attempts or rejected sign-ins before giving up (0 = never)</span></td></tr>
</table>

<div class="sect">Split tunnel</div>
<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
<tr><th width="25%">Which traffic</th><td><select id="c_route_mode">
<option value="custom">only my list below</option>
<option value="pushed">only what the gateway pushes</option>
<option value="both">gateway list + my list</option>
<option value="full">everything (full tunnel)</option></select></td></tr>
<tr><th>Include</th><td><textarea id="c_route_include" rows="4" placeholder="10.0.0.0/8&#10;192.0.2.7&#10;intranet.example.com&#10;*.corp.example.com"></textarea>
<span class="help">One per line: CIDR, address, a host name (resolved once through the VPN DNS at connect time), or a
<b>*.wildcard.domain</b> (that domain and all its subdomains: the router asks the VPN DNS, and whatever addresses come back are routed
into the VPN from then on; modes "only my list" / "gateway list + my list", DNS forwarding must be enabled; more specific existing routes such as LAN or WireGuard still win).</span></td></tr>
<tr><th>Exclude</th><td><textarea id="c_route_exclude" rows="2" placeholder="10.1.0.0/16"></textarea>
<span class="help">Kept off the tunnel (useful with full tunnel or broad pushed ranges).</span></td></tr>
<tr><th>LAN clients</th><td>
<label><input type="checkbox" id="c_route_nat"> NAT (masquerade) LAN traffic into the tunnel</label>
<label><input type="checkbox" id="c_route_mss_clamp"> clamp TCP MSS</label><br>
only these sources: <input type="text" id="c_route_lan_sources" class="input_25_table" placeholder="all LAN clients (or 192.168.50.0/26, ...)">
<span class="help">Routes that overlap WireGuard/WARP/LAN routes are skipped unless you allow conflicts:
<label><input type="checkbox" id="c_route_allow_conflicts"> allow more-specific overlaps</label></span></td></tr>
</table>

<div class="sect">DNS (dnsmasq)</div>
<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
<tr><th width="25%">Forward to VPN DNS</th><td><label><input type="checkbox" id="c_dns_enabled"> enabled while connected</label>
<textarea id="c_dns_domains" rows="3" placeholder="corp.example.com&#10;*.dept.example.com&#10;10.in-addr.arpa"></textarea>
<span class="help">Domains answered by the VPN's DNS; a name covers all its subdomains too, and the <b>*.</b> wildcard form is accepted (same meaning). Written to a dnsmasq config file, never to /etc/hosts. dnsmasq restarts on connect and disconnect (about a second).</span></td></tr>
<tr><th>DNS servers</th><td><textarea id="c_dns_servers" rows="1" placeholder="from the gateway"></textarea>
<label><input type="checkbox" id="c_dns_use_pushed_domain"> also forward the gateway's default domain</label>
<label><input type="checkbox" id="c_dns_rebind_ok"> allow private-IP answers (rebind)</label></td></tr>
</table>

<div class="sect">Notifications (ntfy)</div>
<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
<tr><th width="25%">Server / topic</th><td><label><input type="checkbox" id="c_notify_enabled"> notify me when a sign-in is needed</label><br>
<input type="text" id="c_notify_url" class="input_25_table" maxlength="260" placeholder="https://ntfy.example.com">
topic <input type="text" id="c_notify_topic" size="16" maxlength="64" placeholder="gpvpn">
<span class="help">Your own ntfy server.</span><br>
Access token <input type="password" id="c_notify_token" size="24" maxlength="200" autocomplete="new-password" placeholder="leave empty to keep">
<label><input type="checkbox" id="c_notify_token_clear"> remove the stored token</label>
<span class="help">Currently: <b id="notify_token_state">-</b>. Only needed if the topic requires one. It is stored in the router's config file (not shown again) and passes through the router's settings channel once when you save.</span></td></tr>
<tr><th>When</th><td><select id="c_notify_events"><option value="reauth">only re-authentication (and unattended starts)</option><option value="all">every sign-in prompt</option></select>
priority <select id="c_notify_priority"><option>min</option><option>low</option><option>default</option><option>high</option><option>max</option></select>
<label><input type="checkbox" id="c_notify_include_link"> include the sign-in link (works from your LAN only; tap to open)</label>
<label><input type="checkbox" id="c_notify_insecure_tls"> accept a self-signed server certificate</label><br>
<input type="button" id="btn_notify_test" class="button_gen row-btn" value="Send test notification" onclick="sendCmd({cmd:'notify_test'})">
<span class="help">Uses the saved settings.</span></td></tr>
</table>
<div class="apply_gen"><input type="button" id="btn_save" class="button_gen" value="Save settings" onclick="saveConfig()">
<span class="help">Routing and DNS changes take effect on the next connect (use Reconnect).</span></div>

<div class="sect">Client version</div>
<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
<thead><tr><th>Installed</th><th>Date</th><th></th></tr></thead>
<tbody id="ver_rows"></tbody>
<tr><td colspan="3"><span id="ver_check" class="muted"></span><br>
<input type="button" class="button_gen" value="Check for updates" onclick="sendCmd({cmd:'version_check'})">
<input type="button" id="btn_ver_latest" class="button_gen row-btn" value="Install latest" onclick="installVersion('latest')">
specific: <input type="text" id="ver_specific" size="8" maxlength="16" placeholder="3.7.0">
<input type="button" class="button_gen row-btn" value="Install" onclick="installVersion(g('ver_specific').value)"></td></tr>
</table>

<div class="sect">Log</div>
<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
<tr><td><pre id="logtail"></pre></td></tr>
</table>
</div>
</td>
</tr>
</tbody>
</table>
</td>
</tr>
</table>
</td>
<td width="10" align="center" valign="top">&nbsp;</td>
</tr>
</table>
<div id="footer"></div>
</form>
</body>
</html>

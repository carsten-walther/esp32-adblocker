// Dashboard texts. English is the fallback for any key missing in another language.
// Markup is allowed only in keys used via data-i18n-html; everything else is set as plain text.
const I18N = {
    en: {
        'nav.ov': 'Overview', 'nav.lg': 'Log', 'nav.bl': 'Blocklist', 'nav.nw': 'Network', 'nav.sy': 'System',
        credwarn: '<b>Default credentials in use.</b> WEB_PASS/OTA_PASS in <code>secrets.h</code> are still the placeholder values — anyone can read them in the public repo. While WEB_PASS is a placeholder, every change from this dashboard is locked (403). Set real values and reflash.',
        blwarn: '<b>Blocklist not readable.</b> The stored list is in an unsupported (old 5-byte) format, so nothing is blocked and all lookups are forwarded. Build a new <code>blocklist.bin</code> with <code>tools/build_blocklist.py</code> and upload it under <i>Blocklist</i>, or let the remote auto-update fetch a v2 list.',
        pauseUntil: 'until I re-enable', pause: 'Pause', resume: 'Resume',
        active: 'Blocking active', paused: 'Paused', pausedIn: 'Paused — resumes in {0}s',
        'h.clients': 'Clients', 'th.client': 'Client', 'th.blocked': 'Blocked', 'th.allowed': 'Allowed',
        'th.time': 'Time', 'th.domain': 'Domain', 'th.result': 'Result',
        banned: 'BANNED', ban: 'Ban', unban: 'Unban',
        'h.recording': 'Recording', logOn: 'Enable logging', logOff: 'Disable logging',
        recording: '● recording', off: 'off', clear: 'Clear',
        lgHint: 'Shows the last 256 queries with client IP, domain and result. It is kept in RAM only: wiped when logging is switched off or the device restarts, never written to flash. Logging is off after every restart. This is personal data — switch it on only where you are allowed to. Domains appear lowercase and without <code>www.</code>.',
        'h.queries': 'Queries', 'f.all': 'All', 'f.blocked': 'Blocked', 'f.allowed': 'Allowed',
        'lgq.ph': 'filter by domain or client IP', noEntries: 'no entries',
        'ls.allowed': 'allowed', 'ls.blocked': 'blocked', 'ls.cache': 'cache', 'ls.banned': 'banned', 'ls.limited': 'limited',
        'h.custom': 'Custom blocked domains', blockDomain: 'Block domain',
        customHint: 'A blocked domain also blocks its subdomains.', remove: 'Remove', noneYet: 'none yet',
        'h.autoupd': 'Automatic update', every: 'every', save: 'Save', fetchNow: 'Fetch now', fetching: 'fetching...',
        autoHint: 'The device pulls a prebuilt <code>blocklist.bin</code> on that schedule. Last result:',
        autoWarn: 'The download is not authenticated: HTTPS certificates are not verified and plain HTTP is accepted, so anyone on the network path could swap the list. Use it only on a network you trust.',
        'h.upload': 'Manual upload', uploadBtn: 'Upload blocklist',
        uploadHint: 'Build <code>blocklist.bin</code> with <code>tools/build_blocklist.py</code>, then upload it here — no USB needed.',
        'h.upstream': 'Upstream DNS', primary: 'Primary', secondary: 'Secondary', presets: 'Presets',
        routerDns: "Router's DNS", defaultDns: 'Default (Quad9)', 'dns2.ph': 'optional, e.g. 1.1.1.1',
        upstreamHint: "Allowed lookups are forwarded to the primary. If it doesn't answer within 0.8 s the secondary is asked too; an empty secondary field removes it. Keep the default if this box is the <i>backup</i> for a Pi-hole/AdGuard your router hands out — forwarding there fails exactly when the backup is needed.",
        'h.health': 'Resolver health', 'h.useAsDns': 'Use this device as DNS', address: 'Address',
        useAsDnsHint: "Enter this address as the DNS server in your router's DHCP settings, then reconnect your devices or renew their leases so they pick it up. Keep a public resolver (e.g. <code>9.9.9.9</code>) as the second DNS entry if your router has one: if this device is off or restarting, name resolution then keeps working, just without blocking. The menu names differ between routers. If your router also announces an IPv6 DNS server, devices may use that one and bypass the blocker.",
        'h.device': 'Device', 'h.firmware': 'Firmware update', flashBtn: 'Flash firmware',
        firmwareHint: 'Upload <code>.pio/build/&lt;env&gt;/firmware.bin</code> (<code>esp32dev</code>) — the device verifies it and reboots into it.',
        'h.maint': 'Maintenance', restart: 'Restart', forgetBtn: 'Forget WiFi',
        restartHint: 'Reboots the device; DNS is unavailable for a few seconds and the dashboard has to be reloaded afterwards. Settings and the blocklist are kept, the query log and the counters are reset.',
        forgetHint: 'Reboots into the setup access point so the device can join another network.',
        cfmRestart: 'Restart the device? DNS is unavailable for a few seconds.',
        cfmForget: 'Forget saved WiFi and reboot into the setup portal?',
        forgetDone: 'Saved WiFi cleared — rebooting into the setup portal.',
        'k.blocked': 'Blocked', 'k.allowed': 'Allowed', 'k.domains': 'Blocklist domains', 'k.clients': 'Clients',
        'k.cache': 'Cache hits', 'k.uptimeout': 'Upstream timeouts', 'k.failover': 'Failovers', 'k.tablefull': 'Query table full',
        'k.foreign': 'Non-LAN dropped', 'k.limited': 'Rate-limited',
        'k.wifi': 'WiFi', 'k.temp': 'Temp', 'k.ram': 'Free RAM', 'k.uptime': 'Uptime',
        unreachable: '✗ device unreachable', unreachableLogin: '✗ device unreachable or login required',
        logUnavailable: '✗ log unavailable', restarting: 'restarting…',
        noReturn: 'device did not come back — reload the page manually',
        flashing: 'flashing', uploading: 'uploading', rebootMsg: '✓ rebooting, reconnect in ~15s',
        updated: '✓ updated', uploadFailed: '✗ upload failed',
        'st.never': 'never', 'st.nourl': 'no URL set', 'st.begin': 'begin failed', 'st.fsopen': 'file system open failed',
        'st.ok': 'ok: {0} domains', 'st.rejected': 'rejected: {0}', 'st.kept': ' (kept current list)',
        'src.builtin': 'built-in', 'src.custom': 'custom', 'src.dhcp': 'router (DHCP)', 'src.gw': 'router (gateway)'
    },
    de: {
        'nav.ov': 'Übersicht', 'nav.lg': 'Protokoll', 'nav.bl': 'Blockliste', 'nav.nw': 'Netzwerk', 'nav.sy': 'System',
        credwarn: '<b>Standard-Zugangsdaten aktiv.</b> WEB_PASS/OTA_PASS in <code>secrets.h</code> sind noch die Platzhalterwerte — jeder kann sie im öffentlichen Repository lesen. Solange WEB_PASS ein Platzhalter ist, sind alle Änderungen über dieses Dashboard gesperrt (403). Setze echte Werte und flashe neu.',
        blwarn: '<b>Blockliste nicht lesbar.</b> Die gespeicherte Liste hat ein nicht unterstütztes (altes 5-Byte-)Format, daher wird nichts blockiert und alle Anfragen werden weitergeleitet. Erzeuge eine neue <code>blocklist.bin</code> mit <code>tools/build_blocklist.py</code> und lade sie unter <i>Blockliste</i> hoch, oder lass die automatische Aktualisierung eine v2-Liste laden.',
        pauseUntil: 'bis ich es wieder einschalte', pause: 'Pausieren', resume: 'Fortsetzen',
        active: 'Blockierung aktiv', paused: 'Pausiert', pausedIn: 'Pausiert — läuft in {0} s weiter',
        'h.clients': 'Clients', 'th.client': 'Client', 'th.blocked': 'Blockiert', 'th.allowed': 'Erlaubt',
        'th.time': 'Zeit', 'th.domain': 'Domain', 'th.result': 'Ergebnis',
        banned: 'GESPERRT', ban: 'Sperren', unban: 'Entsperren',
        'h.recording': 'Aufzeichnung', logOn: 'Protokoll einschalten', logOff: 'Protokoll ausschalten',
        recording: '● zeichnet auf', off: 'aus', clear: 'Leeren',
        lgHint: 'Zeigt die letzten 256 Anfragen mit Client-IP, Domain und Ergebnis. Sie liegen nur im RAM: Sie werden gelöscht, wenn das Protokoll ausgeschaltet wird oder das Gerät neu startet, und nie in den Flash geschrieben. Nach jedem Neustart ist das Protokoll aus. Das sind personenbezogene Daten — schalte es nur dort ein, wo du das darfst. Domains erscheinen in Kleinbuchstaben und ohne <code>www.</code>.',
        'h.queries': 'Anfragen', 'f.all': 'Alle', 'f.blocked': 'Blockiert', 'f.allowed': 'Erlaubt',
        'lgq.ph': 'nach Domain oder Client-IP filtern', noEntries: 'keine Einträge',
        'ls.allowed': 'erlaubt', 'ls.blocked': 'blockiert', 'ls.cache': 'Cache', 'ls.banned': 'gesperrt', 'ls.limited': 'begrenzt',
        'h.custom': 'Eigene blockierte Domains', blockDomain: 'Domain blockieren',
        customHint: 'Eine blockierte Domain blockiert auch ihre Subdomains.', remove: 'Entfernen', noneYet: 'noch keine',
        'h.autoupd': 'Automatische Aktualisierung', every: 'alle', save: 'Speichern', fetchNow: 'Jetzt abrufen', fetching: 'rufe ab...',
        autoHint: 'Das Gerät lädt in diesem Takt eine fertige <code>blocklist.bin</code>. Letztes Ergebnis:',
        autoWarn: 'Der Download ist nicht authentifiziert: HTTPS-Zertifikate werden nicht geprüft und einfaches HTTP wird akzeptiert, daher könnte jeder auf dem Netzwerkpfad die Liste austauschen. Nutze das nur in einem Netzwerk, dem du vertraust.',
        'h.upload': 'Manueller Upload', uploadBtn: 'Blockliste hochladen',
        uploadHint: 'Erzeuge <code>blocklist.bin</code> mit <code>tools/build_blocklist.py</code> und lade sie hier hoch — ganz ohne USB.',
        'h.upstream': 'Upstream-DNS', primary: 'Primär', secondary: 'Sekundär', presets: 'Vorgaben',
        routerDns: 'DNS des Routers', defaultDns: 'Standard (Quad9)', 'dns2.ph': 'optional, z. B. 1.1.1.1',
        upstreamHint: 'Erlaubte Anfragen gehen an den primären Server. Antwortet er nicht innerhalb von 0,8 s, wird zusätzlich der sekundäre gefragt; ein leeres Feld entfernt ihn. Behalte den Standard, wenn dieses Gerät das <i>Backup</i> für einen Pi-hole/AdGuard ist, den dein Router verteilt — die Weiterleitung dorthin fällt genau dann aus, wenn das Backup gebraucht wird.',
        'h.health': 'Zustand des Resolvers', 'h.useAsDns': 'Dieses Gerät als DNS nutzen', address: 'Adresse',
        useAsDnsHint: 'Trage diese Adresse in den DHCP-Einstellungen deines Routers als DNS-Server ein und verbinde deine Geräte neu oder erneuere ihre Leases, damit sie sie übernehmen. Behalte einen öffentlichen Resolver (z. B. <code>9.9.9.9</code>) als zweiten DNS-Eintrag, falls dein Router das anbietet: Ist dieses Gerät aus oder startet neu, funktioniert die Namensauflösung dann weiter, nur ohne Blockierung. Die Menünamen unterscheiden sich je nach Router. Meldet dein Router zusätzlich einen IPv6-DNS-Server, können Geräte diesen nutzen und den Blocker umgehen.',
        'h.device': 'Gerät', 'h.firmware': 'Firmware-Update', flashBtn: 'Firmware flashen',
        firmwareHint: 'Lade <code>.pio/build/&lt;env&gt;/firmware.bin</code> (<code>esp32dev</code>) hoch — das Gerät prüft sie und startet damit neu.',
        'h.maint': 'Wartung', restart: 'Neu starten', forgetBtn: 'WLAN vergessen',
        restartHint: 'Startet das Gerät neu; DNS ist für einige Sekunden nicht verfügbar und das Dashboard muss danach neu geladen werden. Einstellungen und Blockliste bleiben erhalten, Anfrageprotokoll und Zähler werden zurückgesetzt.',
        forgetHint: 'Startet im Einrichtungs-Zugangspunkt neu, damit das Gerät einem anderen Netzwerk beitreten kann.',
        cfmRestart: 'Gerät neu starten? DNS ist für einige Sekunden nicht verfügbar.',
        cfmForget: 'Gespeichertes WLAN vergessen und im Einrichtungsportal neu starten?',
        forgetDone: 'Gespeichertes WLAN gelöscht — Neustart im Einrichtungsportal.',
        'k.blocked': 'Blockiert', 'k.allowed': 'Erlaubt', 'k.domains': 'Domains in der Blockliste', 'k.clients': 'Clients',
        'k.cache': 'Cache-Treffer', 'k.uptimeout': 'Upstream-Timeouts', 'k.failover': 'Failovers', 'k.tablefull': 'Anfragetabelle voll',
        'k.foreign': 'Nicht-LAN verworfen', 'k.limited': 'Ratenbegrenzt',
        'k.wifi': 'WLAN', 'k.temp': 'Temp.', 'k.ram': 'Freier RAM', 'k.uptime': 'Laufzeit',
        unreachable: '✗ Gerät nicht erreichbar', unreachableLogin: '✗ Gerät nicht erreichbar oder Anmeldung nötig',
        logUnavailable: '✗ Protokoll nicht verfügbar', restarting: 'startet neu…',
        noReturn: 'Gerät ist nicht zurückgekehrt — lade die Seite manuell neu',
        flashing: 'flashe', uploading: 'lade hoch', rebootMsg: '✓ Neustart, in ca. 15 s neu verbinden',
        updated: '✓ aktualisiert', uploadFailed: '✗ Upload fehlgeschlagen',
        'st.never': 'nie', 'st.nourl': 'keine URL gesetzt', 'st.begin': 'Verbindungsaufbau fehlgeschlagen', 'st.fsopen': 'Dateisystem konnte nicht geöffnet werden',
        'st.ok': 'ok: {0} Domains', 'st.rejected': 'abgelehnt: {0}', 'st.kept': ' (aktuelle Liste behalten)',
        'src.builtin': 'eingebaut', 'src.custom': 'eigener', 'src.dhcp': 'Router (DHCP)', 'src.gw': 'Router (Gateway)'
    }
};
// Language: saved choice, else the browser language (German if it starts with "de"), else English.
let LANG = 'en';
try {
    LANG = localStorage.getItem('lang') || '';
} catch (_) {
}
if (!I18N[LANG]) LANG = (navigator.language || '').toLowerCase().startsWith('de') ? 'de' : 'en';

// Translate a key; {0}, {1} ... are replaced by the extra arguments.
function tr(k, ...a) {
    return (I18N[LANG][k] ?? I18N.en[k] ?? k).replace(/\{(\d)\}/g, (_, i) => a[i])
}

// The firmware reports the blocklist update status and the DNS source as fixed English strings.
// Known ones are translated here; anything else (e.g. the reason text of a rejected list or a
// library error after "HTTP -1") is shown unchanged.
const STATUS = {
    'never': 'st.never', 'no url set': 'st.nourl', 'begin failed': 'st.begin', 'fs open failed': 'st.fsopen'
};
const DNS_SRC = {
    'built-in': 'src.builtin', 'custom': 'src.custom', 'router (dhcp)': 'src.dhcp', 'router (gateway)': 'src.gw'
};

function trStatus(t) {
    let m;
    if (STATUS[t]) return tr(STATUS[t]);
    if (m = /^ok: (\d+) domains$/.exec(t)) return tr('st.ok', m[1]);
    if (m = /^rejected: (.*?)( \(kept current list\))?$/.exec(t)) return tr('st.rejected', m[1]) + (m[2] ? tr('st.kept') : '');
    return t
}

function trSrc(t) {
    return DNS_SRC[t] ? tr(DNS_SRC[t]) : t
}

// Static texts from the data-i18n* attributes. Cached table/card markup is dropped so the
// next render() rebuilds it in the new language.
function applyLang() {
    document.documentElement.lang = LANG;
    for (const e of document.querySelectorAll('[data-i18n]')) e.textContent = tr(e.dataset.i18n);
    for (const e of document.querySelectorAll('[data-i18n-html]')) e.innerHTML = tr(e.dataset.i18nHtml);
    for (const e of document.querySelectorAll('[data-i18n-ph]')) e.placeholder = tr(e.dataset.i18nPh);
    langbtn.textContent = LANG == 'de' ? 'EN' : 'DE';
    for (const e of [ct, cl, lgt, kpi, hlth, dev]) e.h = undefined
}

langbtn.onclick = () => {
    LANG = LANG == 'de' ? 'en' : 'de';
    try {
        localStorage.setItem('lang', LANG)
    } catch (_) {
    }
    applyLang();
    if (lastStats) render(lastStats);
    lgRender()
};

function fmt(n) {
    return (n || 0).toLocaleString()
}

function esc(s) {
    return String(s).replace(/[&<>"']/g, c => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
    }[c]))
}

// A plain <img>/<form> CSRF can't set a custom header, only same-origin fetch()
// can — so requiring this on every mutating request blocks drive-by CSRF even
// though the server can't otherwise tell a forged request from a real one over
// plain HTTP Basic Auth (browsers auto-replay cached Basic Auth cross-origin).
const CSRF_HDRS = {'X-Requested-With': 'adblocker'}
let LG = [], lgSeq = 0, lgOn = false;   // query log rows (newest last), next entry number, logging state
function tab(t) {
    for (const b of nav.children) b.classList.toggle('on', b.dataset.t == t);
    for (const s of document.querySelectorAll('section')) s.hidden = s.id != t;
    history.replaceState(null, '', '#' + t);
    if (t == 'lg') loadLog()
}

nav.onclick = e => {
    if (e.target.dataset.t) tab(e.target.dataset.t)
};
tab(['ov', 'lg', 'bl', 'nw', 'sy'].includes(location.hash.slice(1)) ? location.hash.slice(1) : 'ov');
// Every mutating call goes through api(): a failed request (403 while WEB_PASS is a placeholder,
// 401, device gone) shows up in the red box instead of silently doing nothing.
let et;

function err(m) {
    errbox.textContent = m;
    errbox.style.display = m ? 'block' : 'none';
    clearTimeout(et);
    if (m) et = setTimeout(err, 6000)
}

async function api(u) {
    try {
        let r = await fetch(u, {headers: CSRF_HDRS});
        if (r.ok) return r;
        err('✗ ' + r.status + ' ' + (await r.text()).slice(0, 120))
    } catch (_) {
        err(tr('unreachable'))
    }
}

// Re-render only when the markup changed.
function setHtml(t, h) {
    if (t.h !== h) {
        t.h = h;
        (t.tBodies ? t.tBodies[0] : t).innerHTML = h
    }
}

function cards(el, a) {
    setHtml(el, a.map(c => `<div class=card><div class="v ${c[2] || ''}">${c[1]}</div><div class=l>${c[0]}</div></div>`).join(''))
}

let L = 0;   // 0 idle, 1 loading, 2 loading + another refresh requested meanwhile
async function load() {
    if (L) {
        L = 2;
        return
    }
    L = 1;
    let s;
    try {
        let r = await fetch('/stats.json');
        if (!r.ok) throw 0;
        s = await r.json()
    } catch (_) {
        err(tr('unreachableLogin'));
        L = 0;
        return
    }
    let again = L == 2;
    L = 0;
    render(s);
    if (again) load()
}

let lastStats = null;   // last /stats.json, kept so a language switch can re-render without a request

function render(s) {
    lastStats = s;
    host.textContent = '@ ' + s.ip;
    myip.textContent = s.ip;
    lgOn = !!s.logon;
    lgbtn.textContent = tr(lgOn ? 'logOff' : 'logOn');
    lgmsg.textContent = lgOn ? tr('recording') : tr('off');
    credwarn.style.display = s.defcreds ? 'block' : 'none';
    blwarn.style.display = s.blbad ? 'block' : 'none';
    let on = s.blocking !== false;
    blockstate.dataset.on = on ? '1' : '0';
    blockdot.innerHTML = '<svg class=ic><use href=#i-' + (on ? 'shield' : 'pause') + '></use></svg>';
    blockdot.style.color = on ? 'var(--ok)' : 'var(--warn)';
    blockbar.style.borderColor = on ? '' : '#f0883e';
    blockstate.textContent = on ? tr('active') : (s.resumeIn > 0 ? tr('pausedIn', s.resumeIn) : tr('paused'));
    pausebtn.textContent = tr(on ? 'pause' : 'resume');
    pausedur.style.display = on ? '' : 'none';
    cards(kpi, [[tr('k.blocked'), fmt(s.blocked), 'b'], [tr('k.allowed'), fmt(s.allowed), 'a'], [tr('k.domains'), fmt(s.domains)], [tr('k.clients'), s.clients.length]]);
    cards(hlth, [[tr('k.cache'), fmt(s.cachehit)], [tr('k.uptimeout'), fmt(s.uptimeout)], [tr('k.failover'), fmt(s.failover)], [tr('k.tablefull'), fmt(s.tablefull)], [tr('k.foreign'), fmt(s.foreign)], [tr('k.limited'), fmt(s.ratelimited)]]);
    cards(dev, [[tr('k.wifi'), s.rssi + ' dBm'], [tr('k.temp'), s.temp + ' °C'], [tr('k.ram'), Math.round(s.heap / 1024) + ' KB'], [tr('k.uptime'), s.uptime]]);
    setHtml(ct, s.clients.sort((a, b) => (b.blocked + b.allowed) - (a.blocked + a.allowed)).map(c =>
        `<tr><td>${c.ip}${c.banned ? ' <span class=tag>' + tr('banned') + '</span>' : ''}</td><td>${c.mac == '00:00:00:00:00:00' ? '—' : c.mac}</td>
<td class=b>${fmt(c.blocked)}</td><td class=a>${fmt(c.allowed)}</td>
<td><button class=ban data-ip="${c.ip}">${tr(c.banned ? 'unban' : 'ban')}</button></td></tr>`).join(''));
    setHtml(cl, s.custom.map(d => `<tr><td>${esc(d)}</td><td style=text-align:right><button class=rmbtn data-d="${esc(d)}">${tr('remove')}</button></td></tr>`).join('') || `<tr><td style=color:var(--mut)>${tr('noneYet')}</td></tr>`);
    if (document.activeElement != uurl) uurl.value = s.upurl || '';
    if (document.activeElement != uiv) uiv.value = s.upiv || 24;
    if (document.activeElement != dnsip) dnsip.value = s.dns || '';
    if (document.activeElement != dnsip2) dnsip2.value = s.dns2 || '';
    dnsmsg.textContent = trSrc(s.dnsSource || '');
    ustat.textContent = trStatus(s.upstat || '—')
}

function togglePause() {
    api(blockstate.dataset.on == '1' ? '/pause?s=' + pausedur.value : '/resume').then(load)
}

function addDom() {
    let d = dom.value.trim();
    if (d) api('/addblock?d=' + encodeURIComponent(d)).then(r => {
        if (r) {
            dom.value = '';
            load()
        }
    })
}

ct.addEventListener('click', e => {
    if (e.target.classList.contains('ban')) api('/ban?ip=' + e.target.dataset.ip).then(load)
});
cl.addEventListener('click', e => {
    if (e.target.classList.contains('rmbtn')) api('/unblock?d=' + encodeURIComponent(e.target.dataset.d)).then(load)
});

function saveUpd() {
    api('/setupdate?u=' + encodeURIComponent(uurl.value.trim()) + '&h=' + (parseInt(uiv.value) || 24)).then(load)
}

function fetchNow() {
    ustat.textContent = tr('fetching');
    api('/fetchnow').then(async r => {
        if (r) ustat.textContent = trStatus(await r.text());
        load()
    })
}

function forgetWifi() {
    api('/forgetwifi').then(async r => {
        if (r) alert(tr('forgetDone'))
    })
}

// After a restart wait until the device answers again (any HTTP status counts), then reload.
async function restartDev() {
    let r = await api('/restart');
    if (!r) return;
    rsmsg.textContent = tr('restarting');
    await new Promise(f => setTimeout(f, 3000));
    for (let i = 0; i < 40; i++) {
        try {
            await fetch('/stats.json', {cache: 'no-store'});
            location.reload();
            return
        } catch (_) {
        }
        await new Promise(f => setTimeout(f, 1500))
    }
    rsmsg.textContent = tr('noReturn')
}

function saveDns() {
    let v = dnsip.value.trim();
    if (v) api('/setdns?ip=' + encodeURIComponent(v)).then(load)
}

function saveDns2() {
    api('/setdns?ip2=' + encodeURIComponent(dnsip2.value.trim())).then(load)
}

function presetDns(ip) {
    dnsip.value = ip;
    saveDns()
}

function dnsMode(m) {
    api('/setdns?' + m + '=1').then(load)
}

const LS = ['allowed', 'blocked', 'cache', 'banned', 'limited'];

function lgRender() {
    const f = lgf.value, q = lgq.value.trim().toLowerCase();
    const rows = LG.filter(r => (f == 'all' || (f == 'blocked' ? r.s == 1 || r.s == 3 : r.s == 0 || r.s == 2)) && (!q || r.d.includes(q) || r.ip.includes(q)));
    setHtml(lgt, rows.slice().reverse().slice(0, 300).map(r => `<tr><td>${new Date(r.t).toLocaleTimeString()}</td><td>${esc(r.ip)}</td><td>${esc(r.d)}</td><td class="${r.s == 1 || r.s == 3 ? 'b' : r.s == 4 ? '' : 'a'}">${LS[r.s] ? tr('ls.' + LS[r.s]) : r.s}</td></tr>`).join('') || `<tr><td style=color:var(--mut)>${tr('noEntries')}</td></tr>`)
}

async function loadLog() {
    if (!lgOn) {
        lgRender();
        return
    }
    try {
        let r = await fetch('/log.json?since=' + lgSeq);
        if (!r.ok) throw 0;
        let j = await r.json();
        if (j.seq < lgSeq) LG = [];   // counter went backwards: the device restarted
        let now = Date.now();
        for (const e of j.e) LG.push({t: now - e[1] * 1000, ip: e[2], d: e[3], s: e[4]});
        if (LG.length > 500) LG = LG.slice(-500);
        lgSeq = j.seq;
        lgRender()
    } catch (_) {
        err(tr('logUnavailable'))
    }
}

function lgToggle() {
    api('/logcfg?on=' + (lgOn ? 0 : 1)).then(r => {
        LG = [];
        lgSeq = 0;
        lgRender();
        if (r) load().then(loadLog)
    })
}

function lgClear() {
    api('/logcfg?clear=1').then(r => {
        if (r) {
            LG = [];
            lgRender()
        }
    })
}

// Shared by both file uploads: lost = text shown when the connection drops (expected for firmware: the device reboots).
async function sendFile(inp, url, msg, busy, ok, lost) {
    let f = inp.files[0];
    if (!f) return;
    msg.textContent = busy + ' ' + (f.size / 1048576).toFixed(2) + ' MB...';
    let fd = new FormData();
    fd.append('f', f);
    try {
        let r = await fetch(url, {method: 'POST', headers: CSRF_HDRS, body: fd});
        msg.textContent = r.ok ? ok : '✗ ' + await r.text();
    } catch (_) {
        msg.textContent = lost
    }
    inp.value = ''
}

fwf.onsubmit = e => {
    e.preventDefault();
    sendFile(fwb, '/update', fwmsg, tr('flashing'), tr('rebootMsg'), tr('rebootMsg'))
};
upf.onsubmit = e => {
    e.preventDefault();
    sendFile(blf, '/upload', upmsg, tr('uploading'), tr('updated'), tr('uploadFailed')).then(() => setTimeout(load, 600))
};
applyLang();
// Next poll only after the previous one finished; paused while the tab is hidden (spares the ESP).
(async function poll() {
    if (!document.hidden) {
        await load();
        if (!lg.hidden) await loadLog()
    }
    setTimeout(poll, 3000)
})();
document.addEventListener('visibilitychange', () => {
    if (!document.hidden) load()
});

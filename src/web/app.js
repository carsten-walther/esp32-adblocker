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
const CSRF_HDRS = {'X-Requested-With': 'acme-dns'}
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
        err('✗ device unreachable')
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
        err('✗ device unreachable or login required');
        L = 0;
        return
    }
    let again = L == 2;
    L = 0;
    render(s);
    if (again) load()
}

function render(s) {
    host.textContent = '@ ' + s.ip;
    myip.textContent = s.ip;
    lgOn = !!s.logon;
    lgbtn.textContent = lgOn ? 'Disable logging' : 'Enable logging';
    lgmsg.textContent = lgOn ? '● recording' : 'off';
    credwarn.style.display = s.defcreds ? 'block' : 'none';
    blwarn.style.display = s.blbad ? 'block' : 'none';
    let on = s.blocking !== false;
    blockstate.dataset.on = on ? '1' : '0';
    blockdot.innerHTML = '<svg class=ic><use href=#i-' + (on ? 'shield' : 'pause') + '></use></svg>';
    blockdot.style.color = on ? 'var(--ok)' : 'var(--warn)';
    blockbar.style.borderColor = on ? '' : '#f0883e';
    blockstate.textContent = on ? 'Blocking active' : (s.resumeIn > 0 ? 'Paused — resumes in ' + s.resumeIn + 's' : 'Paused');
    pausebtn.textContent = on ? 'Pause' : 'Resume';
    pausedur.style.display = on ? '' : 'none';
    cards(kpi, [['Blocked', fmt(s.blocked), 'b'], ['Allowed', fmt(s.allowed), 'a'], ['Blocklist domains', fmt(s.domains)], ['Clients', s.clients.length]]);
    cards(hlth, [['Cache hits', fmt(s.cachehit)], ['Upstream timeouts', fmt(s.uptimeout)], ['Failovers', fmt(s.failover)], ['Query table full', fmt(s.tablefull)], ['Non-LAN dropped', fmt(s.foreign)], ['Rate-limited', fmt(s.ratelimited)]]);
    cards(dev, [['WiFi', s.rssi + ' dBm'], ['Temp', s.temp + ' °C'], ['Free RAM', Math.round(s.heap / 1024) + ' KB'], ['Uptime', s.uptime]]);
    setHtml(ct, s.clients.sort((a, b) => (b.blocked + b.allowed) - (a.blocked + a.allowed)).map(c =>
        `<tr><td>${c.ip}${c.banned ? ' <span class=tag>BANNED</span>' : ''}</td><td>${c.mac == '00:00:00:00:00:00' ? '—' : c.mac}</td>
<td class=b>${fmt(c.blocked)}</td><td class=a>${fmt(c.allowed)}</td>
<td><button class=ban data-ip="${c.ip}">${c.banned ? 'Unban' : 'Ban'}</button></td></tr>`).join(''));
    setHtml(cl, s.custom.map(d => `<tr><td>${esc(d)}</td><td style=text-align:right><button class=rmbtn data-d="${esc(d)}">Remove</button></td></tr>`).join('') || '<tr><td style=color:var(--mut)>none yet</td></tr>');
    if (document.activeElement != uurl) uurl.value = s.upurl || '';
    if (document.activeElement != uiv) uiv.value = s.upiv || 24;
    if (document.activeElement != dnsip) dnsip.value = s.dns || '';
    if (document.activeElement != dnsip2) dnsip2.value = s.dns2 || '';
    dnsmsg.textContent = s.dnsSource || '';
    ustat.textContent = s.upstat || '—'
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
    ustat.textContent = 'fetching...';
    api('/fetchnow').then(async r => {
        if (r) ustat.textContent = await r.text();
        load()
    })
}

function forgetWifi() {
    api('/forgetwifi').then(async r => {
        if (r) alert(await r.text())
    })
}

// After a restart wait until the device answers again (any HTTP status counts), then reload.
async function restartDev() {
    let r = await api('/restart');
    if (!r) return;
    rsmsg.textContent = 'restarting…';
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
    rsmsg.textContent = 'device did not come back — reload the page manually'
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
    setHtml(lgt, rows.slice().reverse().slice(0, 300).map(r => `<tr><td>${new Date(r.t).toLocaleTimeString()}</td><td>${esc(r.ip)}</td><td>${esc(r.d)}</td><td class="${r.s == 1 || r.s == 3 ? 'b' : r.s == 4 ? '' : 'a'}">${LS[r.s] || r.s}</td></tr>`).join('') || '<tr><td style=color:var(--mut)>no entries</td></tr>')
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
        err('✗ log unavailable')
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
    sendFile(fwb, '/update', fwmsg, 'flashing', '✓ rebooting, reconnect in ~15s', '✓ rebooting, reconnect in ~15s')
};
upf.onsubmit = e => {
    e.preventDefault();
    sendFile(blf, '/upload', upmsg, 'uploading', '✓ updated', '✗ upload failed').then(() => setTimeout(load, 600))
};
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

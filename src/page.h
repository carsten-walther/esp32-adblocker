#pragma once
// Dashboard HTML for the Acme DNS Shield web UI, kept in its own header so the
// Arduino IDE preprocessor doesn't choke on the inlined markup (issue #6).
// BRAND_NAME is defined in main.cpp (build flag in platformio.ini). Four tabs: Overview, Blocklist, Network, System. Served from PROGMEM (no RAM cost).

const char PAGE[] PROGMEM = R"HTML(<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><link rel=icon href=data:,>
<title>)HTML" BRAND_NAME R"HTML(</title><style>
:root{--bg:#0d1117;--card:#161b22;--line:#30363d;--line2:#21262d;--fg:#c9d1d9;--mut:#8b949e;--ok:#3fb950;--bad:#f85149;--warn:#f0883e}
body{font:14px system-ui,sans-serif;color-scheme:dark;margin:0;background:var(--bg);color:var(--fg)}
.wrap{padding:0 16px;max-width:1000px;margin:auto}
header{background:var(--card);border-bottom:1px solid var(--line)}
h1{margin:0;padding:14px 0 8px;font-size:18px}h1 span{color:var(--ok);font-size:13px;font-weight:400}
nav{display:flex;gap:4px;overflow-x:auto}
nav button{background:none;border:0;border-bottom:2px solid transparent;border-radius:0;padding:8px 14px;color:var(--mut);font-size:14px}
nav button.on{color:var(--fg);border-color:var(--ok)}
h2{font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:var(--mut);margin:28px 0 10px}
.cards{display:flex;flex-wrap:wrap;gap:10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 16px;flex:1;min-width:120px}
.card .v{font-size:22px;font-weight:600}.card .l{color:var(--mut);font-size:12px}
.tw{overflow-x:auto}
table{width:100%;border-collapse:collapse;background:var(--card);border-radius:8px;overflow:hidden}
th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--line2);font-size:13px}
th{background:var(--line2);color:var(--mut)}tr:hover td{background:#1c2128}
.b{color:var(--bad)}.a{color:var(--ok)}.tag{background:var(--line);border-radius:4px;padding:1px 6px;font-size:11px;color:var(--bad)}
button{background:var(--line2);color:var(--fg);border:1px solid var(--line);border-radius:5px;padding:5px 10px;cursor:pointer;font-size:13px}
button:hover{background:var(--line)}.ban{color:var(--bad)}
input,select{background:var(--bg);border:1px solid var(--line);color:var(--fg);border-radius:5px;padding:6px;max-width:100%;box-sizing:border-box;font-size:13px}
.row{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:0 0 8px}
.row label{color:var(--mut);min-width:84px}.row .grow{flex:1;min-width:160px}.num{width:72px}
.hint{color:var(--mut);font-size:12px;margin:0 0 8px}.msg{color:var(--mut);font-size:13px}
.alert{border:1px solid var(--bad);background:#3b1d1d;color:#ffb3ae;border-radius:8px;padding:10px 14px;font-size:13px;margin-top:14px}
#blockbar{display:flex;align-items:center;gap:12px;margin:16px 0;padding:12px 14px;background:var(--card);border:1px solid var(--line);border-radius:8px}
#errbox{display:none;position:fixed;bottom:12px;left:12px;right:12px;max-width:600px;margin:auto;z-index:9}
</style></head><body>
<header><div class=wrap><h1>🛡️ )HTML" BRAND_NAME R"HTML( <span id=host></span></h1>
<nav id=nav><button data-t=ov>Overview</button><button data-t=lg>Log</button><button data-t=bl>Blocklist</button><button data-t=nw>Network</button><button data-t=sy>System</button></nav></div></header>
<div class=wrap>
<div id=credwarn class=alert style=display:none>⚠️ <b>Default credentials in use.</b> WEB_PASS/OTA_PASS in <code>secrets.h</code> are still the placeholder values — anyone can read them in the public repo. While WEB_PASS is a placeholder, every change from this dashboard is locked (403). Set real values and reflash.</div>
<div id=blwarn class=alert style=display:none>⚠️ <b>Blocklist not readable.</b> The stored list is in an unsupported (old 5-byte) format, so nothing is blocked and all lookups are forwarded. Build a new <code>blocklist.bin</code> with <code>tools/build_blocklist.py</code> and upload it under <i>Blocklist</i>, or let the remote auto-update fetch a v2 list.</div>

<section id=ov>
<div id=blockbar><span id=blockdot style=font-size:20px>🛡️</span><b id=blockstate style=flex:1 data-on=1>Blocking active</b>
<select id=pausedur><option value=30>30 s</option><option value=300 selected>5 min</option><option value=1800>30 min</option><option value=0>until I re-enable</option></select>
<button id=pausebtn onclick=togglePause()>Pause</button></div>
<div class=cards id=kpi></div>
<h2>Clients</h2><div class=tw><table id=ct><thead><tr><th>Client</th><th>MAC</th><th>Blocked</th><th>Allowed</th><th></th></tr></thead><tbody></tbody></table></div>
</section>

<section id=lg>
<h2>Query log</h2>
<div class=row><button id=lgbtn onclick=lgToggle()>Enable logging</button><button onclick=lgClear()>Clear</button><span id=lgmsg class=msg></span></div>
<p class=hint>Shows the last 256 queries with client IP, domain and result. It is kept in RAM only: wiped when logging is switched off or the device restarts, never written to flash. Logging is off after every restart. This is personal data &mdash; switch it on only where you are allowed to. Domains appear lowercase and without <code>www.</code>.</p>
<div class=row><select id=lgf onchange=lgRender()><option value=all>All</option><option value=blocked>Blocked</option><option value=allowed>Allowed</option></select><input id=lgq class=grow placeholder="filter by domain or client IP" oninput=lgRender()></div>
<div class=tw><table id=lgt><thead><tr><th>Time</th><th>Client</th><th>Domain</th><th>Result</th></tr></thead><tbody></tbody></table></div>
</section>

<section id=bl>
<h2>Custom blocked domains</h2>
<form class=row onsubmit="addDom();return false"><input id=dom class=grow placeholder="ads.example.com"><button>Block domain</button></form>
<p class=hint>A blocked domain also blocks its subdomains.</p>
<div class=tw><table id=cl><tbody></tbody></table></div>
<h2>Blocklist file</h2>
<form class=row id=upf><input type=file id=blf accept=.bin class=grow><button>Upload blocklist</button><span id=upmsg class=msg></span></form>
<p class=hint>Build <code>blocklist.bin</code> with <code>tools/build_blocklist.py</code>, then upload it here &mdash; no USB needed.</p>
<h2>Automatic update</h2>
<form class=row onsubmit="saveUpd();return false"><label for=uurl>URL</label><input id=uurl class=grow placeholder="https://host/blocklist.bin">
<label for=uiv style=min-width:0>every</label><input id=uiv type=number min=1 max=720 value=24 class=num><span class=msg>h</span><button>Save</button><button type=button onclick=fetchNow()>Fetch now</button></form>
<p class=hint>The device pulls a prebuilt <code>blocklist.bin</code> on that schedule. Last result: <span id=ustat>&mdash;</span></p>
</section>

<section id=nw>
<h2>Upstream DNS</h2>
<form class=row onsubmit="saveDns();return false"><label for=dnsip>Primary</label><input id=dnsip placeholder="9.9.9.9"><button>Save</button>
<button type=button onclick="presetDns('1.1.1.1')">Cloudflare</button><button type=button onclick="presetDns('94.140.14.14')">AdGuard</button>
<button type=button onclick="dnsMode('router')">Router's DNS</button><button type=button onclick="dnsMode('reset')">Default (Quad9)</button><span id=dnsmsg class=msg></span></form>
<form class=row onsubmit="saveDns2();return false"><label for=dnsip2>Secondary</label><input id=dnsip2 placeholder="optional, e.g. 1.1.1.1"><button>Save</button></form>
<p class=hint>Allowed lookups are forwarded to the primary. If it doesn't answer within 0.8 s the secondary is asked too; an empty secondary field removes it. Keep the default if this box is the <i>backup</i> for a Pi-hole/AdGuard your router hands out &mdash; forwarding there fails exactly when the backup is needed.</p>
<h2>Resolver health</h2><div class=cards id=hlth></div>
<h2>Use this device as DNS</h2>
<div class=row><label>Address</label><code id=myip>&mdash;</code></div>
<p class=hint>Enter this address as the DNS server in your router's DHCP settings, then reconnect your devices or renew their leases so they pick it up. Keep a public resolver (e.g. <code>9.9.9.9</code>) as the second DNS entry if your router has one: if this device is off or restarting, name resolution then keeps working, just without blocking. The menu names differ between routers. If your router also announces an IPv6 DNS server, devices may use that one and bypass the blocker.</p>
<h2>WiFi</h2>
<div class=row><button onclick="if(confirm('Forget saved WiFi and reboot into the setup portal?'))forgetWifi()">Forget WiFi</button></div>
<p class=hint>Reboots into the setup access point so the device can join another network.</p>
</section>

<section id=sy>
<h2>Device</h2><div class=cards id=dev></div>
<h2>Restart</h2>
<div class=row><button onclick="if(confirm('Restart the device? DNS is unavailable for a few seconds.'))restartDev()">Restart</button><span id=rsmsg class=msg></span></div>
<p class=hint>Reboots the device; DNS is unavailable for a few seconds and the dashboard has to be reloaded afterwards. Settings and the blocklist are kept, the query log and the counters are reset.</p>
<h2>Firmware update</h2>
<form class=row id=fwf><input type=file id=fwb accept=.bin class=grow><button>Flash firmware</button><span id=fwmsg class=msg></span></form>
<p class=hint>Upload <code>.pio/build/&lt;env&gt;/firmware.bin</code> (<code>esp32dev</code>) &mdash; the device verifies it and reboots into it.</p>
</section>
</div><div id=errbox class=alert></div>
<script>
function fmt(n){return (n||0).toLocaleString()}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
// A plain <img>/<form> CSRF can't set a custom header, only same-origin fetch()
// can — so requiring this on every mutating request blocks drive-by CSRF even
// though the server can't otherwise tell a forged request from a real one over
// plain HTTP Basic Auth (browsers auto-replay cached Basic Auth cross-origin).
const CSRF_HDRS={'X-Requested-With':'acme-dns'}
let LG=[],lgSeq=0,lgOn=false;   // query log rows (newest last), next entry number, logging state
function tab(t){for(const b of nav.children)b.classList.toggle('on',b.dataset.t==t);
for(const s of document.querySelectorAll('section'))s.hidden=s.id!=t;history.replaceState(null,'','#'+t);if(t=='lg')loadLog()}
nav.onclick=e=>{if(e.target.dataset.t)tab(e.target.dataset.t)};
tab(['ov','lg','bl','nw','sy'].includes(location.hash.slice(1))?location.hash.slice(1):'ov');
// Every mutating call goes through api(): a failed request (403 while WEB_PASS is a placeholder,
// 401, device gone) shows up in the red box instead of silently doing nothing.
let et;function err(m){errbox.textContent=m;errbox.style.display=m?'block':'none';clearTimeout(et);if(m)et=setTimeout(err,6000)}
async function api(u){try{let r=await fetch(u,{headers:CSRF_HDRS});if(r.ok)return r;err('✗ '+r.status+' '+(await r.text()).slice(0,120))}catch(_){err('✗ device unreachable')}}
// Re-render only when the markup changed.
function setHtml(t,h){if(t.h!==h){t.h=h;(t.tBodies?t.tBodies[0]:t).innerHTML=h}}
function cards(el,a){setHtml(el,a.map(c=>`<div class=card><div class="v ${c[2]||''}">${c[1]}</div><div class=l>${c[0]}</div></div>`).join(''))}
let L=0;   // 0 idle, 1 loading, 2 loading + another refresh requested meanwhile
async function load(){if(L){L=2;return}L=1;let s;
try{let r=await fetch('/stats.json');if(!r.ok)throw 0;s=await r.json()}catch(_){err('✗ device unreachable or login required');L=0;return}
let again=L==2;L=0;render(s);if(again)load()}
function render(s){
host.textContent='@ '+s.ip;myip.textContent=s.ip;
lgOn=!!s.logon;lgbtn.textContent=lgOn?'Disable logging':'Enable logging';lgmsg.textContent=lgOn?'● recording':'off';
credwarn.style.display=s.defcreds?'block':'none';
blwarn.style.display=s.blbad?'block':'none';
let on=s.blocking!==false;blockstate.dataset.on=on?'1':'0';
blockdot.textContent=on?'🛡️':'⏸️';blockbar.style.borderColor=on?'':'#f0883e';
blockstate.textContent=on?'Blocking active':(s.resumeIn>0?'Paused — resumes in '+s.resumeIn+'s':'Paused');
pausebtn.textContent=on?'Pause':'Resume';pausedur.style.display=on?'':'none';
cards(kpi,[['Blocked',fmt(s.blocked),'b'],['Allowed',fmt(s.allowed),'a'],['Blocklist',fmt(s.domains)+' domains'],['Clients',s.clients.length]]);
cards(hlth,[['Cache hits',fmt(s.cachehit)],['Upstream timeouts',fmt(s.uptimeout)],['Failovers',fmt(s.failover)],['Query table full',fmt(s.tablefull)],['Non-LAN dropped',fmt(s.foreign)],['Rate-limited',fmt(s.ratelimited)]]);
cards(dev,[['WiFi',s.rssi+' dBm'],['Temp',s.temp+' °C'],['Free RAM',Math.round(s.heap/1024)+' KB'],['Uptime',s.uptime]]);
setHtml(ct,s.clients.sort((a,b)=>(b.blocked+b.allowed)-(a.blocked+a.allowed)).map(c=>
`<tr><td>${c.ip}${c.banned?' <span class=tag>BANNED</span>':''}</td><td>${c.mac=='00:00:00:00:00:00'?'—':c.mac}</td>
<td class=b>${fmt(c.blocked)}</td><td class=a>${fmt(c.allowed)}</td>
<td><button class=ban data-ip="${c.ip}">${c.banned?'Unban':'Ban'}</button></td></tr>`).join(''));
setHtml(cl,s.custom.map(d=>`<tr><td>${esc(d)}</td><td style=text-align:right><button class=rmbtn data-d="${esc(d)}">Remove</button></td></tr>`).join('')||'<tr><td style=color:var(--mut)>none yet</td></tr>');
if(document.activeElement!=uurl)uurl.value=s.upurl||'';
if(document.activeElement!=uiv)uiv.value=s.upiv||24;
if(document.activeElement!=dnsip)dnsip.value=s.dns||'';
if(document.activeElement!=dnsip2)dnsip2.value=s.dns2||'';
dnsmsg.textContent=s.dnsSource||'';
ustat.textContent=s.upstat||'—'}
function togglePause(){api(blockstate.dataset.on=='1'?'/pause?s='+pausedur.value:'/resume').then(load)}
function addDom(){let d=dom.value.trim();if(d)api('/addblock?d='+encodeURIComponent(d)).then(r=>{if(r){dom.value='';load()}})}
ct.addEventListener('click',e=>{if(e.target.classList.contains('ban'))api('/ban?ip='+e.target.dataset.ip).then(load)});
cl.addEventListener('click',e=>{if(e.target.classList.contains('rmbtn'))api('/unblock?d='+encodeURIComponent(e.target.dataset.d)).then(load)});
function saveUpd(){api('/setupdate?u='+encodeURIComponent(uurl.value.trim())+'&h='+(parseInt(uiv.value)||24)).then(load)}
function fetchNow(){ustat.textContent='fetching...';api('/fetchnow').then(async r=>{if(r)ustat.textContent=await r.text();load()})}
function forgetWifi(){api('/forgetwifi').then(async r=>{if(r)alert(await r.text())})}
// After a restart wait until the device answers again (any HTTP status counts), then reload.
async function restartDev(){let r=await api('/restart');if(!r)return;
rsmsg.textContent='restarting…';await new Promise(f=>setTimeout(f,3000));
for(let i=0;i<40;i++){try{await fetch('/stats.json',{cache:'no-store'});location.reload();return}catch(_){}
await new Promise(f=>setTimeout(f,1500))}
rsmsg.textContent='device did not come back — reload the page manually'}
function saveDns(){let v=dnsip.value.trim();if(v)api('/setdns?ip='+encodeURIComponent(v)).then(load)}
function saveDns2(){api('/setdns?ip2='+encodeURIComponent(dnsip2.value.trim())).then(load)}
function presetDns(ip){dnsip.value=ip;saveDns()}
function dnsMode(m){api('/setdns?'+m+'=1').then(load)}
const LS=['allowed','blocked','cache','banned','limited'];
function lgRender(){const f=lgf.value,q=lgq.value.trim().toLowerCase();
const rows=LG.filter(r=>(f=='all'||(f=='blocked'?r.s==1||r.s==3:r.s==0||r.s==2))&&(!q||r.d.includes(q)||r.ip.includes(q)));
setHtml(lgt,rows.slice().reverse().slice(0,300).map(r=>`<tr><td>${new Date(r.t).toLocaleTimeString()}</td><td>${esc(r.ip)}</td><td>${esc(r.d)}</td><td class="${r.s==1||r.s==3?'b':r.s==4?'':'a'}">${LS[r.s]||r.s}</td></tr>`).join('')||'<tr><td style=color:var(--mut)>no entries</td></tr>')}
async function loadLog(){if(!lgOn){lgRender();return}
try{let r=await fetch('/log.json?since='+lgSeq);if(!r.ok)throw 0;let j=await r.json();
if(j.seq<lgSeq)LG=[];   // counter went backwards: the device restarted
let now=Date.now();for(const e of j.e)LG.push({t:now-e[1]*1000,ip:e[2],d:e[3],s:e[4]});
if(LG.length>500)LG=LG.slice(-500);lgSeq=j.seq;lgRender()}catch(_){err('✗ log unavailable')}}
function lgToggle(){api('/logcfg?on='+(lgOn?0:1)).then(r=>{LG=[];lgSeq=0;lgRender();if(r)load().then(loadLog)})}
function lgClear(){api('/logcfg?clear=1').then(r=>{if(r){LG=[];lgRender()}})}
// Shared by both file uploads: lost = text shown when the connection drops (expected for firmware: the device reboots).
async function sendFile(inp,url,msg,busy,ok,lost){let f=inp.files[0];if(!f)return;
msg.textContent=busy+' '+(f.size/1048576).toFixed(2)+' MB...';
let fd=new FormData();fd.append('f',f);
try{let r=await fetch(url,{method:'POST',headers:CSRF_HDRS,body:fd});msg.textContent=r.ok?ok:'✗ '+await r.text();}
catch(_){msg.textContent=lost}
inp.value=''}
fwf.onsubmit=e=>{e.preventDefault();sendFile(fwb,'/update',fwmsg,'flashing','✓ rebooting, reconnect in ~15s','✓ rebooting, reconnect in ~15s')};
upf.onsubmit=e=>{e.preventDefault();sendFile(blf,'/upload',upmsg,'uploading','✓ updated','✗ upload failed').then(()=>setTimeout(load,600))};
// Next poll only after the previous one finished; paused while the tab is hidden (spares the ESP).
(async function poll(){if(!document.hidden){await load();if(!lg.hidden)await loadLog()}setTimeout(poll,3000)})();
document.addEventListener('visibilitychange',()=>{if(!document.hidden)load()});
</script></body></html>)HTML";

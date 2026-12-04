/* SentinelX: live-only frontend. No fabricated devices, packets, alerts, or scan results. */
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt = n => n < 1024 ? `${n} B` : n < 1048576 ? `${(n/1024).toFixed(1)} KB` : `${(n/1048576).toFixed(1)} MB`;
const PAGES = [['overview','Overview','fa-gauge-high'],['network','Network Monitoring','fa-tower-broadcast'],['devices','Device Discovery','fa-network-wired'],['access','Access Control','fa-user-lock'],['alerts','Security Alerts','fa-triangle-exclamation'],['settings','Settings','fa-gear']];
const state = {page:'overview', stats:null, interfaces:[], packets:[], lastId:0, devices:[], access:null, error:'', busy:false, iface:'', admin:false, loginError:'', accessError:'', scanBusy:false};
const nav = $('#nav');
nav.innerHTML = PAGES.map(([id,label,ico])=>`<a href="#${id}" data-p="${id}"><i class="fa-solid ${ico}"></i>${label}</a>`).join('');
const api = async (url, body) => {
  const r = await fetch(url, body === undefined ? {} : {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const d = await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
  return d;
};
const header = (title, subtitle, actions='') => `<div class="head"><div><h1>${title}</h1><p>${subtitle}</p></div><div class="tools" style="margin:0">${actions}</div></div>`;
const table = (cols, rows) => `<div class="card wrap"><table><thead><tr>${cols.map(x=>`<th>${x}</th>`).join('')}</tr></thead><tbody>${rows.length?rows.join(''):`<tr><td colspan="${cols.length}"><div class="empty"><i class="fa-solid fa-inbox"></i>No records found yet.</div></td></tr>`}</tbody></table></div>`;
const card = (label,value,id) => `<div class="card stat"><small>${label}</small><b id="${id}">${value}</b></div>`;
function updateChrome(){
 const running=!!(state.stats&&state.stats.running);
 $('#live').innerHTML=`<span class="dot ${running?'live':'off'}"></span>${running?'Live capture running':'Monitoring stopped'}`;
 $('#sysState').textContent=state.error?'Backend issue':running?'Live capture':'Backend ready';
 const b=$('#banner'); if(b){b.className='banner'+(running?' live':'');b.innerHTML=state.error?`<i class="fa-solid fa-circle-exclamation"></i> ${esc(state.error)}`:running?`<i class="fa-solid fa-satellite-dish"></i> Capturing real packet header metadata on ${esc(state.stats.iface||'default interface')}.`:`<i class="fa-solid fa-circle-info"></i> Monitoring is stopped. Start it from Network Monitoring to collect live packet metadata.`;}
}
function renderOverview(){
 const s=state.stats||{};
 $('#view').innerHTML=header('Overview','Live network status — no sample data is displayed')+
 `<div class="grid stats">${card('Captured packets',s.count||0,'ovPackets')}${card('Captured data',fmt(s.bytes||0),'ovBytes')}${card('Devices discovered',state.devices.length,'ovDevices')}${card('Monitoring status',s.running?'Running':'Stopped','ovStatus')}</div>`+
 `<div class="grid two"><div class="card"><h3>Capture status</h3><p id="ovNote">${s.running?'Capturing packet headers on this computer.':'Start monitoring to collect real packet metadata.'}</p></div><div class="card"><h3>Privacy</h3><p>SentinelX records IP addresses, ports, protocol, timestamp and packet size only. It does not inspect message contents, passwords or encrypted page contents.</p></div></div>`;
}
function renderNetwork(){
 const s=state.stats||{}, sys=s.system||{};
 const warnings=[];
 if(state.error) warnings.push(state.error);
 if(sys.scapy===false) warnings.push('Scapy is not installed. Run: python -m pip install scapy');
 if(sys.npcap===false) warnings.push('Npcap was not detected. Install Npcap and enable WinPcap API-compatible mode.');
 if(sys.admin===false) warnings.push('Restart PowerShell using Run as administrator before starting capture.');
 $('#view').innerHTML=header('Network Monitoring','Live packet headers captured by this computer',`<button class="btn" id="start" ${s.running||state.busy?'disabled':''}>Start monitoring</button><button class="btn ghost" id="stop" ${!s.running?'disabled':''}>Stop</button>`)+
 `<div id="netWarnings">${warnings.map(w=>`<div class="card err" style="margin-bottom:10px">${esc(w)}</div>`).join('')}</div><div class="tools"><select id="iface"><option value="">Default interface</option>${state.interfaces.map(i=>`<option value="${esc(i.id)}">${esc(i.label)}</option>`).join('')}</select><input id="packetFilter" placeholder="Filter by IP, port or protocol"></div><div class="grid stats">${card('Packets',s.count||0,'netPackets')}${card('Data',fmt(s.bytes||0),'netBytes')}${card('TCP',(s.totals||{}).TCP||0,'netTCP')}${card('UDP',(s.totals||{}).UDP||0,'netUDP')}${card('DNS',(s.totals||{}).DNS||0,'netDNS')}${card('HTTPS',(s.totals||{}).HTTPS||0,'netHTTPS')}</div><div id="packetTable"></div>`;
 $('#iface').value=state.iface; $('#iface').onchange=e=>state.iface=e.target.value;
 $('#start').onclick=startCapture; $('#stop').onclick=stopCapture; $('#packetFilter').oninput=drawPackets; drawPackets();
}
function drawPackets(){
 const target=$('#packetTable'); if(!target)return;
 const q=($('#packetFilter')?.value||'').toLowerCase();
 const rows=state.packets.filter(p=>!q||JSON.stringify(p).toLowerCase().includes(q)).slice(0,100).map(p=>`<tr><td>${esc(p.t)}</td><td>${esc(p.s)}</td><td>${p.sp||'—'}</td><td>${esc(p.d)}</td><td>${p.dp||'—'}</td><td>${esc(p.proto)}</td><td>${p.size}</td></tr>`);
 target.innerHTML=table(['Time','Source IP','Src port','Destination IP','Dst port','Protocol','Size'],rows);
}
async function startCapture(){state.busy=true;state.error='';renderNetwork();try{await api('/api/monitor/start',{iface:state.iface});}catch(e){state.error=e.message;}state.busy=false;await poll();route();}
async function stopCapture(){try{await api('/api/monitor/stop',{});}catch(e){state.error=e.message;}await poll();route();}
function renderDevices(){
 const rows=state.devices.map(d=>`<tr><td>${esc(d.name||d.hostname||'Unknown')}</td><td>${esc(d.ip)}</td><td>${esc(d.mac)}</td><td>${d.online?'Online':'Offline'}</td><td>${esc(d.first_seen||'—')}</td><td>${esc(d.last_seen||'—')}</td></tr>`);
 $('#view').innerHTML=header('Device Discovery','Devices observed on your local LAN',`<button class="btn" id="scan" ${state.scanBusy?'disabled':''}>${state.scanBusy?'Scanning…':'Scan network'}</button>`)+`<div class="card" style="margin-bottom:12px">Discovery uses your computer’s local ARP table and a ping sweep of its local /24 subnet. Some devices may not respond or may be isolated by Wi-Fi settings.</div>`+table(['Device','IP address','MAC address','Status','First seen','Last seen'],rows);
 $('#scan').onclick=scanDevices;
}
async function scanDevices(){state.scanBusy=true;route();try{await api('/api/devices/scan',{});await loadDevices();}catch(e){state.accessError=e.message;}state.scanBusy=false;route();}
async function loadDevices(){const d=await api('/api/devices');state.devices=d.devices||[];if(d.router_error)state.accessError=d.router_error;}
function renderAccess(){
 const a=state.access||{},r=a.router||{};
 const rows=state.devices.map(d=>`<tr><td>${esc(d.name||'Unknown')}</td><td>${esc(d.ip)}</td><td>${esc(d.mac)}</td><td>${esc(d.online?'Online':'Offline')}</td><td>${esc(d.access||'Unverified')}</td><td>${d.access==='Blocked'?`<button class="btn sm" data-act="allow" data-mac="${esc(d.mac)}" ${state.admin?'':'disabled'}>Allow</button>`:`<button class="btn sm danger" data-act="block" data-mac="${esc(d.mac)}" ${state.admin?'':'disabled'}>Block</button>`}</td></tr>`);
 $('#view').innerHTML=header('Access Control','Changes require administrator login and router support')+
 `<div class="card" style="margin-bottom:12px"><b>Router mode:</b> ${esc(r.adapter||'Checking…')}<p>${esc(r.note||'')}</p><p>${a.configured?'Administrator password configured.':'Set SENTINELX_ADMIN_PASSWORD before starting SentinelX.'}</p>${state.admin?'<button class="btn ghost" id="logout">Sign out</button>':`<div class="tools"><input id="adminPassword" type="password" placeholder="Administrator password"><button class="btn" id="login">Sign in</button></div>`}</div>${state.accessError?`<div class="card err" style="margin-bottom:12px">${esc(state.accessError)}</div>`:''}${table(['Device','IP','MAC','Connection','Router status','Action'],rows)}`;
 if(!state.admin)$('#login').onclick=async()=>{try{await api('/api/auth/login',{password:$('#adminPassword').value});state.admin=true;state.accessError='';await loadAccess();}catch(e){state.accessError=e.message;route();}};
 if(state.admin)$('#logout').onclick=async()=>{await api('/api/auth/logout',{});state.admin=false;await loadAccess();};
 $('#view').querySelectorAll('[data-act]').forEach(b=>b.onclick=async()=>{const action=b.dataset.act,mac=b.dataset.mac; if(action==='block'&&!confirm(`Block internet access for ${mac}?`))return;try{await api('/api/access/'+action,{mac});state.accessError='Router confirmed the change.';}catch(e){state.accessError=e.message;}await loadAccess();});
}
async function loadAccess(){try{state.access=await api('/api/access/status');await loadDevices();}catch(e){state.accessError=e.message;}route();}
function route(){state.page=(location.hash.slice(1)||'overview');nav.querySelectorAll('a').forEach(a=>a.classList.toggle('on',a.dataset.p===state.page));if(state.page==='network')renderNetwork();else if(state.page==='devices')renderDevices();else if(state.page==='access')renderAccess();else if(state.page==='alerts')$('#view').innerHTML=header('Security Alerts','No detection rules are connected yet.')+'<div class="card">No alerts are generated. SentinelX will not invent threat events.</div>';else if(state.page==='settings')$('#view').innerHTML=header('Settings','System requirements')+'<div class="card">Run SentinelX from an Administrator PowerShell window. Install Npcap for Windows packet capture. Router-based blocking depends on supported router firmware.</div>';else renderOverview();$('#side').classList.remove('open');}
async function poll(){try{const s=await api(`/api/stats?since=${state.lastId}`);state.stats=s;state.error='';updateChrome();if(s.packets?.length)state.packets=s.packets.slice().reverse().concat(state.packets).slice(0,300);state.lastId=s.last_id??state.lastId;if(!state.interfaces.length){const i=await api('/api/interfaces');state.interfaces=i.interfaces||[];}if(state.page==='network')renderNetwork();else if(state.page==='overview')renderOverview();}catch(e){state.error='Backend connection failed: '+e.message;updateChrome();if(state.page==='network')renderNetwork();}}
$('#burger').onclick=()=>$('#side').classList.toggle('open');$('#bell').onclick=()=>location.hash='alerts';$('#gsearch').oninput=e=>{const q=e.target.value.toLowerCase();if(state.page==='network'){$('#packetFilter')&&($('#packetFilter').value=q,drawPackets());}};
setInterval(()=>$('#clock').textContent=new Date().toLocaleString(),1000);
addEventListener('hashchange',async()=>{if(location.hash==='#devices')try{await loadDevices();}catch(e){state.accessError=e.message;}if(location.hash==='#access')await loadAccess();route();});
(async()=>{try{await api('/api/health');await loadDevices();}catch(e){state.error=e.message;}route();await poll();setInterval(poll,1200);})();

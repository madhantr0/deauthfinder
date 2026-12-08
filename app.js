const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

// Navigation between the 4 separate screens & Home
function openScreen(screenId) {
  document.querySelectorAll('.screen').forEach(s => s.classList.remove('on'));
  const target = $(screenId);
  if (target) target.classList.add('on');
}

document.querySelectorAll('[data-go]').forEach(el => {
  el.addEventListener('click', e => {
    e.stopPropagation();
    openScreen(el.getAttribute('data-go'));
  });
});

// Live OTG Tabs
document.querySelectorAll('#navTabs .tab').forEach(b => {
  b.addEventListener('click', () => {
    document.querySelectorAll('#navTabs .tab').forEach(x => x.classList.remove('on'));
    document.querySelectorAll('#liveView main .view').forEach(v => v.classList.remove('on'));
    b.classList.add('on');
    const target = $('v-' + b.getAttribute('data-v'));
    if (target) target.classList.add('on');
  });
});

setInterval(() => { $('clock').textContent = new Date().toLocaleTimeString(); }, 1000);

const cfg = () => ({ tx: +$('tx').value || -40, n: +$('pn').value || 2.7, thr: +$('thr').value || 20 });
const dist = r => Math.pow(10, (cfg().tx - r) / (10 * cfg().n));
const med = a => { if (!a.length) return NaN; const s = [...a].sort((x, y) => x - y); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
const fmt = t => new Date(t).toLocaleString();
const tm = t => new Date(t).toLocaleTimeString();

function analyzeEvents(events) {
  const m = {};
  for (const e of events) {
    const s = m[e.mac] || (m[e.mac] = { mac: e.mac, t: [], rssi: [], ch: new Set(), deauth: 0, disassoc: 0, latestRssi: e.rssi });
    s.t.push(e.t); s.rssi.push(e.rssi); s.latestRssi = e.rssi;
    if (e.ch !== '') s.ch.add(e.ch);
    e.type === 'deauth' ? s.deauth++ : s.disassoc++;
  }
  return Object.values(m).map(s => {
    s.t.sort((a, b) => a - b);
    let best = 0, bs = s.t[0], j = 0;
    for (let i = 0; i < s.t.length; i++) {
      while (s.t[i] - s.t[j] >= 5000) j++;
      const n = i - j + 1;
      if (n > best) { best = n; bs = s.t[j]; }
    }
    s.peak = best; s.peakAt = bs; s.count = s.t.length; s.first = s.t[0]; s.last = s.t[s.t.length - 1]; s.med = med(s.rssi);
    const thr = cfg().thr;
    s.threat = best >= thr ? 'HIGH' : best >= thr / 2 ? 'MEDIUM' : 'LOW';
    return s;
  }).sort((a, b) => b.peak - a.peak);
}

// ==================== 1. LIVE OTG STATE & SERIAL ====================
const S = { events: [], devAlerts: [], raw: [], hw: null, baseline: null, lastCmp: null, start: new Date() };
let port, reader, writer;

function setStatus(text, cls) {
  const s = $('status'); s.textContent = text; s.className = 'pill ' + cls;
}

async function sendCmd(cmd) {
  if (!writer) return;
  await writer.write(new TextEncoder().encode(cmd + '\n'));
}

$('selCh').onchange = () => sendCmd('CH:' + $('selCh').value);

$('btnEnableOta').onclick = async () => {
  if (!confirm('Enable Wireless AP/OTA Mode? This automatically disables USB-OTG streaming and starts the Wi-Fi AP at http://192.168.4.1/')) return;
  await sendCmd('AP:1');
  await disconnectUsb();
  alert('Switched to Wireless AP/OTA Mode ("DeauthFinder-Setup"). Connect via Wi-Fi and open http://192.168.4.1/');
};

$('btnUsb').onclick = async () => {
  if (!('serial' in navigator)) { alert('Use Chrome or Edge on desktop for Web Serial.'); return; }
  try {
    port = await navigator.serial.requestPort();
    await port.open({ baudRate: 115200 });
    writer = port.writable.getWriter();
    await sendCmd('OTG:1');
    setStatus('Live OTG (AP Off)', 'live');
    $('btnUsb').disabled = true;
    $('btnStop').disabled = false;
    $('selCh').disabled = false;
    $('btnEnableOta').disabled = false;
    readLoop();
  } catch (e) { alert('USB Serial: ' + e.message); }
};

async function disconnectUsb() {
  try { if (reader) await reader.cancel(); } catch (_) {}
  try { if (writer) { writer.releaseLock(); writer = null; } } catch (_) {}
  try { if (port) { await port.close(); port = null; } } catch (_) {}
  setStatus('Idle', '');
  $('btnUsb').disabled = false;
  $('btnStop').disabled = true;
  $('selCh').disabled = true;
  $('btnEnableOta').disabled = true;
}

$('btnStop').onclick = disconnectUsb;

async function readLoop() {
  const dec = new TextDecoder(); let buf = '';
  reader = port.readable.getReader();
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      const lines = buf.split(/\r?\n/); buf = lines.pop();
      lines.forEach(ingestLive); renderLive();
    }
  } catch (_) {} finally { reader.releaseLock(); }
}

function ingestLive(line) {
  line = line.trim(); if (!line) return;
  S.raw.push(line); if (S.raw.length > 300) S.raw.shift();
  try {
    const o = JSON.parse(line);
    if (o.hw) {
      S.hw = { ...o.hw, seen: new Date().toLocaleString() };
      $('chPill').textContent = 'Ch: ' + (o.hw.hop ? 'Hop' : o.hw.channel);
      if (o.hw.hop) $('selCh').value = '0';
      else if (o.hw.channel) $('selCh').value = String(o.hw.channel);
      return;
    }
    if (o.type === 'alert') { S.devAlerts.push({ t: Date.now(), mac: o.mac || '?' }); return; }
    if (o.type) {
      S.events.push({ t: Date.now(), type: o.type, mac: o.mac || '?', bssid: o.bssid || '', ch: o.ch ?? '', rssi: +o.rssi });
      if (S.events.length > 25000) S.events.shift();
    }
  } catch (_) {}
}

function renderLive() {
  const raw = $('raw');
  const bottom = raw.scrollTop + raw.clientHeight >= raw.scrollHeight - 20;
  raw.textContent = S.raw.join('\n') || 'Click "Connect USB/OTG" to link your ESP32-S3...';
  if (bottom) raw.scrollTop = raw.scrollHeight;

  $('parsed').innerHTML = S.events.slice(-150).map(e => `<tr><td>${tm(e.t)}</td><td>${esc(e.type)}</td>
    <td><code>${esc(e.mac)}</code></td><td><code>${esc(e.bssid)}</code></td><td>${esc(e.ch)}</td>
    <td>${e.rssi} dBm</td><td>~${dist(e.rssi).toFixed(1)} m</td></tr>`).join('') || '<tr><td colspan="7" class="muted">No frames yet</td></tr>';
  $('parsedWrap').scrollTop = $('parsedWrap').scrollHeight;

  const srcs = analyzeEvents(S.events);
  $('kF').textContent = S.events.length;
  $('kD').textContent = S.events.filter(e => e.type === 'deauth').length;
  $('kA').textContent = S.events.filter(e => e.type !== 'deauth').length;
  $('kS').textContent = srcs.length;
  $('kH').textContent = srcs.filter(s => s.threat === 'HIGH').length;
  $('kP').textContent = ((srcs[0]?.peak || 0) / 5).toFixed(1);

  const now = Date.now(), B = 60, W = 600, H = 150, c = new Array(B).fill(0);
  for (const e of S.events) { const a = now - e.t; if (a >= 0 && a < B * 5000) c[B - 1 - Math.floor(a / 5000)]++; }
  const mx = Math.max(1, ...c);
  const pts = c.map((v, i) => `${(i * W / (B - 1)).toFixed(1)},${(H - 16 - (v / mx) * (H - 36)).toFixed(1)}`).join(' ');
  $('timeline').innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="100%">
    <line x1="0" y1="${H-16}" x2="${W}" y2="${H-16}" stroke="#3a2415"/>
    <polyline fill="none" stroke="#f97316" stroke-width="2" points="${pts}"/>
    <text x="4" y="14" fill="#c9987a" font-size="11">peak ${mx} frames per 5 s</text>
    <text x="4" y="${H-2}" fill="#8a6a55" font-size="10">-5 min</text>
    <text x="${W-30}" y="${H-2}" fill="#8a6a55" font-size="10">now</text></svg>`;

  const top = srcs.slice(0, 5), tmx = top[0]?.count || 1;
  $('bars').innerHTML = top.length ? top.map(s => `<div style="margin-bottom:10px">
    <div style="font-size:12px;display:flex;justify-content:space-between"><code>${esc(s.mac)}</code><span class="muted">${s.count} (~${dist(s.latestRssi).toFixed(1)} m)</span></div>
    <div class="bar" style="width:${(s.count / tmx * 100).toFixed(1)}%"></div></div>`).join('') : 'No data';

  $('srcRows').innerHTML = srcs.map(s => `<tr>
    <td><span class="lvl ${s.threat}">${s.threat}</span></td><td><code>${esc(s.mac)}</code></td>
    <td>${s.count}</td><td>${s.peak}</td><td>${s.deauth} / ${s.disassoc}</td>
    <td>${s.latestRssi} dBm</td><td><b>~${dist(s.latestRssi).toFixed(1)} m</b></td>
    <td>${esc([...s.ch].join(',') || '-')}</td><td>${tm(s.first)}</td><td>${tm(s.last)}</td></tr>`).join('') || '<tr><td colspan="10" class="muted">Connect ESP32-S3 via USB/OTG to start monitoring...</td></tr>';

  const live = srcs.filter(s => s.peak >= cfg().thr).map(s =>
    `<div class="alert"><b>HIGH</b> flood from <code>${esc(s.mac)}</code>: ${s.peak} frames in 5 s (~${dist(s.latestRssi).toFixed(1)} m) at ${fmt(s.peakAt)}</div>`);
  const dev = S.devAlerts.map(a => `<div class="alert">Hardware alert: <code>${esc(a.mac)}</code> at ${fmt(a.t)}</div>`);
  $('alerts').innerHTML = [...live, ...dev].join('') || 'No alerts.';

  const h = S.hw;
  $('hwOut').innerHTML = h ? `<table>
    <tr><td>Active Link Mode</td><td><b>Silent USB-OTG Mode</b> (Wi-Fi AP &amp; OTA Off)</td></tr>
    <tr><td>Chip &amp; CPU</td><td>${esc(h.chip)} (Rev ${esc(h.rev)}, ${esc(h.cores)} Cores @ ${esc(h.cpu_mhz)} MHz)</td></tr>
    <tr><td>Flash / PSRAM</td><td>${esc(h.flash_mb)} MB / ${esc(h.psram_mb)} MB</td></tr>
    <tr><td>Firmware / SDK</td><td>${esc(h.fw)} &middot; ${esc(h.sdk || '')}</td></tr>
    <tr><td>STA MAC</td><td><code>${esc(h.mac)}</code></td></tr>
    <tr><td>Sniffer Channel</td><td>${h.hop ? 'Hopping Ch 1–13' : 'Locked Ch ' + esc(h.channel)}</td></tr>
    <tr><td>Last Telemetry</td><td>${esc(h.seen)}</td></tr>
  </table>` : 'Connect ESP32-S3 via USB/OTG to view hardware telemetry.';
}

// ==================== 2. SEPARATE DEMO SIMULATOR ====================
const D = { events: [] };
let simTimer = null;

function renderDemo() {
  const srcs = analyzeEvents(D.events);
  $('dkF').textContent = D.events.length;
  $('dkD').textContent = D.events.filter(e => e.type === 'deauth').length;
  $('dkA').textContent = D.events.filter(e => e.type !== 'deauth').length;
  $('dkS').textContent = srcs.length;
  $('dkH').textContent = srcs.filter(s => s.threat === 'HIGH').length;
  $('dkP').textContent = ((srcs[0]?.peak || 0) / 5).toFixed(1);

  const now = Date.now(), B = 60, W = 600, H = 150, c = new Array(B).fill(0);
  for (const e of D.events) { const a = now - e.t; if (a >= 0 && a < B * 5000) c[B - 1 - Math.floor(a / 5000)]++; }
  const mx = Math.max(1, ...c);
  const pts = c.map((v, i) => `${(i * W / (B - 1)).toFixed(1)},${(H - 16 - (v / mx) * (H - 36)).toFixed(1)}`).join(' ');
  $('dTimeline').innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="100%">
    <line x1="0" y1="${H-16}" x2="${W}" y2="${H-16}" stroke="#3a2415"/>
    <polyline fill="none" stroke="#f97316" stroke-width="2" points="${pts}"/>
    <text x="4" y="14" fill="#c9987a" font-size="11">peak ${mx} frames per 5 s</text></svg>`;

  const top = srcs.slice(0, 5), tmx = top[0]?.count || 1;
  $('dBars').innerHTML = top.length ? top.map(s => `<div style="margin-bottom:10px">
    <div style="font-size:12px;display:flex;justify-content:space-between"><code>${esc(s.mac)}</code><span class="muted">${s.count} (~${dist(s.latestRssi).toFixed(1)} m)</span></div>
    <div class="bar" style="width:${(s.count / tmx * 100).toFixed(1)}%"></div></div>`).join('') : 'No data';

  $('dSrcRows').innerHTML = srcs.map(s => `<tr>
    <td><span class="lvl ${s.threat}">${s.threat}</span></td><td><code>${esc(s.mac)}</code></td>
    <td>${s.count}</td><td>${s.peak}</td><td>${s.deauth} / ${s.disassoc}</td>
    <td>${s.latestRssi} dBm</td><td><b>~${dist(s.latestRssi).toFixed(1)} m</b></td>
    <td>${esc([...s.ch].join(',') || '-')}</td></tr>`).join('') || '<tr><td colspan="8" class="muted">Click "Start Simulation" above.</td></tr>';

  $('dAlerts').innerHTML = srcs.filter(s => s.peak >= cfg().thr).map(s =>
    `<div class="alert"><b>HIGH</b> flood from <code>${esc(s.mac)}</code>: ${s.peak} frames in 5 s (~${dist(s.latestRssi).toFixed(1)} m)</div>`).join('') || 'No alerts.';
}

$('btnSimStart').onclick = () => {
  if (simTimer) clearInterval(simTimer);
  $('demoStatus').textContent = 'Running';
  $('btnSimStart').disabled = true;
  $('btnSimStop').disabled = false;
  let tick = 0;
  simTimer = setInterval(() => {
    tick++;
    const sc = $('simScenario').value;
    if (sc === 'flood') {
      for (let i = 0; i < 6; i++) D.events.push({ t: Date.now(), type: 'deauth', mac: 'DE:AD:BE:EF:00:01', bssid: 'C0:FF:EE:11:22:33', ch: 6, rssi: -46 + Math.round(Math.random() * 4) });
    } else if (sc === 'walk') {
      const rssi = Math.min(-34, -84 + tick * 2);
      for (let i = 0; i < 5; i++) D.events.push({ t: Date.now(), type: 'deauth', mac: '3C:71:BF:99:10:02', bssid: 'D8:47:32:AA:10:4F', ch: 6, rssi });
    } else if (tick % 3 === 0) {
      D.events.push({ t: Date.now(), type: 'disassoc', mac: 'A4:83:E7:22:19:04', bssid: 'D8:47:32:AA:10:4F', ch: 1, rssi: -68 });
    }
    renderDemo();
  }, 1000);
};

$('btnSimStop').onclick = () => {
  if (simTimer) { clearInterval(simTimer); simTimer = null; }
  $('demoStatus').textContent = 'Stopped';
  $('btnSimStart').disabled = false;
  $('btnSimStop').disabled = true;
};

$('btnSimClear').onclick = () => { D.events = []; renderDemo(); };

// ==================== BASELINE & REPORTS (LIVE OTG) ====================
function snapshot() {
  const out = {};
  analyzeEvents(S.events).forEach(s => {
    const mins = Math.max(0.5, (s.last - s.first) / 60000);
    out[s.mac] = { count: s.count, ratePerMin: +(s.count / mins).toFixed(2), medianRssi: +s.med.toFixed(1), peak: s.peak };
  });
  return { version: 1, savedAt: new Date().toISOString(), sources: out };
}

$('btnSaveBase').onclick = () => {
  const snap = snapshot();
  if (!Object.keys(snap.sources).length) { alert('No data yet.'); return; }
  S.baseline = snap;
  $('baseInfo').textContent = `Baseline saved ${fmt(Date.now())} with ${Object.keys(snap.sources).length} sources.`;
};
$('btnExportBase').onclick = () => download(`baseline_${Date.now()}.json`, JSON.stringify(S.baseline || snapshot(), null, 2), 'application/json');
$('importBase').onchange = async e => {
  const f = e.target.files[0]; if (!f) return;
  try {
    const obj = JSON.parse(await f.text());
    if (!obj.sources) throw new Error('missing sources');
    S.baseline = obj;
    $('baseInfo').textContent = `Loaded "${f.name}" saved ${obj.savedAt} with ${Object.keys(obj.sources).length} sources.`;
  } catch (err) { alert('Invalid baseline file: ' + err.message); }
};

const similar = (a, b, scale) => 1 - Math.min(1, Math.abs(a - b) / scale);
$('btnCompare').onclick = () => {
  const out = $('cmpOut');
  if (!S.baseline) { out.textContent = 'Load or save a baseline first.'; return; }
  const cur = snapshot().sources, keys = Object.keys(cur);
  if (!keys.length) { out.textContent = 'No current data.'; return; }
  const bkeys = Object.keys(S.baseline.sources);
  const rows = keys.map(m => {
    const c = cur[m]; let best = null;
    bkeys.forEach(bm => {
      const b = S.baseline.sources[bm];
      const score = Math.round(100 * (0.5 * similar(c.ratePerMin, b.ratePerMin, Math.max(c.ratePerMin, b.ratePerMin, 1)) + 0.5 * similar(c.medianRssi, b.medianRssi, 20)));
      if (!best || score > best.score) best = { bm, score, same: bm === m };
    });
    let finding = 'New source, no baseline match';
    if (best) {
      if (best.same && best.score >= 70) finding = 'Same MAC, similar behavior to baseline';
      else if (best.score >= 80) finding = 'Different MAC, similar radio behavior';
      else if (best.score >= 50) finding = 'Partial similarity, inconclusive';
    }
    return `<tr><td><code>${esc(m)}</code></td><td>${c.count}</td><td>${c.ratePerMin}/min</td><td>${c.medianRssi} dBm</td>
      <td>${best ? '<code>' + esc(best.bm) + '</code>' : '-'}</td><td>${best ? best.score + '%' : '-'}</td><td>${esc(finding)}</td></tr>`;
  }).join('');
  out.innerHTML = `<p class="muted">Baseline saved ${esc(S.baseline.savedAt)}.</p><div class="wrap"><table><thead><tr><th>Current MAC</th><th>Frames</th><th>Rate</th><th>Median RSSI</th><th>Best baseline match</th><th>Similarity</th><th>Finding</th></tr></thead><tbody>${rows}</tbody></table></div>`;
};

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a'); a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 3000);
}

function buildReport() {
  const srcs = analyzeEvents(S.events), h = S.hw, c = cfg();
  const f = id => esc($(id).value || 'not set');
  const hw = h ? [['Chip', `${h.chip} (Rev ${h.rev})`], ['Flash / PSRAM', `${h.flash_mb} MB / ${h.psram_mb} MB`],
    ['Firmware', h.fw], ['MAC', h.mac]].map(([k, v]) => `<tr><th>${k}</th><td>${esc(v ?? '-')}</td></tr>`).join('')
    : '<tr><td colspan="2">No hardware data.</td></tr>';
  const srcRows = srcs.map(s => `<tr><td>${s.threat}</td><td>${esc(s.mac)}</td><td>${s.count}</td><td>${s.peak}</td>
    <td>${s.med.toFixed(0)} dBm</td><td>~${dist(s.med).toFixed(1)} m</td><td>${fmt(s.first)}</td><td>${fmt(s.last)}</td></tr>`).join('') || '<tr><td colspan="8">No sources.</td></tr>';
  const alerts = srcs.filter(s => s.peak >= c.thr).map(s => `<li>${fmt(s.peakAt)}: flood from ${esc(s.mac)}, ${s.peak} frames in 5 s</li>`).join('') || '<li>No flood alerts.</li>';
  const deauth = S.events.filter(e => e.type === 'deauth').length;
  const evLog = S.events.slice(-200).map(e => `<tr><td>${fmt(e.t)}</td><td>${esc(e.type)}</td><td>${esc(e.mac)}</td>
    <td>${esc(e.bssid)}</td><td>${esc(e.ch)}</td><td>${e.rssi}</td><td>~${dist(e.rssi).toFixed(1)}</td></tr>`).join('') || '<tr><td colspan="7">No events.</td></tr>';
  return `<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Deauth Report</title><style>body{font-family:Segoe UI,Arial,sans-serif;margin:28px;font-size:13px}h1{color:#9a3412}h2{border-bottom:2px solid #ea580c;margin-top:20px}table{width:100%;border-collapse:collapse}th,td{border:1px solid #ccc;padding:5px;text-align:left}th{background:#fff7ed;width:180px}</style></head><body>
<h1>Wireless Deauthentication Incident Report</h1><div>Generated ${fmt(Date.now())}</div>
<h2>Case details</h2><table><tr><th>Case ID</th><td>${f('caseId')}</td></tr><tr><th>Analyst</th><td>${f('analyst')}</td></tr><tr><th>Location</th><td>${f('location')}</td></tr><tr><th>Antenna</th><td>${f('antenna')}</td></tr></table>
<h2>Sensor hardware</h2><table>${hw}</table>
<h2>Summary</h2><table><tr><th>Total frames</th><td>${S.events.length}</td></tr><tr><th>Deauth / Disassoc</th><td>${deauth} / ${S.events.length - deauth}</td></tr><tr><th>Distinct sources</th><td>${srcs.length}</td></tr></table>
<h2>Alerts</h2><ul>${alerts}</ul>
<h2>Sources</h2><table><thead><tr><th>Threat</th><th>Source MAC</th><th>Frames</th><th>Peak /5s</th><th>Median RSSI</th><th>Est. distance</th><th>First seen</th><th>Last seen</th></tr></thead><tbody>${srcRows}</tbody></table>
<h2>Event log (last 200)</h2><table><thead><tr><th>Time</th><th>Type</th><th>Source MAC</th><th>BSSID</th><th>Ch</th><th>RSSI</th><th>Est. m</th></tr></thead><tbody>${evLog}</tbody></table>
<h2>Notes</h2><p>${f('notes')}</p></body></html>`;
}

$('btnOpenRep').onclick = () => window.open(URL.createObjectURL(new Blob([buildReport()], { type: 'text/html' })), '_blank');
$('btnDlRep').onclick = () => download(`deauth_report_${Date.now()}.html`, buildReport(), 'text/html');
$('btnDlCsv').onclick = () => {
  const rows = [['epoch','type','mac','bssid','channel','rssi','est_distance_m']];
  S.events.forEach(e => rows.push([Math.floor(e.t/1000), e.type, e.mac, e.bssid, e.ch, e.rssi, dist(e.rssi).toFixed(2)]));
  download(`events_${Date.now()}.csv`, rows.map(r => r.join(',')).join('\n'), 'text/csv');
};
$('btnClear').onclick = () => { S.events = []; S.devAlerts = []; S.raw = []; renderLive(); };
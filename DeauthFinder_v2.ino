#include <WiFi.h>
#include <WebServer.h>
#include <DNSServer.h>
#include <Update.h>
#include <Preferences.h>
#include "esp_wifi.h"
#include "esp_chip_info.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"

#define FW_VERSION     "2.4.0-MUTEX-OTG-OTA"
#define DEFAULT_SSID   "DeauthFinder-Setup"
#define DEFAULT_PASS   ""
#define DEFAULT_CH     6
#define BOOT_BTN_PIN   0
#define THRESHOLD      20
#define WINDOW_MS      5000
#define MAX_SOURCES    64
#define QUEUE_LEN      256
#define RING_SIZE      250
#define HELLO_EVERY    5000
#define HOP_INTERVAL   400

struct Frame {
  uint8_t type;        // 0 = deauth (0xC0), 1 = disassoc (0xA0)
  uint8_t mac[6];
  uint8_t bssid[6];
  int8_t  rssi;
  uint8_t channel;
};

struct Ev {
  uint32_t seq;
  uint32_t ms;
  uint8_t  type;       // 0 deauth, 1 disassoc, 2 alert
  uint8_t  mac[6];
  uint8_t  bssid[6];
  int8_t   rssi;
  uint8_t  ch;
};

struct Source {
  bool     used;
  bool     alerted;
  uint8_t  mac[6];
  uint32_t winCount, winStart;
};

static Preferences prefs;
static WebServer server(80);
static DNSServer dnsServer;
static QueueHandle_t frameQueue;
static volatile uint32_t droppedFrames = 0;
static volatile uint32_t totalMgmtSeen = 0;

static Source sources[MAX_SOURCES];
static Ev ring[RING_SIZE];
static uint32_t ringHead = 0, ringCount = 0, seqCounter = 0;

static String apSsid = DEFAULT_SSID;
static String apPass = DEFAULT_PASS;
static bool apEnabled = true;      // true = AP/OTA active (OTG muted); false = Silent OTG active (AP/OTA off)
static uint8_t currentChannel = DEFAULT_CH;
static bool hopEnabled = false;

static char cmdBuf[128];
static uint8_t cmdIdx = 0;

static const char AP_DASHBOARD[] PROGMEM = R"HTML(
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DeauthFinder · AP / OTA Wireless IDS</title>
<style>
:root{--bg:#0c0705;--panel:#190f0a;--line:#382114;--txt:#fde9d6;--mute:#c9987a;--acc:#f97316;--acc2:#ea580c;--warn:#facc15;--ok:#22c55e}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--txt)}
button,select{background:#2a1409;color:var(--txt);border:1px solid var(--line);border-radius:8px;padding:7px 12px;cursor:pointer;font-size:13px;margin:2px}
button:hover:not(:disabled){border-color:var(--acc)}
button.primary{background:linear-gradient(90deg,var(--acc2),var(--acc));border-color:transparent;color:#fff;font-weight:600}
button.danger{background:#450a0a;border-color:#7f1d1d;color:#fecaca}
header{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;padding:10px 18px;background:linear-gradient(90deg,#7c2d12,#ea580c 60%,#f97316)}
header h1{font-size:16px;margin:0;display:flex;align-items:center;gap:8px}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--mute);margin:0 0 10px}
.pill{font-size:12px;padding:3px 10px;border-radius:999px;background:rgba(0,0,0,.35)}
.pill.live{background:#166534}
nav{display:flex;gap:4px;padding:0 18px;background:var(--panel);border-bottom:1px solid var(--line);overflow-x:auto}
nav button{border:0;border-bottom:2px solid transparent;border-radius:0;background:none;padding:10px 14px;color:var(--mute);white-space:nowrap;margin:0}
nav button.on{color:var(--acc);border-bottom-color:var(--acc)}
main{padding:16px 18px}
.view{display:none}.view.on{display:block}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px;margin-bottom:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:14px}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.kpi small{color:var(--mute);font-size:12px;display:block}
.kpi strong{font-size:26px;color:var(--acc)}
.split{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.split .card{margin:0}
@media(max-width:800px){.split{grid-template-columns:1fr}}
.row2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
@media(max-width:700px){.row2{grid-template-columns:1fr}}
pre.term{background:#050201;color:#fdba74;font:12px ui-monospace,Consolas,monospace;height:420px;overflow:auto;margin:0;padding:10px;border-radius:8px;white-space:pre-wrap;word-break:break-all}
.scroll{height:420px;overflow:auto}.wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--mute);font-weight:500;position:sticky;top:0;background:var(--panel)}
code{font:12px ui-monospace,Consolas,monospace;color:#fed7aa}
.lvl{font-size:11px;padding:2px 8px;border-radius:6px;font-weight:700}
.HIGH{background:#7f1d1d;color:#fecaca}.MEDIUM{background:#7c2d12;color:#fed7aa}.LOW{background:#3f3f10;color:#fef9c3}
.bar{height:10px;background:linear-gradient(90deg,#ea580c,#fb923c);border-radius:4px}
.muted{color:var(--mute);font-size:13px}
.alert{padding:9px 12px;border-radius:7px;background:#450a0a;border:1px solid #7f1d1d;color:#fecaca;margin-bottom:6px;font-size:13px}
.note{font-size:12px;color:var(--warn);margin-top:8px}
label{display:block;font-size:12px;color:var(--mute);margin:8px 0 3px}
input,textarea{width:100%;padding:7px 9px;background:#070302;color:var(--txt);border:1px solid var(--line);border-radius:6px;font-size:13px}
.ctrl-bar{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
</style>
</head>
<body>

<header>
  <h1>&#x1F6E1; DeauthFinder WIDS</h1>
  <div>
    <span id="status" class="pill live">AP/OTA ON &middot; OTG MUTED</span>
    <span id="hwPill" class="pill">ESP32-S3</span>
    <span id="radioPill" class="pill">802.11 Rx: 0</span>
    <span id="chPill" class="pill">Ch: 6</span>
    <span id="clock" class="pill"></span>
  </div>
  <div class="ctrl-bar">
    <select id="selCh" title="Match target router channel (1-13)">
      <option value="1">Ch 1</option><option value="2">Ch 2</option><option value="3">Ch 3</option>
      <option value="4">Ch 4</option><option value="5">Ch 5</option><option value="6" selected>Ch 6</option>
      <option value="7">Ch 7</option><option value="8">Ch 8</option><option value="9">Ch 9</option>
      <option value="10">Ch 10</option><option value="11">Ch 11</option><option value="12">Ch 12</option>
      <option value="13">Ch 13</option>
    </select>
    <button type="button" id="btnSwitchOtg" class="danger" title="Shut down Wi-Fi AP/OTA and switch to immune USB-OTG mode">Switch to Silent OTG</button>
    <button type="button" id="btnClearTop">Clear</button>
  </div>
</header>

<nav id="navTabs">
  <button type="button" class="tab on" data-v="dashboard">Dashboard</button>
  <button type="button" class="tab" data-v="terminal">Live Stream</button>
  <button type="button" class="tab" data-v="compare">Compare</button>
  <button type="button" class="tab" data-v="hardware">Device Hardware, Wi-Fi &amp; OTA</button>
  <button type="button" class="tab" data-v="report">Report</button>
</nav>

<main>
  <section class="view on" id="v-dashboard">
    <div class="grid">
      <div class="kpi"><small>Deauth + Disassoc</small><strong id="kF">0</strong></div>
      <div class="kpi"><small>Deauth (0xC0)</small><strong id="kD">0</strong></div>
      <div class="kpi"><small>Disassoc (0xA0)</small><strong id="kA">0</strong></div>
      <div class="kpi"><small>Sources</small><strong id="kS">0</strong></div>
      <div class="kpi"><small>HIGH threat</small><strong id="kH">0</strong></div>
      <div class="kpi"><small>Peak rate</small><strong id="kP">0</strong><span class="muted"> /s</span></div>
    </div>

    <div class="split">
      <div class="card"><h2>Activity, last 5 minutes (5 s buckets)</h2><div id="timeline" class="muted">Scanning 2.4 GHz...</div></div>
      <div class="card"><h2>Top sources by frame count</h2><div id="bars" class="muted">No attack frames captured yet</div></div>
    </div>

    <div class="card" style="margin-top:14px">
      <h2>Source analysis (live proximity &amp; threat level)</h2>
      <div class="wrap">
        <table>
          <thead><tr><th>Threat</th><th>Source MAC</th><th>Frames</th><th>Peak /5s</th><th>Deauth / Disassoc</th><th>Latest RSSI</th><th>Est. dist</th><th>Channel</th><th>First seen</th><th>Last seen</th></tr></thead>
          <tbody id="srcRows"><tr><td colspan="10" class="muted">Listening on 2.4 GHz...</td></tr></tbody>
        </table>
      </div>
    </div>

    <div class="card"><h2>Alerts</h2><div id="alerts" class="muted">No alerts.</div></div>
  </section>

  <section class="view" id="v-terminal">
    <div class="split">
      <div class="card"><h2>Raw JSON Frame Stream</h2><pre class="term" id="raw">Waiting for 0xC0 / 0xA0 frames...</pre></div>
      <div class="card">
        <h2>Parsed Frames (newest at bottom)</h2>
        <div class="scroll" id="parsedWrap">
          <table>
            <thead><tr><th>Time</th><th>Type</th><th>Source MAC</th><th>BSSID</th><th>Ch</th><th>RSSI</th><th>Est. m</th></tr></thead>
            <tbody id="parsed"><tr><td colspan="7" class="muted">No frames yet</td></tr></tbody>
          </table>
        </div>
      </div>
    </div>
  </section>

  <section class="view" id="v-compare">
    <div class="card">
      <h2>Baseline (old data)</h2>
      <p class="muted">Save the current session as a baseline, export it, and import it later to compare against new data.</p>
      <button type="button" id="btnSaveBase" class="primary">Save current as baseline</button>
      <button type="button" id="btnExportBase">Export baseline (.json)</button>
      <label>Import baseline file</label>
      <input type="file" id="importBase" accept=".json">
      <div id="baseInfo" class="muted" style="margin-top:8px">No baseline loaded.</div>
    </div>
    <div class="card">
      <h2>Comparison: current vs baseline</h2>
      <button type="button" id="btnCompare" class="primary">Run comparison</button>
      <div id="cmpOut" class="muted" style="margin-top:12px">Load a baseline first.</div>
    </div>
  </section>

  <section class="view" id="v-hardware">
    <div class="row2">
      <div class="card">
        <h2>Auto-Detected ESP32-S3 Hardware Telemetry</h2>
        <div id="hwOut" class="muted">Reading chip registers...</div>
      </div>

      <div class="card">
        <h2>Wi-Fi AP Settings, Mode Lock &amp; Wireless OTA Update</h2>
        <p class="muted">While AP/OTA is active, USB-OTG streaming is automatically disabled. If an attacker floods this channel and disrupts your Wi-Fi link, switch to <b>Silent USB-OTG Mode</b> (which shuts down Wi-Fi AP/OTA completely so the sensor cannot be deauthenticated).</p>
        <label>Access Point Name (SSID)</label>
        <input id="cfgSsid" maxlength="32" placeholder="DeauthFinder-Setup">
        <label>Password (leave empty = Open Wi-Fi, or 8+ chars for WPA2)</label>
        <input id="cfgPass" type="text" maxlength="63" placeholder="Empty = No password (Open Wi-Fi)">
        <div style="margin-top:10px">
          <button type="button" id="btnApplyWifi" class="primary">Save Wi-Fi Settings &amp; Apply</button>
          <button type="button" id="btnSwitchOtg2" class="danger">Disable AP/OTA &amp; Enable USB-OTG</button>
        </div>

        <hr style="border:0;border-top:1px solid var(--line);margin:16px 0">
        <h2>Wireless OTA Firmware Update (.bin)</h2>
        <form method="POST" action="/update" enctype="multipart/form-data">
          <input type="file" name="firmware" accept=".bin" required>
          <button class="primary" type="submit" style="margin-top:8px">Upload &amp; Flash OTA</button>
        </form>
      </div>
    </div>

    <div class="row2">
      <div class="card">
        <h2>Detection &amp; distance calibration</h2>
        <label>RSSI at 1 m (dBm)</label><input type="number" id="tx" value="-40">
        <label>Path-loss exponent (2.0 open, 2.7 indoor, 3.5 walls)</label><input type="number" id="pn" value="2.7" step="0.1">
        <label>Flood threshold (frames per 5 s, one MAC)</label><input type="number" id="thr" value="20">
        <p class="note">Hold BOOT (GPIO 0) for 2 seconds on the ESP32-S3 at any time to toggle between AP/OTA mode and Silent OTG mode.</p>
      </div>

      <div class="card">
        <h2>Case details (used in report)</h2>
        <label>Case / ticket ID</label><input id="caseId" placeholder="e.g. WIDS-2026-001">
        <label>Analyst</label><input id="analyst" placeholder="T. Madhan">
        <label>Location</label><input id="location" placeholder="e.g. Lab">
        <label>Antenna</label><input id="antenna" placeholder="e.g. ESP32-S3 Internal PCB">
        <label>Notes</label><textarea id="notes" rows="2"></textarea>
      </div>
    </div>
  </section>

  <section class="view" id="v-report">
    <div class="card">
      <h2>Generate incident report</h2>
      <p class="muted">Includes session times, auto-detected ESP32-S3 hardware, calibration, sources, alerts, and event log.</p>
      <button type="button" id="btnOpenRep" class="primary">Open report</button>
      <button type="button" id="btnDlRep">Download report (.html)</button>
      <button type="button" id="btnDlCsv">Export events (.csv)</button>
      <button type="button" id="btnClear">Clear session data</button>
    </div>
  </section>
</main>

<script>
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const S = { events: [], devAlerts: [], raw: [], hw: null, baseline: null, lastCmp: null, start: new Date(), lastSeq: 0, cfgLoaded: false };
const NL = String.fromCharCode(10);

document.querySelectorAll('#navTabs .tab').forEach(b => {
  b.addEventListener('click', () => {
    document.querySelectorAll('#navTabs .tab').forEach(x => x.classList.remove('on'));
    document.querySelectorAll('main .view').forEach(v => v.classList.remove('on'));
    b.classList.add('on');
    const target = $('v-' + b.getAttribute('data-v'));
    if (target) target.classList.add('on');
  });
});

const cfg = () => ({ tx: +$('tx').value || -40, n: +$('pn').value || 2.7, thr: +$('thr').value || 20 });
const dist = r => Math.pow(10, (cfg().tx - r) / (10 * cfg().n));
const med = a => { if (!a.length) return NaN; const s = [...a].sort((x, y) => x - y); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
const fmt = t => new Date(t).toLocaleString();
const tm = t => new Date(t).toLocaleTimeString();

$('selCh').onchange = async () => {
  await fetch('/api/cfg?ch=' + $('selCh').value, { method: 'POST' });
  pollDevice();
};

const switchToOtg = async () => {
  if (!confirm('Switch to Silent USB-OTG Mode? This will shut down the Wi-Fi AP and OTA web portal so the sensor is immune to deauth attacks. Open the Web OTG Dashboard over USB to monitor.')) return;
  try { await fetch('/api/cfg?ap=0', { method: 'POST' }); } catch (_) {}
  $('status').className = 'pill';
  $('status').textContent = 'AP OFF · OTG MODE ACTIVE';
};
$('btnSwitchOtg').onclick = switchToOtg;
$('btnSwitchOtg2').onclick = switchToOtg;

$('btnApplyWifi').onclick = async () => {
  const ssid = $('cfgSsid').value.trim();
  const pass = $('cfgPass').value;
  if (!ssid) { alert('SSID cannot be empty.'); return; }
  if (pass.length > 0 && pass.length < 8) { alert('Password must be either EMPTY (Open Wi-Fi) or at least 8 characters.'); return; }
  await fetch('/api/cfg?ap=1&ssid=' + encodeURIComponent(ssid) + '&pass=' + encodeURIComponent(pass), { method: 'POST' });
  alert('Wi-Fi updated to "' + ssid + '". Reconnect your device and reload http://192.168.4.1/');
};

async function pollDevice() {
  try {
    const h = await (await fetch('/api/hw')).json();
    S.hw = { ...h, seen: new Date().toLocaleString() };
    $('status').className = 'pill live';
    $('status').textContent = 'AP/OTA ON · OTG MUTED';
    $('hwPill').textContent = h.chip + ' · ' + h.flash_mb + 'MB';
    $('radioPill').textContent = '802.11 Rx: ' + h.mgmt_seen;
    $('chPill').textContent = 'Ch: ' + h.channel;
    if (!S.cfgLoaded) {
      S.cfgLoaded = true;
      $('cfgSsid').value = h.ssid || 'DeauthFinder-Setup';
      $('selCh').value = String(h.channel || 6);
    }

    const evRes = await (await fetch('/api/events?after=' + S.lastSeq)).json();
    const kindMap = ['deauth', 'disassoc', 'alert'];
    for (const x of evRes.events) {
      if (x.seq > S.lastSeq) S.lastSeq = x.seq;
      const k = kindMap[x.type] || 'deauth';
      S.raw.push(JSON.stringify({ seq: x.seq, type: k, mac: x.mac, bssid: x.bssid, ch: x.ch, rssi: x.rssi }));
      if (S.raw.length > 300) S.raw.shift();

      if (k === 'alert') {
        S.devAlerts.push({ t: Date.now(), mac: x.mac });
      } else {
        S.events.push({ t: Date.now(), type: k, mac: x.mac, bssid: x.bssid, ch: x.ch, rssi: x.rssi });
        if (S.events.length > 25000) S.events.shift();
      }
    }
  } catch (e) {
    $('status').className = 'pill';
    $('status').textContent = 'AP Offline (Deauth Interference or OTG Active)';
  }
  renderAll();
}

setInterval(() => { $('clock').textContent = new Date().toLocaleTimeString(); }, 1000);
setInterval(pollDevice, 1000);
pollDevice();

function analyze() {
  const m = {};
  for (const e of S.events) {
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

function renderAll() {
  const raw = $('raw');
  const bottom = raw.scrollTop + raw.clientHeight >= raw.scrollHeight - 20;
  raw.textContent = S.raw.join(NL) || 'Waiting for 0xC0 / 0xA0 frames...';
  if (bottom) raw.scrollTop = raw.scrollHeight;

  $('parsed').innerHTML = S.events.slice(-150).map(e => '<tr><td>' + tm(e.t) + '</td><td>' + esc(e.type) +
    '</td><td><code>' + esc(e.mac) + '</code></td><td><code>' + esc(e.bssid) + '</code></td><td>' + esc(e.ch) +
    '</td><td>' + e.rssi + ' dBm</td><td>~' + dist(e.rssi).toFixed(1) + ' m</td></tr>').join('') || '<tr><td colspan="7" class="muted">No frames yet</td></tr>';
  $('parsedWrap').scrollTop = $('parsedWrap').scrollHeight;

  const srcs = analyze();
  $('kF').textContent = S.events.length;
  $('kD').textContent = S.events.filter(e => e.type === 'deauth').length;
  $('kA').textContent = S.events.filter(e => e.type !== 'deauth').length;
  $('kS').textContent = srcs.length;
  $('kH').textContent = srcs.filter(s => s.threat === 'HIGH').length;
  $('kP').textContent = ((srcs[0]?.peak || 0) / 5).toFixed(1);

  const now = Date.now(), B = 60, W = 600, H = 150, c = new Array(B).fill(0);
  for (const e of S.events) { const a = now - e.t; if (a >= 0 && a < B * 5000) c[B - 1 - Math.floor(a / 5000)]++; }
  const mx = Math.max(1, ...c);
  const pts = c.map((v, i) => (i * W / (B - 1)).toFixed(1) + ',' + (H - 16 - (v / mx) * (H - 36)).toFixed(1)).join(' ');
  $('timeline').innerHTML = '<svg viewBox="0 0 ' + W + ' ' + H + '" width="100%">' +
    '<line x1="0" y1="' + (H-16) + '" x2="' + W + '" y2="' + (H-16) + '" stroke="#3a2415"/>' +
    '<polyline fill="none" stroke="#f97316" stroke-width="2" points="' + pts + '"/>' +
    '<text x="4" y="14" fill="#c9987a" font-size="11">peak ' + mx + ' frames per 5 s</text>' +
    '<text x="4" y="' + (H-2) + '" fill="#8a6a55" font-size="10">-5 min</text>' +
    '<text x="' + (W-30) + '" y="' + (H-2) + '" fill="#8a6a55" font-size="10">now</text></svg>';

  const top = srcs.slice(0, 5), tmx = top[0]?.count || 1;
  $('bars').innerHTML = top.length ? top.map(s => '<div style="margin-bottom:10px">' +
    '<div style="font-size:12px;display:flex;justify-content:space-between"><code>' + esc(s.mac) + '</code><span class="muted">' + s.count + ' (~' + dist(s.latestRssi).toFixed(1) + ' m)</span></div>' +
    '<div class="bar" style="width:' + (s.count / tmx * 100).toFixed(1) + '%"></div></div>').join('') : 'No attack frames captured yet';

  $('srcRows').innerHTML = srcs.map(s => '<tr>' +
    '<td><span class="lvl ' + s.threat + '">' + s.threat + '</span></td><td><code>' + esc(s.mac) + '</code></td>' +
    '<td>' + s.count + '</td><td>' + s.peak + '</td><td>' + s.deauth + ' / ' + s.disassoc + '</td>' +
    '<td>' + s.latestRssi + ' dBm</td><td><b>~' + dist(s.latestRssi).toFixed(1) + ' m</b></td>' +
    '<td>' + esc([...s.ch].join(',') || '-') + '</td><td>' + tm(s.first) + '</td><td>' + tm(s.last) + '</td></tr>').join('') || '<tr><td colspan="10" class="muted">Listening on 2.4 GHz...</td></tr>';

  const live = srcs.filter(s => s.peak >= cfg().thr).map(s =>
    '<div class="alert"><b>HIGH</b> flood from <code>' + esc(s.mac) + '</code>: ' + s.peak + ' frames in 5 s (~' + dist(s.latestRssi).toFixed(1) + ' m) at ' + fmt(s.peakAt) + '</div>');
  const dev = S.devAlerts.map(a => '<div class="alert">Hardware alert: <code>' + esc(a.mac) + '</code> at ' + fmt(a.t) + '</div>');
  $('alerts').innerHTML = [...live, ...dev].join('') || 'No alerts.';

  const h = S.hw;
  $('hwOut').innerHTML = h ? '<table>' +
    '<tr><td>Active Link Mode</td><td><b>AP / OTA Active</b> (USB-OTG Auto-Disabled)</td></tr>' +
    '<tr><td>Chip Model &amp; Revision</td><td><b>' + esc(h.chip) + '</b> (Rev ' + esc(h.rev) + ', ' + esc(h.cores) + ' Cores @ ' + esc(h.cpu_mhz) + ' MHz)</td></tr>' +
    '<tr><td>Radio Band &amp; Rx Counter</td><td>' + esc(h.band) + ' (Ch ' + esc(h.channel) + ') &middot; <b>' + esc(h.mgmt_seen) + '</b> packets sniffed</td></tr>' +
    '<tr><td>Flash Memory</td><td>' + esc(h.flash_mb) + ' MB (' + esc(h.flash_mhz) + ' MHz)</td></tr>' +
    '<tr><td>PSRAM</td><td>' + (h.psram_mb ? esc(h.psram_mb) + ' MB (' + esc(h.free_psram_kb) + ' KB free)' : 'None') + '</td></tr>' +
    '<tr><td>Internal SRAM Free</td><td>' + esc(h.free_heap_kb) + ' KB / ' + esc(h.heap_kb) + ' KB</td></tr>' +
    '<tr><td>Firmware &amp; SDK</td><td>' + esc(h.fw) + ' &middot; IDF ' + esc(h.sdk) + '</td></tr>' +
    '<tr><td>SoftAP MAC / STA MAC</td><td><code>' + esc(h.ap_mac) + '</code> / <code>' + esc(h.mac) + '</code></td></tr>' +
    '<tr><td>Active Wi-Fi AP</td><td><b>' + esc(h.ssid) + '</b> (' + (h.open ? 'Open / No Password' : 'WPA2') + ') &middot; <code>http://192.168.4.1/</code></td></tr>' +
    '<tr><td>Connected Clients</td><td>' + esc(h.clients) + ' station(s)</td></tr>' +
    '<tr><td>Device Uptime</td><td>' + esc(h.uptime_s) + ' s</td></tr>' +
  '</table>' : 'Reading chip registers...';
}

function snapshot() {
  const out = {};
  analyze().forEach(s => {
    const mins = Math.max(0.5, (s.last - s.first) / 60000);
    out[s.mac] = { count: s.count, ratePerMin: +(s.count / mins).toFixed(2), medianRssi: +s.med.toFixed(1), peak: s.peak };
  });
  return { version: 1, savedAt: new Date().toISOString(), sources: out };
}

$('btnSaveBase').onclick = () => {
  const snap = snapshot();
  if (!Object.keys(snap.sources).length) { alert('No data yet.'); return; }
  S.baseline = snap;
  $('baseInfo').textContent = 'Baseline saved ' + fmt(Date.now()) + ' with ' + Object.keys(snap.sources).length + ' sources.';
};
$('btnExportBase').onclick = () => download('baseline_' + Date.now() + '.json', JSON.stringify(S.baseline || snapshot(), null, 2), 'application/json');
$('importBase').onchange = async e => {
  const f = e.target.files[0]; if (!f) return;
  try {
    const obj = JSON.parse(await f.text());
    if (!obj.sources) throw new Error('missing sources');
    S.baseline = obj;
    $('baseInfo').textContent = 'Loaded "' + f.name + '" saved ' + obj.savedAt + ' with ' + Object.keys(obj.sources).length + ' sources.';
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
      else if (best.score >= 80) finding = 'Different MAC, similar radio behavior (spoofing or another device)';
      else if (best.score >= 50) finding = 'Partial similarity, inconclusive';
    }
    return '<tr><td><code>' + esc(m) + '</code></td><td>' + c.count + '</td><td>' + c.ratePerMin + '/min</td><td>' + c.medianRssi + ' dBm</td>' +
      '<td>' + (best ? '<code>' + esc(best.bm) + '</code>' : '-') + '</td><td>' + (best ? best.score + '%' : '-') + '</td><td>' + esc(finding) + '</td></tr>';
  }).join('');
  out.innerHTML = '<p class="muted">Baseline saved ' + esc(S.baseline.savedAt) + '.</p><div class="wrap"><table><thead><tr><th>Current MAC</th><th>Frames</th><th>Rate</th><th>Median RSSI</th><th>Best baseline match</th><th>Similarity</th><th>Finding</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
  S.lastCmp = { at: new Date(), html: out.innerHTML };
};

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a'); a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 3000);
}

function buildReport() {
  const srcs = analyze(), h = S.hw, c = cfg();
  const f = id => esc($(id).value || 'not set');
  const hw = h ? [['Chip', h.chip + ' (Rev ' + h.rev + ', ' + h.cores + ' cores @ ' + h.cpu_mhz + ' MHz)'], ['Flash / PSRAM', h.flash_mb + ' MB / ' + h.psram_mb + ' MB'],
    ['Firmware / SDK', h.fw + ' / ' + h.sdk], ['SoftAP MAC', h.ap_mac], ['Channel', h.channel]].map(([k, v]) => '<tr><th>' + k + '</th><td>' + esc(v ?? '-') + '</td></tr>').join('')
    : '<tr><td colspan="2">No hardware data.</td></tr>';
  const srcRows = srcs.map(s => '<tr><td>' + s.threat + '</td><td>' + esc(s.mac) + '</td><td>' + s.count + '</td><td>' + s.peak +
    '</td><td>' + s.med.toFixed(0) + ' dBm</td><td>~' + dist(s.med).toFixed(1) + ' m</td><td>' + fmt(s.first) + '</td><td>' + fmt(s.last) + '</td></tr>').join('') || '<tr><td colspan="8">No sources.</td></tr>';
  const alerts = srcs.filter(s => s.peak >= c.thr).map(s => '<li>' + fmt(s.peakAt) + ': flood from ' + esc(s.mac) + ', ' + s.peak + ' frames in 5 s (~' + dist(s.latestRssi).toFixed(1) + ' m)</li>').join('') || '<li>No flood alerts.</li>';
  const deauth = S.events.filter(e => e.type === 'deauth').length;
  const evLog = S.events.slice(-200).map(e => '<tr><td>' + fmt(e.t) + '</td><td>' + esc(e.type) + '</td><td>' + esc(e.mac) +
    '</td><td>' + esc(e.bssid) + '</td><td>' + esc(e.ch) + '</td><td>' + e.rssi + '</td><td>~' + dist(e.rssi).toFixed(1) + '</td></tr>').join('') || '<tr><td colspan="7">No events.</td></tr>';
  return '<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Deauth Report</title><style>body{font-family:Segoe UI,Arial,sans-serif;margin:28px;font-size:13px}h1{color:#9a3412}h2{border-bottom:2px solid #ea580c;margin-top:20px}table{width:100%;border-collapse:collapse}th,td{border:1px solid #ccc;padding:5px;text-align:left}th{background:#fff7ed;width:180px}</style></head><body>' +
    '<h1>Wireless Deauthentication Incident Report</h1><div>Generated ' + fmt(Date.now()) + '</div>' +
    '<h2>Case details</h2><table><tr><th>Case ID</th><td>' + f('caseId') + '</td></tr><tr><th>Analyst</th><td>' + f('analyst') + '</td></tr><tr><th>Location</th><td>' + f('location') + '</td></tr><tr><th>Antenna</th><td>' + f('antenna') + '</td></tr></table>' +
    '<h2>Sensor hardware</h2><table>' + hw + '</table>' +
    '<h2>Summary</h2><table><tr><th>Total frames</th><td>' + S.events.length + '</td></tr><tr><th>Deauth / Disassoc</th><td>' + deauth + ' / ' + (S.events.length - deauth) + '</td></tr><tr><th>Distinct sources</th><td>' + srcs.length + '</td></tr></table>' +
    '<h2>Alerts</h2><ul>' + alerts + '</ul>' +
    '<h2>Sources</h2><table><thead><tr><th>Threat</th><th>Source MAC</th><th>Frames</th><th>Peak /5s</th><th>Median RSSI</th><th>Est. distance</th><th>First seen</th><th>Last seen</th></tr></thead><tbody>' + srcRows + '</tbody></table>' +
    '<h2>Event log (last 200)</h2><table><thead><tr><th>Time</th><th>Type</th><th>Source MAC</th><th>BSSID</th><th>Ch</th><th>RSSI</th><th>Est. m</th></tr></thead><tbody>' + evLog + '</tbody></table>' +
    '<h2>Notes</h2><p>' + f('notes') + '</p></body></html>';
}

$('btnOpenRep').onclick = () => window.open(URL.createObjectURL(new Blob([buildReport()], { type: 'text/html' })), '_blank');
$('btnDlRep').onclick = () => download('deauth_report_' + Date.now() + '.html', buildReport(), 'text/html');
$('btnDlCsv').onclick = () => {
  const rows = [['epoch','type','mac','bssid','channel','rssi','est_distance_m']];
  S.events.forEach(e => rows.push([Math.floor(e.t/1000), e.type, e.mac, e.bssid, e.ch, e.rssi, dist(e.rssi).toFixed(2)]));
  download('events_' + Date.now() + '.csv', rows.map(r => r.join(',')).join(NL), 'text/csv');
};
const clearSession = () => { S.events = []; S.devAlerts = []; S.raw = []; renderAll(); };
$('btnClear').onclick = clearSession;
$('btnClearTop').onclick = clearSession;
</script>
</body>
</html>
)HTML";

static void macStr(const uint8_t *m, char *o) {
  snprintf(o, 18, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
}

void IRAM_ATTR snifferCb(void *buf, wifi_promiscuous_pkt_type_t type) {
  totalMgmtSeen++;
  if (type != WIFI_PKT_MGMT) return;
  const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
  if (pkt->rx_ctrl.sig_len < 24) return;
  const uint8_t *p = pkt->payload;
  if (p[0] != 0xC0 && p[0] != 0xA0) return;

  Frame f;
  f.type = (p[0] == 0xC0) ? 0 : 1;
  memcpy(f.mac, &p[10], 6);
  memcpy(f.bssid, &p[16], 6);
  f.rssi = (int8_t)pkt->rx_ctrl.rssi;
  f.channel = pkt->rx_ctrl.channel;
  if (xQueueSendFromISR(frameQueue, &f, NULL) != pdTRUE) {
    droppedFrames++;
  }
}

static void ringPush(uint8_t type, const uint8_t *mac, const uint8_t *bssid, uint8_t ch, int8_t rssi) {
  Ev e;
  e.seq = ++seqCounter;
  e.ms = millis();
  e.type = type;
  memcpy(e.mac, mac, 6);
  memcpy(e.bssid, bssid, 6);
  e.ch = ch;
  e.rssi = rssi;
  ring[ringHead] = e;
  ringHead = (ringHead + 1) % RING_SIZE;
  if (ringCount < RING_SIZE) ringCount++;
}

static Source *findSource(const uint8_t *mac) {
  Source *freeSlot = nullptr;
  for (auto &s : sources) {
    if (s.used && memcmp(s.mac, mac, 6) == 0) return &s;
    if (!s.used && !freeSlot) freeSlot = &s;
  }
  if (!freeSlot) return nullptr;
  memset(freeSlot, 0, sizeof(Source));
  freeSlot->used = true;
  memcpy(freeSlot->mac, mac, 6);
  freeSlot->winStart = millis();
  return freeSlot;
}

static String hwJson() {
  esp_chip_info_t info;
  esp_chip_info(&info);
  bool isOpen = (apPass.length() == 0);

  String s = "{\"chip\":\"";
  s += ESP.getChipModel();
  s += "\",\"rev\":";
  s += String((unsigned)ESP.getChipRevision());
  s += ",\"cores\":";
  s += String((unsigned)info.cores);
  s += ",\"cpu_mhz\":";
  s += String((unsigned)ESP.getCpuFreqMHz());
  s += ",\"band\":\"2.4 GHz only\",\"flash_mb\":";
  s += String((unsigned)(ESP.getFlashChipSize() / 1048576));
  s += ",\"flash_mhz\":";
  s += String((unsigned)(ESP.getFlashChipSpeed() / 1000000));
  s += ",\"psram_mb\":";
  s += String((unsigned)(ESP.getPsramSize() / 1048576));
  s += ",\"free_psram_kb\":";
  s += String((unsigned)(ESP.getFreePsram() / 1024));
  s += ",\"heap_kb\":";
  s += String((unsigned)(ESP.getHeapSize() / 1024));
  s += ",\"free_heap_kb\":";
  s += String((unsigned)(ESP.getFreeHeap() / 1024));
  s += ",\"sdk\":\"";
  s += ESP.getSdkVersion();
  s += "\",\"fw\":\"" FW_VERSION "\",\"mac\":\"";
  s += WiFi.macAddress();
  s += "\",\"ap_mac\":\"";
  s += WiFi.softAPmacAddress();
  s += "\",\"ap_on\":";
  s += apEnabled ? "true" : "false";
  s += ",\"otg_on\":";
  s += (!apEnabled) ? "true" : "false";
  s += ",\"open\":";
  s += isOpen ? "true" : "false";
  s += ",\"ssid\":\"" + apSsid + "\"";
  s += ",\"ip\":\"192.168.4.1\",\"channel\":";
  s += String((unsigned)currentChannel);
  s += ",\"clients\":";
  s += String((unsigned)WiFi.softAPgetStationNum());
  s += ",\"mgmt_seen\":";
  s += String((unsigned long)totalMgmtSeen);
  s += ",\"uptime_s\":";
  s += String((unsigned long)(millis() / 1000));
  s += ",\"hop\":";
  s += hopEnabled ? "true" : "false";
  s += "}";
  return s;
}

static void sendHello() {
  if (apEnabled) return; // Mutual exclusion: OTG serial output is muted while AP/OTA mode is enabled
  Serial.printf("{\"hw\":%s}\n", hwJson().c_str());
}

static void setChannel(uint8_t ch) {
  if (ch < 1 || ch > 13) return;
  currentChannel = ch;
  esp_wifi_set_channel(currentChannel, WIFI_SECOND_CHAN_NONE);
}

static void applyRadioMode() {
  esp_wifi_set_promiscuous(false);
  dnsServer.stop();
  server.stop();

  if (apEnabled) {
    // AP + OTA Mode ON -> USB-OTG streaming automatically muted
    hopEnabled = false;
    WiFi.mode(WIFI_AP_STA);
    delay(50);
    WiFi.softAPConfig(IPAddress(192, 168, 4, 1), IPAddress(192, 168, 4, 1), IPAddress(255, 255, 255, 0));
    if (apPass.length() >= 8) {
      WiFi.softAP(apSsid.c_str(), apPass.c_str(), currentChannel, 0, 4);
    } else {
      WiFi.softAP(apSsid.c_str(), nullptr, currentChannel, 0, 4);
    }
    WiFi.setSleep(false);
    dnsServer.start(53, "*", IPAddress(192, 168, 4, 1));
    server.begin();
  } else {
    // Silent USB-OTG Mode ON -> Wi-Fi AP & OTA completely shut down (immune to deauth attacks)
    WiFi.softAPdisconnect(true);
    WiFi.mode(WIFI_STA);
    WiFi.disconnect(true);
  }

  delay(80);
  wifi_promiscuous_filter_t filt = { .filter_mask = WIFI_PROMIS_FILTER_MASK_ALL };
  esp_wifi_set_promiscuous_filter(&filt);
  esp_wifi_set_promiscuous_rx_cb(&snifferCb);
  esp_wifi_set_promiscuous(true);
  setChannel(currentChannel);
}

static void saveSettings() {
  prefs.begin("deauth", false);
  prefs.putString("ssid", apSsid);
  prefs.putString("pass", apPass);
  prefs.putBool("ap", apEnabled);
  prefs.putUChar("ch", currentChannel);
  prefs.putBool("hop", hopEnabled);
  prefs.end();
}

static void loadSettings() {
  prefs.begin("deauth", true);
  apSsid = prefs.getString("ssid", DEFAULT_SSID);
  apPass = prefs.getString("pass", DEFAULT_PASS);
  apEnabled = prefs.getBool("ap", true);
  currentChannel = prefs.getUChar("ch", DEFAULT_CH);
  hopEnabled = prefs.getBool("hop", false);
  prefs.end();
  if (apSsid.length() == 0) apSsid = DEFAULT_SSID;
  if (currentChannel < 1 || currentChannel > 13) currentChannel = DEFAULT_CH;
  if (apEnabled) hopEnabled = false;
}

static void handleCommand(const char *cmd) {
  if (strcmp(cmd, "OTG:1") == 0 || strcmp(cmd, "AP:0") == 0) {
    // Enabling OTG automatically disables AP/OTA mode
    apEnabled = false;
    saveSettings();
    applyRadioMode();
    sendHello();
  } else if (strcmp(cmd, "AP:1") == 0 || strcmp(cmd, "OTG:0") == 0) {
    // Enabling AP/OTA automatically disables OTG mode
    apEnabled = true;
    hopEnabled = false;
    saveSettings();
    applyRadioMode();
  } else if (strcmp(cmd, "HELLO") == 0) {
    if (apEnabled) {
      apEnabled = false;
      saveSettings();
      applyRadioMode();
    }
    sendHello();
  } else if (strncmp(cmd, "CH:", 3) == 0) {
    int c = atoi(cmd + 3);
    if (c == 0 && !apEnabled) {
      hopEnabled = true;
    } else if (c >= 1 && c <= 13) {
      hopEnabled = false;
      setChannel((uint8_t)c);
    }
    saveSettings();
    if (apEnabled) applyRadioMode();
    sendHello();
  }
}

static void pollSerialCommands() {
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\n' || c == '\r') {
      if (cmdIdx > 0) {
        cmdBuf[cmdIdx] = '\0';
        handleCommand(cmdBuf);
        cmdIdx = 0;
      }
    } else if (cmdIdx < sizeof(cmdBuf) - 1) {
      cmdBuf[cmdIdx++] = c;
    }
  }
}

static void pollBootButton() {
  static uint32_t pressStart = 0;
  static bool toggled = false;
  if (digitalRead(BOOT_BTN_PIN) == LOW) {
    if (pressStart == 0) pressStart = millis();
    else if (!toggled && (millis() - pressStart >= 2000)) {
      toggled = true;
      apEnabled = !apEnabled;
      saveSettings();
      applyRadioMode();
      if (!apEnabled) sendHello();
    }
  } else {
    pressStart = 0;
    toggled = false;
  }
}

static void processFrame(const Frame &f) {
  uint32_t now = millis();
  char m[18], b[18];
  macStr(f.mac, m);
  macStr(f.bssid, b);

  // Only emit over USB-OTG when AP/OTA is disabled (strict mutual exclusion)
  if (!apEnabled) {
    Serial.printf("{\"type\":\"%s\",\"mac\":\"%s\",\"bssid\":\"%s\",\"ch\":%u,\"rssi\":%d}\n",
                  f.type == 0 ? "deauth" : "disassoc", m, b, (unsigned)f.channel, (int)f.rssi);
  }
  ringPush(f.type, f.mac, f.bssid, f.channel, f.rssi);

  Source *s = findSource(f.mac);
  if (s) {
    if (now - s->winStart >= WINDOW_MS) {
      if (s->winCount < THRESHOLD) s->alerted = false;
      s->winStart = now;
      s->winCount = 0;
    }
    s->winCount++;
    if (s->winCount >= THRESHOLD && !s->alerted) {
      s->alerted = true;
      if (!apEnabled) {
        Serial.printf("{\"type\":\"alert\",\"mac\":\"%s\",\"ch\":%u}\n", m, (unsigned)f.channel);
      }
      ringPush(2, f.mac, f.bssid, f.channel, f.rssi);
    }
  }
}

static void setupWebServer() {
  server.on("/", HTTP_GET, []() {
    server.send_P(200, "text/html", AP_DASHBOARD);
  });

  server.onNotFound([]() {
    server.sendHeader("Location", "http://192.168.4.1/", true);
    server.send(302, "text/plain", "");
  });

  server.on("/api/hw", HTTP_GET, []() {
    server.send(200, "application/json", hwJson());
  });

  server.on("/api/events", HTTP_GET, []() {
    uint32_t after = server.hasArg("after") ? strtoul(server.arg("after").c_str(), nullptr, 10) : 0;
    String s = "{\"events\":[";
    bool first = true;
    for (uint32_t i = 0; i < ringCount; i++) {
      const Ev &e = ring[(ringHead + RING_SIZE - ringCount + i) % RING_SIZE];
      if (e.seq <= after) continue;
      char m[18], b[18], line[180];
      macStr(e.mac, m);
      macStr(e.bssid, b);
      snprintf(line, sizeof(line),
        "{\"seq\":%lu,\"type\":%u,\"mac\":\"%s\",\"bssid\":\"%s\",\"ch\":%u,\"rssi\":%d}",
        (unsigned long)e.seq, (unsigned)e.type, m, b, (unsigned)e.ch, (int)e.rssi);
      if (!first) s += ",";
      first = false;
      s += line;
    }
    s += "]}";
    server.send(200, "application/json", s);
  });

  server.on("/api/cfg", HTTP_POST, []() {
    bool rebootRadio = false;
    if (server.hasArg("ap")) {
      apEnabled = (server.arg("ap").toInt() != 0);
      rebootRadio = true;
    }
    if (server.hasArg("ssid") && server.arg("ssid").length() > 0) {
      apSsid = server.arg("ssid");
      rebootRadio = true;
    }
    if (server.hasArg("pass")) {
      String p = server.arg("pass");
      if (p.length() == 0 || (p.length() >= 8 && p.length() <= 63)) {
        apPass = p;
        rebootRadio = true;
      }
    }
    if (server.hasArg("ch")) {
      uint8_t c = (uint8_t)server.arg("ch").toInt();
      if (c >= 1 && c <= 13 && c != currentChannel) {
        currentChannel = c;
        rebootRadio = true;
      }
    }
    saveSettings();
    server.send(200, "text/plain", "ok");
    if (rebootRadio) {
      delay(250);
      applyRadioMode();
      if (!apEnabled) sendHello();
    }
  });

  server.on("/update", HTTP_POST, []() {
    server.sendHeader("Connection", "close");
    server.send(200, "text/plain", Update.hasError() ? "OTA FAILED" : "OTA SUCCESS! Rebooting...");
    delay(500);
    ESP.restart();
  }, []() {
    HTTPUpload &upload = server.upload();
    if (upload.status == UPLOAD_FILE_START) {
      esp_wifi_set_promiscuous(false);
      Update.begin(UPDATE_SIZE_UNKNOWN);
    } else if (upload.status == UPLOAD_FILE_WRITE) {
      Update.write(upload.buf, upload.currentSize);
    } else if (upload.status == UPLOAD_FILE_END) {
      Update.end(true);
    }
  });
}

void setup() {
  pinMode(BOOT_BTN_PIN, INPUT_PULLUP);
  Serial.begin(115200);
  uint32_t t0 = millis();
  while (!Serial && (millis() - t0 < 500)) delay(10);

  frameQueue = xQueueCreate(QUEUE_LEN, sizeof(Frame));
  loadSettings();
  setupWebServer();
  applyRadioMode();
  if (!apEnabled) sendHello();
}

void loop() {
  static uint32_t lastHello = 0;
  static uint32_t lastHop = 0;
  uint32_t now = millis();

  pollBootButton();

  if (apEnabled) {
    dnsServer.processNextRequest();
    server.handleClient();
  } else if (hopEnabled && (now - lastHop >= HOP_INTERVAL)) {
    lastHop = now;
    uint8_t nextCh = (currentChannel % 13) + 1;
    setChannel(nextCh);
  }

  pollSerialCommands();

  if (!apEnabled && (now - lastHello >= HELLO_EVERY)) {
    lastHello = now;
    sendHello();
  }

  Frame f;
  int n = 0;
  while (n < 64 && xQueueReceive(frameQueue, &f, 0) == pdTRUE) {
    processFrame(f);
    n++;
  }

  if (droppedFrames) {
    uint32_t d = droppedFrames;
    droppedFrames = 0;
    if (!apEnabled) {
      Serial.printf("{\"dropped\":%lu}\n", (unsigned long)d);
    }
  }

  delay(1);
}

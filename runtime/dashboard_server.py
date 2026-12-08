#!/usr/bin/env python3
"""
dashboard_server.py - IDS Monitor Dashboard (v2)
"""
import http.server, json, os
from pathlib import Path

BASE_DIR   = Path("/mnt/c/Suricata")
DASH_DIR   = BASE_DIR / "dashboard"
DATA_FILE  = DASH_DIR / "data.json"
PORT       = 8888

DASH_DIR.mkdir(parents=True, exist_ok=True)

if not DATA_FILE.exists():
    DATA_FILE.write_text(json.dumps({
        "last_update": "Waiting...",
        "loop_number": 0,
        "pcap_file": "none",
        "suricata": {"total_flows": 0, "total_alerts": 0, "total_dns": 0},
        "ai": {"benign": 0, "attack": 0, "breakdown": []},
        "history_file": str(BASE_DIR / "alerts/history.json")
    }, indent=2))

HTML = r"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IDS Monitor</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;500;600;700&display=swap');

:root {
  --bg:      #060a10;
  --surface: #0f1822;
  --border:  #2a4566;
  --accent:  #00d4ff;
  --danger:  #ff3366;
  --safe:    #00ff88;
  --warn:    #ffaa00;
  --purple:  #aa66ff;
  --text:    #e4eef8;
  --dim:     #8aa3bb;
  --glow:    0 0 20px rgba(0,212,255,0.3);
}

*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:'Rajdhani',sans-serif;font-weight:500;min-height:100vh;overflow-x:hidden}
body::before{content:'';position:fixed;inset:0;background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,212,255,0.012) 2px,rgba(0,212,255,0.012) 4px);pointer-events:none;z-index:9999}

header{display:flex;align-items:center;justify-content:space-between;padding:14px 28px;border-bottom:1px solid var(--border);background:linear-gradient(90deg,#060a10 0%,#0a1828 50%,#060a10 100%);position:sticky;top:0;z-index:100}
.logo{font-family:'Share Tech Mono',monospace;font-size:1.25rem;color:var(--accent);text-shadow:var(--glow);letter-spacing:.15em}
.logo span{color:var(--danger)}
.status-bar{display:flex;gap:20px;align-items:center;font-family:'Share Tech Mono',monospace;font-size:.8rem;color:var(--text)}
.status-dot{width:8px;height:8px;border-radius:50%;background:var(--safe);box-shadow:0 0 8px var(--safe);animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.3}}
.loop-badge{background:rgba(0,212,255,.12);border:1px solid var(--accent);color:var(--accent);padding:3px 10px;border-radius:4px;font-family:'Share Tech Mono',monospace;font-size:.8rem;font-weight:700}

main{padding:20px 28px;max-width:1500px;margin:0 auto}

/* KPI */
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px;margin-bottom:20px}
.kpi-card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:18px 20px;position:relative;overflow:hidden;transition:border-color .3s}
.kpi-card::before{content:'';position:absolute;top:0;left:0;right:0;height:3px}
.kpi-card.blue::before{background:var(--accent);box-shadow:var(--glow)}
.kpi-card.red::before{background:var(--danger);box-shadow:0 0 20px rgba(255,51,102,.4)}
.kpi-card.green::before{background:var(--safe)}
.kpi-card.warn::before{background:var(--warn)}
.kpi-card.purple::before{background:var(--purple)}
.kpi-card:hover{border-color:var(--accent)}
.kpi-label{font-size:.78rem;font-weight:700;text-transform:uppercase;letter-spacing:.1em;color:var(--text);margin-bottom:6px}
.kpi-value{font-family:'Share Tech Mono',monospace;font-size:2.1rem;font-weight:700;line-height:1;transition:all .5s}
.kpi-value.blue{color:var(--accent);text-shadow:var(--glow)}
.kpi-value.red{color:var(--danger);text-shadow:0 0 15px rgba(255,51,102,.5)}
.kpi-value.green{color:var(--safe)}
.kpi-value.warn{color:var(--warn)}
.kpi-value.purple{color:var(--purple)}
.kpi-sub{font-size:.78rem;font-weight:500;color:var(--dim);margin-top:5px}

/* Grid layouts */
.grid-3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px;margin-bottom:16px}
.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:16px}
.grid-full{margin-bottom:16px}
@media(max-width:1100px){.grid-3{grid-template-columns:1fr 1fr}}
@media(max-width:700px){.grid-3,.grid-2{grid-template-columns:1fr}}

/* Panel */
.panel{background:var(--surface);border:1px solid var(--border);border-radius:8px;overflow:hidden}
.panel-header{padding:12px 18px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;background:rgba(0,212,255,.05)}
.panel-title{font-size:.82rem;font-weight:700;text-transform:uppercase;letter-spacing:.1em;color:var(--accent);font-family:'Share Tech Mono',monospace}
.panel-header span:last-child{font-size:.74rem;color:var(--dim);font-weight:500}
.panel-body{padding:18px}

/* Bar chart */
.bar-chart{display:flex;flex-direction:column;gap:10px}
.bar-row{display:flex;align-items:center;gap:10px}
.bar-label{width:145px;font-size:.82rem;font-weight:600;color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-family:'Share Tech Mono',monospace}
.bar-track{flex:1;height:18px;background:rgba(255,255,255,.06);border-radius:3px;overflow:hidden}
.bar-fill{height:100%;border-radius:3px;transition:width .8s cubic-bezier(.4,0,.2,1)}
.bar-fill.attack{background:linear-gradient(90deg,#ff3366,#cc1144)}
.bar-fill.benign{background:linear-gradient(90deg,#00ff88,#00cc66)}
.bar-fill.suricata{background:linear-gradient(90deg,#ffaa00,#ff6600)}
.bar-fill.info{background:linear-gradient(90deg,#00d4ff,#0088cc)}
.bar-fill.purple{background:linear-gradient(90deg,#aa66ff,#7733cc)}
.bar-count{width:45px;text-align:right;font-family:'Share Tech Mono',monospace;font-size:.84rem;font-weight:700;color:var(--text)}

/* Donut */
.donut-wrapper{display:flex;align-items:center;gap:20px}
.donut-legend{flex:1;display:flex;flex-direction:column;gap:8px}
.legend-item{display:flex;align-items:center;gap:8px}
.legend-dot{width:9px;height:9px;border-radius:50%;flex-shrink:0}
.legend-label{font-size:.88rem;font-weight:600;color:var(--text)}
.legend-pct{margin-left:auto;font-family:'Share Tech Mono',monospace;font-size:.88rem;font-weight:700;color:var(--text)}

/* Timeline */
.timeline-chart{width:100%;height:80px;position:relative}
.timeline-svg{width:100%;height:100%}

/* Table */
.data-table{width:100%;border-collapse:collapse;font-family:'Share Tech Mono',monospace;font-size:.8rem}
.data-table th{text-align:left;padding:9px 12px;color:var(--text);font-weight:700;text-transform:uppercase;letter-spacing:.06em;border-bottom:1px solid var(--border)}
.data-table td{padding:8px 12px;border-bottom:1px solid rgba(42,69,102,.6);color:var(--text);font-weight:500}
.data-table tr:hover td{background:rgba(0,212,255,.06)}
.badge{display:inline-block;padding:2px 7px;border-radius:3px;font-size:.74rem;font-weight:700;text-transform:uppercase}
.badge-attack{background:rgba(255,51,102,.2);color:#ff6688;border:1px solid rgba(255,51,102,.4)}
.badge-benign{background:rgba(0,255,136,.15);color:#33ff99;border:1px solid rgba(0,255,136,.4)}
.badge-unknown{background:rgba(255,170,0,.18);color:#ffbb33;border:1px solid rgba(255,170,0,.4)}
.badge-suricata{background:rgba(255,170,0,.2);color:#ffbb33;border:1px solid rgba(255,170,0,.4)}
.badge-info{background:rgba(0,212,255,.15);color:#33ddff;border:1px solid rgba(0,212,255,.4)}

/* Scroll */
.scroll-body{max-height:320px;overflow-y:auto}
.scroll-body::-webkit-scrollbar{width:4px}
.scroll-body::-webkit-scrollbar-track{background:transparent}
.scroll-body::-webkit-scrollbar-thumb{background:var(--border);border-radius:2px}

/* PCAP badge */
.pcap-name{font-family:'Share Tech Mono',monospace;font-size:.78rem;font-weight:600;color:var(--text);padding:3px 9px;background:rgba(0,0,0,.35);border:1px solid var(--border);border-radius:4px}

/* Update flash */
@keyframes flicker{0%{opacity:1}25%{opacity:.6}50%{opacity:1}75%{opacity:.8}100%{opacity:1}}
.updated{animation:flicker .4s ease}

footer{text-align:center;padding:18px;color:var(--dim);font-size:.78rem;font-weight:500;font-family:'Share Tech Mono',monospace;border-top:1px solid var(--border)}

/* Category colors */
.cat-dos{color:#ff8855}
.cat-ddos{color:#ff5580}
.cat-scan{color:#33ddff}
.cat-brute{color:#ffc233}
.cat-web{color:#c299ff}
.cat-bot{color:#ff88c2}
.cat-benign{color:#33ff99}
.cat-unknown{color:#8aa3bb}
</style>
</head>
<body>

<header>
  <div class="logo">IDS<span>/</span>MONITOR <span style="font-size:.8rem;color:var(--dim)">v2</span></div>
  <div class="status-bar">
    <div class="status-dot" id="status-dot"></div>
    <span id="last-update-time">Connecting...</span>
    <div class="loop-badge" id="loop-badge">LOOP #0</div>
    <span class="pcap-name" id="pcap-name">none</span>
  </div>
</header>

<main>

<!-- KPI Row -->
<div class="kpi-grid">
  <div class="kpi-card blue">
    <div class="kpi-label">Total Flows</div>
    <div class="kpi-value blue" id="kpi-flows">0</div>
    <div class="kpi-sub">Suricata logged</div>
  </div>
  <div class="kpi-card red">
    <div class="kpi-label">Suricata Alerts</div>
    <div class="kpi-value red" id="kpi-alerts">0</div>
    <div class="kpi-sub">Rule matches</div>
  </div>
  <div class="kpi-card red">
    <div class="kpi-label">AI Attacks</div>
    <div class="kpi-value red" id="kpi-ai-attack">0</div>
    <div class="kpi-sub">2-stage classifier</div>
  </div>
  <div class="kpi-card green">
    <div class="kpi-label">AI Benign</div>
    <div class="kpi-value green" id="kpi-ai-benign">0</div>
    <div class="kpi-sub">Normal traffic</div>
  </div>
  <div class="kpi-card warn">
    <div class="kpi-label">Attack Rate</div>
    <div class="kpi-value warn" id="kpi-rate">0%</div>
    <div class="kpi-sub">of total flows</div>
  </div>
  <div class="kpi-card purple">
    <div class="kpi-label">Attack Types</div>
    <div class="kpi-value purple" id="kpi-types">0</div>
    <div class="kpi-sub">distinct labels</div>
  </div>
</div>

<!-- Row 1: AI breakdown + Donut + Timeline -->
<div class="grid-3">

  <!-- AI Attack Breakdown -->
  <div class="panel">
    <div class="panel-header">
      <span class="panel-title">⚡ AI Attack Types</span>
      <span style="font-size:.68rem;color:var(--dim)">stage 2 labels</span>
    </div>
    <div class="panel-body">
      <div class="bar-chart" id="ai-breakdown-chart">
        <div style="color:var(--dim);font-size:.78rem;font-family:'Share Tech Mono',monospace">Waiting...</div>
      </div>
    </div>
  </div>

  <!-- Donut -->
  <div class="panel">
    <div class="panel-header">
      <span class="panel-title">◉ Traffic Split</span>
      <span style="font-size:.68rem;color:var(--dim)">AI classification</span>
    </div>
    <div class="panel-body">
      <div class="donut-wrapper">
        <svg width="130" height="130" viewBox="0 0 130 130">
          <circle cx="65" cy="65" r="50" fill="none" stroke="#1a2d45" stroke-width="16"/>
          <circle cx="65" cy="65" r="50" fill="none" stroke="#ff3366" stroke-width="16"
            id="donut-attack" stroke-dasharray="314.2 314.2" stroke-dashoffset="0"
            transform="rotate(-90 65 65)" style="transition:stroke-dashoffset .8s ease"/>
          <circle cx="65" cy="65" r="50" fill="none" stroke="#00ff88" stroke-width="16"
            id="donut-benign" stroke-dasharray="0 314.2" stroke-dashoffset="0"
            transform="rotate(-90 65 65)" style="transition:all .8s ease"/>
          <text x="65" y="60" text-anchor="middle" font-family="Share Tech Mono" font-size="19" font-weight="700" fill="#33ddff" id="donut-pct">0%</text>
          <text x="65" y="76" text-anchor="middle" font-family="Rajdhani" font-size="9.5" font-weight="700" fill="#8aa3bb">ATTACK</text>
        </svg>
        <div class="donut-legend">
          <div class="legend-item">
            <div class="legend-dot" style="background:var(--danger)"></div>
            <span class="legend-label">Attack</span>
            <span class="legend-pct" id="leg-attack">0%</span>
          </div>
          <div class="legend-item">
            <div class="legend-dot" style="background:var(--safe)"></div>
            <span class="legend-label">Benign</span>
            <span class="legend-pct" id="leg-benign">100%</span>
          </div>
          <div style="margin-top:12px;border-top:1px solid var(--border);padding-top:10px">
            <div style="font-size:.72rem;font-weight:700;color:var(--dim);margin-bottom:6px;font-family:'Share Tech Mono',monospace">SURICATA</div>
          </div>
          <div class="legend-item">
            <div class="legend-dot" style="background:var(--warn)"></div>
            <span class="legend-label">Alerts</span>
            <span class="legend-pct" id="leg-suricata">0</span>
          </div>
        </div>
      </div>
    </div>
  </div>

  <!-- Suricata Signature Breakdown -->
  <div class="panel">
    <div class="panel-header">
      <span class="panel-title">🛡 Suricata Rules</span>
      <span style="font-size:.68rem;color:var(--dim)">signature hits</span>
    </div>
    <div class="panel-body">
      <div class="bar-chart" id="suricata-breakdown-chart">
        <div style="color:var(--dim);font-size:.78rem;font-family:'Share Tech Mono',monospace">Waiting...</div>
      </div>
    </div>
  </div>

</div>

<!-- Row 2: Timeline + Category Summary -->
<div class="grid-2">

  <!-- Alert Timeline -->
  <div class="panel">
    <div class="panel-header">
      <span class="panel-title">📈 Alert Timeline</span>
      <span style="font-size:.68rem;color:var(--dim)">attacks per loop</span>
    </div>
    <div class="panel-body" style="padding:12px 18px">
      <canvas id="timeline-canvas" height="90" style="width:100%"></canvas>
      <div id="timeline-labels" style="display:flex;justify-content:space-between;margin-top:4px;font-family:'Share Tech Mono',monospace;font-size:.7rem;font-weight:600;color:var(--dim)"></div>
    </div>
  </div>

  <!-- Attack Category Summary -->
  <div class="panel">
    <div class="panel-header">
      <span class="panel-title">📊 Category Summary</span>
      <span style="font-size:.68rem;color:var(--dim)">cumulative</span>
    </div>
    <div class="panel-body">
      <div id="category-summary" style="display:grid;grid-template-columns:1fr 1fr;gap:8px">
        <div style="color:var(--dim);font-size:.78rem;font-family:'Share Tech Mono',monospace;grid-column:1/-1">Waiting...</div>
      </div>
    </div>
  </div>

</div>

<!-- Row 3: Recent Alerts Table -->
<div class="panel grid-full">
  <div class="panel-header">
    <span class="panel-title">📋 Recent Alerts</span>
    <span style="font-size:.68rem;color:var(--dim)" id="alert-count-label">last entries</span>
  </div>
  <div class="scroll-body">
    <table class="data-table">
      <thead>
        <tr>
          <th>Loop</th>
          <th>Src IP</th>
          <th>Dst IP</th>
          <th>Proto</th>
          <th>AI Label</th>
          <th>Source</th>
        </tr>
      </thead>
      <tbody id="history-tbody">
        <tr><td colspan="6" style="color:var(--dim);text-align:center;padding:20px">Waiting for pipeline data...</td></tr>
      </tbody>
    </table>
  </div>
</div>

</main>

<footer>
  IDS MONITOR v2 &nbsp;|&nbsp; Auto-refresh: 5s &nbsp;|&nbsp;
  Suricata 7.0.3 + CICFlowMeter + 2-Stage RF Classifier
</footer>

<script>
const CIRC = 2 * Math.PI * 50; // 314.2

// ── Helpers ──────────────────────────────────────────────────
function getCatClass(label) {
  const l = label.toUpperCase();
  if (l.includes('DOS') && !l.includes('DDOS')) return 'cat-dos';
  if (l.includes('DDOS') || l.includes('DDoS')) return 'cat-ddos';
  if (l.includes('SCAN') || l.includes('PORTSCAN')) return 'cat-scan';
  if (l.includes('PATATOR') || l.includes('BRUTE') || l.includes('SSH') || l.includes('FTP')) return 'cat-brute';
  if (l.includes('WEB') || l.includes('XSS') || l.includes('SQL') || l.includes('INJECTION')) return 'cat-web';
  if (l.includes('BOT') || l.includes('C2') || l.includes('IRC')) return 'cat-bot';
  if (l.includes('BENIGN')) return 'cat-benign';
  return 'cat-unknown';
}

function getBarClass(label) {
  const l = label.toUpperCase();
  if (l.includes('BENIGN')) return 'benign';
  if (l.includes('SCAN') || l.includes('PORTSCAN')) return 'info';
  if (l.includes('BOT') || l.includes('C2')) return 'purple';
  if (l.includes('WEB') || l.includes('XSS') || l.includes('SQL')) return 'purple';
  return 'attack';
}

function shortenLabel(label) {
  return label
    .replace('Web Attack - ', 'Web/')
    .replace('DoS ', 'DoS/')
    .replace('BRUTEFORCE ', '')
    .replace('WEBATTACK ', 'Web/')
    .replace('PORTSCAN ', 'Scan/')
    .replace('DDOS ', 'DDoS/')
    .replace('DOS ', 'DoS/')
    .replace('BOT ', 'Bot/')
    .replace('SCAN ', 'Scan/')
    .replace('BRUTEFORCE', 'BruteForce');
}

function animateValue(el, newVal) {
  el.classList.add('updated');
  el.textContent = typeof newVal === 'string' ? newVal : newVal.toLocaleString();
  setTimeout(() => el.classList.remove('updated'), 500);
}

// ── Fetch ─────────────────────────────────────────────────────
async function fetchData() {
  try { return await (await fetch('/data.json?' + Date.now())).json(); }
  catch(e) { return null; }
}

async function fetchHistory() {
  try { return await (await fetch('/history.json?' + Date.now())).json(); }
  catch(e) { return []; }
}

async function fetchSuricataAlerts() {
  try { return await (await fetch('/suricata_alerts.json?' + Date.now())).json(); }
  catch(e) { return []; }
}

// ── Donut ─────────────────────────────────────────────────────
function updateDonut(attack, benign, suricataAlerts) {
  const total = attack + benign;
  if (total === 0) return;
  const ap = attack / total;
  const bp = benign / total;
  const attackArc = ap * CIRC;
  const benignArc = bp * CIRC;

  document.getElementById('donut-attack').setAttribute('stroke-dasharray', `${attackArc} ${CIRC}`);
  document.getElementById('donut-benign').setAttribute('stroke-dasharray', `${benignArc} ${CIRC}`);
  document.getElementById('donut-benign').setAttribute('stroke-dashoffset', -attackArc);
  document.getElementById('donut-pct').textContent = Math.round(ap * 100) + '%';
  document.getElementById('leg-attack').textContent = Math.round(ap * 100) + '%';
  document.getElementById('leg-benign').textContent = Math.round(bp * 100) + '%';
  document.getElementById('leg-suricata').textContent = suricataAlerts;
}

// ── AI Breakdown Bar Chart ────────────────────────────────────
function updateAIBreakdown(breakdown) {
  const el = document.getElementById('ai-breakdown-chart');
  if (!breakdown || breakdown.length === 0) {
    el.innerHTML = '<div style="color:var(--dim);font-size:.78rem;font-family:\'Share Tech Mono\',monospace">No attack data yet</div>';
    return;
  }
  const attacks = breakdown.filter(x => !x.label.toUpperCase().includes('BENIGN'));
  if (attacks.length === 0) { el.innerHTML = '<div style="color:var(--safe);font-size:.78rem;font-family:\'Share Tech Mono\',monospace">All traffic benign</div>'; return; }
  const max = Math.max(...attacks.map(x => x.count));
  el.innerHTML = attacks.slice(0, 10).map(item => {
    const pct = max > 0 ? (item.count / max * 100) : 0;
    const cls = getBarClass(item.label);
    const catCls = getCatClass(item.label);
    return `<div class="bar-row">
      <div class="bar-label ${catCls}" title="${item.label}">${shortenLabel(item.label)}</div>
      <div class="bar-track"><div class="bar-fill ${cls}" style="width:${pct}%"></div></div>
      <div class="bar-count">${item.count}</div>
    </div>`;
  }).join('');
}

// ── Suricata Breakdown Bar Chart ──────────────────────────────
function updateSuricataBreakdown(sigCounts) {
  const el = document.getElementById('suricata-breakdown-chart');
  if (!sigCounts || sigCounts.length === 0) {
    el.innerHTML = '<div style="color:var(--dim);font-size:.78rem;font-family:\'Share Tech Mono\',monospace">No Suricata alerts</div>';
    return;
  }
  const max = Math.max(...sigCounts.map(x => x.count));
  el.innerHTML = sigCounts.slice(0, 8).map(item => {
    const pct = max > 0 ? (item.count / max * 100) : 0;
    const cls = getCatClass(item.sig);
    return `<div class="bar-row">
      <div class="bar-label ${cls}" title="${item.sig}">${shortenLabel(item.sig)}</div>
      <div class="bar-track"><div class="bar-fill suricata" style="width:${pct}%"></div></div>
      <div class="bar-count">${item.count}</div>
    </div>`;
  }).join('');
}

// ── Timeline Canvas ───────────────────────────────────────────
function updateTimeline(history) {
  const canvas = document.getElementById('timeline-canvas');
  const labelsEl = document.getElementById('timeline-labels');
  if (!history || history.length === 0) return;

  const W = canvas.offsetWidth || 400;
  canvas.width = W;
  const H = 90;
  const ctx = canvas.getContext('2d');
  ctx.clearRect(0, 0, W, H);

  const data = history.slice(-15);
  const maxVal = Math.max(...data.map(d => d.attack_count || 0), 1);
  const step = W / Math.max(data.length - 1, 1);
  const pad = 8;

  // Grid lines
  ctx.strokeStyle = 'rgba(42,69,102,0.9)';
  ctx.lineWidth = 1;
  [0.25, 0.5, 0.75, 1].forEach(frac => {
    const y = H - pad - (H - pad * 2) * frac;
    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke();
  });

  // Area fill
  const grad = ctx.createLinearGradient(0, 0, 0, H);
  grad.addColorStop(0, 'rgba(255,51,102,0.45)');
  grad.addColorStop(1, 'rgba(255,51,102,0.04)');
  ctx.fillStyle = grad;
  ctx.beginPath();
  data.forEach((d, i) => {
    const x = i * step;
    const y = H - pad - ((d.attack_count || 0) / maxVal) * (H - pad * 2);
    i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
  });
  ctx.lineTo((data.length - 1) * step, H);
  ctx.lineTo(0, H);
  ctx.closePath();
  ctx.fill();

  // Line
  ctx.strokeStyle = '#ff3366';
  ctx.lineWidth = 2.5;
  ctx.shadowColor = '#ff3366';
  ctx.shadowBlur = 8;
  ctx.beginPath();
  data.forEach((d, i) => {
    const x = i * step;
    const y = H - pad - ((d.attack_count || 0) / maxVal) * (H - pad * 2);
    i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
  });
  ctx.stroke();
  ctx.shadowBlur = 0;

  // Dots
  data.forEach((d, i) => {
    const x = i * step;
    const y = H - pad - ((d.attack_count || 0) / maxVal) * (H - pad * 2);
    ctx.fillStyle = '#ff3366';
    ctx.beginPath();
    ctx.arc(x, y, 3.5, 0, Math.PI * 2);
    ctx.fill();

    // Value label on last point
    if (i === data.length - 1) {
      ctx.fillStyle = '#ffffff';
      ctx.font = 'bold 12px Share Tech Mono, monospace';
      ctx.fillText(d.attack_count || 0, x - 12, y - 10);
    }
  });

  // Loop labels
  labelsEl.innerHTML = data.map((d,i) => i === 0 || i === data.length-1 || i % 3 === 0 ? `<span>#${d.loop}</span>` : `<span></span>`).join('');
}

// ── Category Summary ──────────────────────────────────────────
function updateCategorySummary(history) {
  const el = document.getElementById('category-summary');
  const counts = {};
  history.forEach(loop => {
    (loop.alerts || []).forEach(a => {
      if (a.label && a.label.toUpperCase().includes('BENIGN')) return;
      const cat = getCategoryName(a.label);
      if (!cat) return;
      counts[cat] = (counts[cat] || 0) + 1;
    });
  });

  const sorted = Object.entries(counts).sort((a,b) => b[1] - a[1]);
  if (sorted.length === 0) {
    el.innerHTML = '<div style="color:var(--dim);font-size:.78rem;font-family:\'Share Tech Mono\',monospace;grid-column:1/-1">No data</div>';
    return;
  }

  el.innerHTML = sorted.slice(0, 8).map(([cat, cnt]) => `
    <div style="background:rgba(0,0,0,.35);border:1px solid var(--border);border-radius:6px;padding:10px 12px">
      <div style="font-size:.72rem;font-weight:700;color:var(--text);text-transform:uppercase;letter-spacing:.08em;margin-bottom:4px">${cat}</div>
      <div style="font-family:'Share Tech Mono',monospace;font-size:1.5rem;font-weight:700;color:${getCatColor(cat)}">${cnt}</div>
    </div>
  `).join('');
}

function getCategoryName(label) {
  const l = label.toUpperCase();
  if (!label || l === '' || l.includes('BENIGN') || l.includes('UNCERTAIN')) return null;
  if (l.includes('DOS HULK') || l.includes('DOS GOLDENEYE') || l.includes('DOS SLOWHTTP') || l.includes('DOS SLOWLORIS')) return 'DoS';
  if (l.includes('DDOS') || l.includes('DDOS')) return 'DDoS';
  if (l.includes('PORTSCAN') || l.includes('PORT SCAN')) return 'PortScan';
  if (l.includes('SSH') || l.includes('FTP') || l.includes('PATATOR') || l.includes('BRUTE')) return 'BruteForce';
  if (l.includes('WEB') || l.includes('XSS') || l.includes('SQL') || l.includes('INJECTION')) return 'WebAttack';
  if (l.includes('BOT')) return 'Bot';
  if (l.includes('HEARTBLEED')) return 'Heartbleed';
  if (l.includes('INFILTRATION')) return 'Infiltration';
  return null;
}

function getCatColor(cat) {
  const map = {
    'DoS':'#ff8855','DDoS':'#ff5580','PortScan':'#33ddff',
    'BruteForce':'#ffc233','WebAttack':'#c299ff','Bot':'#ff88c2',
    'Heartbleed':'#ffaa33','Benign':'#33ff99','Unknown':'#8aa3bb'
  };
  return map[cat] || '#8aa3bb';
}

// ── History Table ─────────────────────────────────────────────
function updateHistory(history) {
  const tbody = document.getElementById('history-tbody');
  const rows = [];
  const recent = history.slice(-8).reverse();
  let totalShown = 0;

  for (const loop of recent) {
    const alerts = (loop.alerts || []).slice(0, 8);
    if (alerts.length === 0) continue;
    for (const a of alerts) {
      const isAttack = !a.label.toUpperCase().includes('BENIGN');
      const isUncertain = a.label.toUpperCase().includes('UNCERTAIN');
      const badgeCls = isUncertain ? 'badge-unknown' : isAttack ? 'badge-attack' : 'badge-benign';
      const catCls = getCatClass(a.label);
      rows.push(`<tr>
        <td style="color:var(--accent);font-weight:700">#${loop.loop}</td>
        <td>${a.src_ip || '-'}</td>
        <td>${a.dst_ip || '-'}</td>
        <td>${a.proto || '-'}</td>
        <td><span class="badge ${badgeCls} ${catCls}">${a.label}</span></td>
        <td><span class="badge badge-info">AI</span></td>
      </tr>`);
      totalShown++;
    }
  }

  document.getElementById('alert-count-label').textContent = `${totalShown} entries`;
  tbody.innerHTML = rows.length > 0 ? rows.join('') :
    '<tr><td colspan="6" style="color:var(--dim);text-align:center;padding:20px">No alerts yet</td></tr>';
}

// ── Main Refresh ──────────────────────────────────────────────
let sigCountsCache = [];

async function refresh() {
  const data = await fetchData();
  if (!data) return;

  // Header
  document.getElementById('loop-badge').textContent = `LOOP #${data.loop_number}`;
  document.getElementById('last-update-time').textContent = data.last_update;
  document.getElementById('pcap-name').textContent = data.pcap_file;

  // KPIs
  const attack = data.ai.attack || 0;
  const benign = data.ai.benign || 0;
  const total  = attack + benign;
  const rate   = total > 0 ? Math.round(attack / total * 100) + '%' : '0%';
  const breakdown = data.ai.breakdown || [];
  const types = breakdown.filter(x => !x.label.toUpperCase().includes('BENIGN') && !x.label.toUpperCase().includes('UNCERTAIN')).length;

  animateValue(document.getElementById('kpi-flows'),    data.suricata.total_flows);
  animateValue(document.getElementById('kpi-alerts'),   data.suricata.total_alerts);
  animateValue(document.getElementById('kpi-ai-attack'),attack);
  animateValue(document.getElementById('kpi-ai-benign'),benign);
  animateValue(document.getElementById('kpi-rate'),     rate);
  animateValue(document.getElementById('kpi-types'),    types);

  // Charts
  updateDonut(attack, benign, data.suricata.total_alerts);
  updateAIBreakdown(breakdown);
  updateSuricataBreakdown(sigCountsCache);

  // History
  const history = await fetchHistory();
  updateTimeline(history);
  updateCategorySummary(history);
  updateHistory(history);

  // Suricata alerts
  const sAlerts = await fetchSuricataAlerts();
  if (sAlerts.length > 0) {
    const sigMap = {};
    sAlerts.forEach(a => { sigMap[a.sig] = (sigMap[a.sig] || 0) + 1; });
    sigCountsCache = Object.entries(sigMap).sort((a,b)=>b[1]-a[1]).map(([sig,count])=>({sig,count}));
    updateSuricataBreakdown(sigCountsCache);
  }

  // Status
  document.getElementById('status-dot').style.background = data.loop_number > 0 ? 'var(--safe)' : 'var(--warn)';
}

refresh();
setInterval(refresh, 5000);
</script>
</body>
</html>"""

(DASH_DIR / "index.html").write_text(HTML, encoding="utf-8")
print(f"[+] Dashboard HTML v2 -> {DASH_DIR / 'index.html'}")

class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DASH_DIR), **kwargs)

    def do_GET(self):
        path = self.path.split('?')[0]

        if path == '/history.json':
            self._serve_file(BASE_DIR / "alerts" / "history.json", b"[]")
        elif path == '/suricata_alerts.json':
            self._serve_suricata()
        else:
            super().do_GET()

    def _serve_file(self, fpath, fallback=b"[]"):
        data = Path(fpath).read_bytes() if Path(fpath).exists() else fallback
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(data)

    def _serve_suricata(self):
        """Parse eve.json và trả về danh sách alerts gần nhất."""
        import json as _json
        eve = BASE_DIR / "log" / "eve.json"
        alerts = []
        if eve.exists():
            try:
                with open(eve) as f:
                    for line in f:
                        try:
                            e = _json.loads(line)
                            if e.get('event_type') == 'alert':
                                alerts.append({
                                    "sig": e.get('alert', {}).get('signature', ''),
                                    "src": e.get('src_ip', ''),
                                    "dst": e.get('dest_ip', ''),
                                    "proto": e.get('proto', '')
                                })
                        except: pass
            except: pass
        data = _json.dumps(alerts[-200:]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format, *args):
        pass

print(f"[+] Dashboard server on http://localhost:{PORT}")
with http.server.HTTPServer(("0.0.0.0", PORT), Handler) as server:
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Server stopped.")
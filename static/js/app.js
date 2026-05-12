'use strict';

const API  = (path, opts) => fetch(path, opts).then(r => r.json());
const SEV  = ['','LOW','MEDIUM','HIGH','CRITICAL'];
const COLORS = { 1:'#484f58', 2:'#d29922', 3:'#f0883e', 4:'#ff4040' };

let _metricsChart = null;
let _filterSev    = 1;
const _cpuHist = [], _memHist = [], _labels = [];

/* ── Boot ── */
document.addEventListener('DOMContentLoaded', () => {
  initChart();
  initWS();
  loadInitialData();
  startPolling();
  document.getElementById('filter-severity').addEventListener('change', e => {
    _filterSev = parseInt(e.target.value);
    loadEvents();
  });
  document.getElementById('btn-clear').addEventListener('click', () => {
    document.getElementById('event-feed').innerHTML = '<div class="feed-empty">Feed cleared — new events will appear here.</div>';
  });
});

/* ── WebSocket ── */
function initWS() {
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws    = new WebSocket(`${proto}//${location.host}/ws`);

  ws.onmessage = e => {
    const msg = JSON.parse(e.data);
    if (msg.type === 'metrics') {
      updateMetrics(msg.data);
      pushChartPoint(msg.data);
    } else if (msg.event_type) {
      prependEvent(msg);
      updateCounts();
      if (msg.severity >= 3) showToast(msg);
    }
  };

  ws.onclose = () => {
    setTimeout(initWS, 3000);   // auto-reconnect
  };
}

/* ── Initial data load ── */
async function loadInitialData() {
  await Promise.all([loadEvents(), loadConnections(), loadProcesses(), updateStatus()]);

  const history = await API('/api/metrics/history?minutes=30');
  history.forEach(m => {
    const t = new Date(m.timestamp * 1000).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'});
    _labels.push(t);
    _cpuHist.push(m.cpu_pct);
    _memHist.push(m.mem_pct);
  });
  _metricsChart.data.labels   = _labels;
  _metricsChart.data.datasets[0].data = _cpuHist;
  _metricsChart.data.datasets[1].data = _memHist;
  _metricsChart.update('none');
}

function startPolling() {
  setInterval(loadConnections, 15000);
  setInterval(loadProcesses,   20000);
  setInterval(updateStatus,    10000);
}

/* ── Metrics ── */
function updateMetrics(m) {
  setText('m-cpu',   m.cpu_pct  + '%');
  setText('m-mem',   m.mem_pct  + '%');
  setText('m-disk',  m.disk_pct + '%');
  setText('m-sent',  m.net_sent_mb?.toFixed(2) ?? '—');
  setText('m-recv',  m.net_recv_mb?.toFixed(2) ?? '—');
  setText('m-conns', m.connections ?? '—');
  setText('m-procs', m.processes  ?? '—');

  setBar('bar-cpu', m.cpu_pct);
  setBar('bar-mem', m.mem_pct);
  setBar('bar-disk', m.disk_pct);

  // ML score
  if (m.ml_trained && m.anomaly_score != null) {
    const sc = m.anomaly_score;
    setText('m-ml', (sc * 100).toFixed(0) + '%');
    setText('m-ml-sub', sc > 0.75 ? '⚠ Anomalous' : sc > 0.5 ? 'Slightly elevated' : 'Normal');
    document.getElementById('mc-ml').classList.toggle('trained', true);
    document.getElementById('m-ml').style.color = sc > 0.75 ? 'var(--red)' : sc > 0.5 ? 'var(--yellow)' : 'var(--green)';
  } else {
    const left = m.ml_samples != null ? (100 - m.ml_samples) : '?';
    setText('m-ml-sub', `${m.ml_samples ?? 0}/100 samples`);
  }

  // Color coding
  colorVal('m-cpu',  m.cpu_pct,  75, 90);
  colorVal('m-mem',  m.mem_pct,  80, 90);
  colorVal('m-disk', m.disk_pct, 85, 95);
}

function setBar(id, pct) {
  const el = document.getElementById(id);
  if (!el) return;
  el.style.width = Math.min(pct, 100) + '%';
  el.className   = 'metric-bar' + (pct > 90 ? ' danger' : pct > 75 ? ' warning' : '');
}

function colorVal(id, val, warnAt, dangerAt) {
  const el = document.getElementById(id);
  if (!el) return;
  el.style.color = val >= dangerAt ? 'var(--red)' : val >= warnAt ? 'var(--yellow)' : 'var(--green)';
}

function pushChartPoint(m) {
  const t = new Date().toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'});
  _labels.push(t);
  _cpuHist.push(m.cpu_pct);
  _memHist.push(m.mem_pct);
  if (_labels.length > 180) { _labels.shift(); _cpuHist.shift(); _memHist.shift(); }
  _metricsChart.data.labels = _labels;
  _metricsChart.data.datasets[0].data = _cpuHist;
  _metricsChart.data.datasets[1].data = _memHist;
  _metricsChart.update('none');
}

/* ── Status / threat level ── */
async function updateStatus() {
  const s = await API('/api/status');
  const badge = document.getElementById('threat-badge');
  const level = s.threat_level.toLowerCase();
  badge.className = `threat-badge ${level}`;
  document.getElementById('threat-label').textContent = s.threat_level;

  const c = s.event_counts;
  setText('stat-critical', c.critical);
  setText('stat-high',     c.high);
  setText('stat-medium',   c.medium);
  setText('stat-total',    c.total);

  if (c.critical > 0) document.getElementById('stat-critical').style.color = 'var(--critical)';
  if (c.high     > 0) document.getElementById('stat-high').style.color     = 'var(--orange)';
}

/* ── Events ── */
async function loadEvents() {
  const events = await API(`/api/events?limit=100&min_severity=${_filterSev}`);
  const feed   = document.getElementById('event-feed');
  if (!events.length) {
    feed.innerHTML = '<div class="feed-empty">No events yet.</div>';
    return;
  }
  feed.innerHTML = events.map(renderEvent).join('');
}

async function updateCounts() {
  const c = await API('/api/events/counts');
  setText('stat-critical', c.critical);
  setText('stat-high',     c.high);
  setText('stat-medium',   c.medium);
  setText('stat-total',    c.total);
}

function prependEvent(event) {
  if (event.severity < _filterSev) return;
  const feed = document.getElementById('event-feed');
  const empty = feed.querySelector('.feed-empty');
  if (empty) empty.remove();

  const div = document.createElement('div');
  div.innerHTML = renderEvent(event);
  feed.insertBefore(div.firstElementChild, feed.firstChild);

  // Cap feed at 200 items
  while (feed.children.length > 200) feed.removeChild(feed.lastChild);
}

function renderEvent(e) {
  const sev  = e.severity || 1;
  const time = new Date(e.timestamp).toLocaleTimeString([], {hour:'2-digit', minute:'2-digit', second:'2-digit'});
  return `
    <div class="event-item sev-${sev}">
      <div class="event-type">${esc(e.event_type.replace(/_/g,' '))}
        <span class="sev-badge badge-${sev}">${SEV[sev]}</span>
      </div>
      <div class="event-desc">${esc(e.description)}</div>
      <div class="event-meta">${time} · ${esc(e.source)}</div>
    </div>`;
}

/* ── Connections table ── */
async function loadConnections() {
  const conns = await API('/api/connections');
  const tbody = document.getElementById('conn-body');
  if (!conns.length) {
    tbody.innerHTML = '<tr><td colspan="4" class="empty-row">No active connections</td></tr>';
    return;
  }
  tbody.innerHTML = conns.slice(0, 40).map(c => `
    <tr>
      <td>${esc(c.process)}</td>
      <td>${esc(c.rip)}</td>
      <td>${c.rport}</td>
      <td>${esc(c.status)}</td>
    </tr>`).join('');
}

/* ── Process table ── */
async function loadProcesses() {
  const procs = await API('/api/processes');
  const tbody = document.getElementById('proc-body');
  tbody.innerHTML = procs.slice(0, 25).map(p => `
    <tr>
      <td>${p.pid}</td>
      <td>${esc(p.name || '—')}</td>
      <td>${esc(p.username || '—')}</td>
      <td style="color:${(p.cpu_percent||0)>50?'var(--red)':(p.cpu_percent||0)>20?'var(--yellow)':'var(--muted)'}">${(p.cpu_percent||0).toFixed(1)}%</td>
      <td>${(p.memory_percent||0).toFixed(1)}%</td>
      <td>${esc(p.status || '—')}</td>
    </tr>`).join('');
}

/* ── Toast ── */
function showToast(event) {
  const t = document.getElementById('toast');
  const sevClass = event.severity === 4 ? 'critical' : 'high';
  t.textContent = event.description.slice(0, 120);
  t.className   = `toast ${sevClass} show`;
  setTimeout(() => t.classList.remove('show'), 6000);
}

/* ── Chart ── */
function initChart() {
  Chart.defaults.color       = '#484f58';
  Chart.defaults.borderColor = '#21262d';
  Chart.defaults.font.family = 'Inter, sans-serif';
  Chart.defaults.font.size   = 11;

  const ctx = document.getElementById('chart-metrics');
  _metricsChart = new Chart(ctx, {
    type: 'line',
    data: {
      labels: [],
      datasets: [
        {
          label: 'CPU %', data: [],
          borderColor: '#58a6ff', backgroundColor: 'rgba(88,166,255,.07)',
          borderWidth: 1.5, pointRadius: 0, fill: true, tension: 0.3,
        },
        {
          label: 'Memory %', data: [],
          borderColor: '#3fb950', backgroundColor: 'rgba(63,185,80,.06)',
          borderWidth: 1.5, pointRadius: 0, fill: true, tension: 0.3,
        },
      ],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      animation: false,
      plugins: {
        legend: { display: true, labels: { color: '#8b949e', boxWidth: 10, padding: 12 } },
        tooltip: { mode: 'index', intersect: false },
      },
      scales: {
        x: { ticks: { maxTicksLimit: 8 } },
        y: { min: 0, max: 100, ticks: { callback: v => v + '%' } },
      },
    },
  });
}

/* ── Utilities ── */
function setText(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val;
}

function esc(s) {
  return String(s ?? '')
    .replace(/&/g,'&amp;').replace(/</g,'&lt;')
    .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

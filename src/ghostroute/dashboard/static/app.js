/* ═════════════════════════════════════════════════════════════
   GhostRoute SPA — Main App Router + API Client + Utilities
   ════════════════════════════════════════════════════════════ */

const API_BASE = '';  // same-origin, served by FastAPI

/* ── API Client ─────────────────────────────────────────────── */
const API = {
  async get(path) {
    const res = await fetch(API_BASE + path);
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || res.statusText);
    }
    return res.json();
  },
};

/* ── Toast Notifications ────────────────────────────────────── */
window.showToast = function(message, type = 'info') {
  const container = document.getElementById('toast-container');
  const icons = { success: '✓', error: '✕', info: 'ℹ' };
  const colors = { success: 'var(--accent-green)', error: 'var(--accent-red)', info: 'var(--accent-blue)' };
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.innerHTML = `<span style="color:${colors[type]};font-weight:700">${icons[type]}</span> ${message}`;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.animation = 'toast-out 0.3s forwards';
    setTimeout(() => toast.remove(), 300);
  }, 3500);
};

/* ── Clock ──────────────────────────────────────────────────── */
function updateClock() {
  const el = document.getElementById('topbar-time');
  if (el) el.textContent = new Date().toUTCString().slice(17, 25) + ' UTC';
}
setInterval(updateClock, 1000);
updateClock();

/* ── Sidebar Toggle ─────────────────────────────────────────── */
window.toggleSidebar = function() {
  const sidebar = document.getElementById('sidebar');
  const wrapper = document.querySelector('.main-wrapper');
  sidebar.classList.toggle('collapsed');
  wrapper.classList.toggle('sidebar-collapsed');
};

/* ── Navigation Router ──────────────────────────────────────── */
const VIEWS = {
  overview: { render: () => renderOverview(document.getElementById('view-overview')), label: 'Overview' },
  paths:    { render: () => renderPaths(document.getElementById('view-paths')), label: 'Attack Paths' },
  graph:    { render: () => renderGraph(document.getElementById('view-graph')), label: 'Entity Graph' },
  evidence: { render: () => renderEvidence(document.getElementById('view-evidence')), label: 'Evidence' },
  metrics:  { render: () => renderMetrics(document.getElementById('view-metrics')), label: 'Metrics' },
  mitre:    { render: () => renderMitreView(), label: 'MITRE ATT&CK Matrix' },
  vectors:  { render: () => renderVectorsView(), label: 'Vector DB Search' },
  soar:     { render: () => renderSoarView(), label: 'SOAR Active Defense' },
  ingest:   { render: () => renderIngest(document.getElementById('view-ingest')), label: 'Ingest Logs' },
};


let _currentView = '';

window.navigate = function(viewName, pushState = true) {
  if (!VIEWS[viewName]) return;

  // Deactivate all views and nav items
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));

  // Activate target
  document.getElementById(`view-${viewName}`).classList.add('active');
  document.getElementById(`nav-${viewName}`).classList.add('active');
  document.getElementById('breadcrumb-current').textContent = VIEWS[viewName].label;

  // Destroy any lingering D3 tooltip
  const tt = document.getElementById('graph-tooltip');
  if (tt && viewName !== 'graph') tt.remove();

  _currentView = viewName;
  VIEWS[viewName].render();

  if (pushState) {
    history.pushState({ view: viewName }, '', `#${viewName}`);
  }
};

/* ── Global Search ──────────────────────────────────────────── */
let _searchTimer = null;
document.getElementById('global-search').addEventListener('input', function(e) {
  clearTimeout(_searchTimer);
  _searchTimer = setTimeout(() => {
    const q = e.target.value.trim();
    if (!q) return;
    // Navigate to evidence and set filter
    navigate('evidence');
    setTimeout(() => {
      const ep = document.getElementById('ev-entry-point');
      if (ep) { ep.value = q; applyEvidenceFilter(); }
    }, 300);
  }, 400);
});

/* ── Refresh ────────────────────────────────────────────────── */
window.refreshData = function() {
  const btn = document.getElementById('refresh-btn');
  btn.style.animation = 'spin 0.5s linear';
  setTimeout(() => { btn.style.animation = ''; }, 500);
  if (_currentView) navigate(_currentView, false);
  showToast('Data refreshed', 'success');
};

/* ── Health Check ───────────────────────────────────────────── */
async function checkHealth() {
  const dot = document.getElementById('status-dot');
  const ping = document.getElementById('status-dot-ping');
  const text = document.getElementById('status-text');
  try {
    const h = await API.get('/health');
    if (h.status === 'healthy') {
      dot.className = 'status-dot healthy';
      if (ping) ping.className = 'status-dot-ping healthy';
      text.textContent = 'API Online';
    } else {
      dot.className = 'status-dot degraded';
      if (ping) ping.className = 'status-dot-ping degraded';
      text.textContent = 'API Degraded';
    }
  } catch {
    dot.className = 'status-dot error';
    if (ping) ping.className = 'status-dot-ping error';
    text.textContent = 'API Offline';
  }
}

/* ── Spin animation ─────────────────────────────────────────── */
const spinStyle = document.createElement('style');
spinStyle.textContent = `@keyframes spin { to { transform: rotate(360deg); } }`;
document.head.appendChild(spinStyle);

/* ── 3D Card Tilt Effect ─────────────────────────────────────── */
document.addEventListener('mousemove', e => {
  const cards = document.querySelectorAll('.card, .kpi-card');
  cards.forEach(card => {
    const rect = card.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    
    // Check if mouse is hovering over the card
    if (x >= 0 && x <= rect.width && y >= 0 && y <= rect.height) {
      const centerX = rect.width / 2;
      const centerY = rect.height / 2;
      // Max tilt rotation: 8 degrees for a subtle, high-quality feel
      const rotateX = ((centerY - y) / centerY) * 8;
      const rotateY = ((x - centerX) / centerX) * 8;
      
      card.style.transform = `perspective(1000px) rotateX(${rotateX}deg) rotateY(${rotateY}deg) scale3d(1.02, 1.02, 1.02) translateZ(10px)`;
    } else {
      card.style.transform = '';
    }
  });
});


/* ── Keyboard shortcuts ─────────────────────────────────────── */
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') closeDrawer();
  if (e.ctrlKey || e.metaKey) return;
  const map = { '1': 'overview', '2': 'paths', '3': 'graph', '4': 'evidence', '5': 'metrics' };
  if (map[e.key] && document.activeElement.tagName !== 'INPUT') navigate(map[e.key]);
});

/* ── Hash-based routing ─────────────────────────────────────── */
window.addEventListener('popstate', e => {
  if (e.state && e.state.view) navigate(e.state.view, false);
});

/* ── Init ───────────────────────────────────────────────────── */
(async function init() {
  await checkHealth();
  setInterval(checkHealth, 30000);

  const hash = location.hash.slice(1);
  const startView = VIEWS[hash] ? hash : 'overview';
  navigate(startView, false);
})();

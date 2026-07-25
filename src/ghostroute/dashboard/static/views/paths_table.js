/* ─────────────────────────────────────────────────
   GhostRoute — Attack Paths Table View
   Sortable, filterable, paginated paths list
   ───────────────────────────────────────────────── */

window._pathsState = { page: 1, pageSize: 50, sortBy: 'path_score', sortDesc: true };

window.renderPaths = async function(container) {
  container.innerHTML = `
    <div class="section-title">Attack Paths <span id="paths-total-label"></span></div>

    <div class="filter-bar">
      <select class="filter-select" id="paths-sort-by" onchange="applyPathsFilter()">
        <option value="path_score">Sort by Score</option>
        <option value="hop_count">Sort by Hops</option>
      </select>
      <select class="filter-select" id="paths-sort-dir" onchange="applyPathsFilter()">
        <option value="true">Descending ↓</option>
        <option value="false">Ascending ↑</option>
      </select>
      <select class="filter-select" id="paths-page-size" onchange="applyPathsFilter()">
        <option value="25">25 / page</option>
        <option value="50" selected>50 / page</option>
        <option value="100">100 / page</option>
      </select>
    </div>

    <div class="card">
      <div class="table-container">
        <table id="paths-table">
          <thead>
            <tr>
              <th onclick="sortPaths('path_score')">Score ↕</th>
              <th>Risk</th>
              <th>Hops</th>
              <th>Entry Point</th>
              <th>Terminal</th>
              <th onclick="sortPaths('hop_count')">Duration</th>
              <th>Path ID</th>
            </tr>
          </thead>
          <tbody id="paths-tbody">
            ${[...Array(10)].map(() => `<tr><td colspan="7"><div class="skeleton skeleton-row"></div></td></tr>`).join('')}
          </tbody>
        </table>
      </div>
      <div class="pagination" id="paths-pagination"></div>
    </div>
  `;

  await loadPaths();
};

async function loadPaths() {
  const s = window._pathsState;
  try {
    const params = new URLSearchParams({
      page: s.page,
      page_size: s.pageSize,
      sort_by: s.sortBy,
      sort_desc: s.sortDesc,
    });
    const data = await API.get(`/paths?${params}`);
    renderPathsTable(data);
  } catch(e) {
    showToast('Failed to load paths: ' + e.message, 'error');
  }
}

function renderPathsTable(data) {
  document.getElementById('paths-total-label').textContent =
    `${data.total.toLocaleString()} paths found`;

  const tbody = document.getElementById('paths-tbody');
  if (!data.items.length) {
    tbody.innerHTML = `
      <tr>
        <td colspan="7" style="text-align:center;padding:48px;">
          <div style="display:flex; flex-direction:column; align-items:center; justify-content:center; color:var(--text-muted);">
            <div style="font-size:32px; margin-bottom:12px;">🛡️</div>
            <div style="font-weight:600; color:var(--text-secondary); font-size:13px; font-family:var(--font-sans)">No attack paths detected — system nominal.</div>
            <div style="font-size:11px; margin-top:4px; font-family:var(--font-sans)">Ingested activities show no active lateral movement vectors.</div>
          </div>
        </td>
      </tr>
    `;
    return;
  }

  tbody.innerHTML = data.items.map(p => {
    const dur = formatDuration(p.time_span_seconds);
    const scoreColor = p.path_score > 1.0 ? 'var(--accent-red)' : p.path_score > 0.8 ? 'var(--accent-amber)' : 'var(--accent-blue)';
    return `
    <tr onclick="openPathDetail('${p.path_id}')">
      <td>
        <div class="score-bar-wrap">
          <div class="score-bar" style="width:80px">
            <div class="score-bar-fill" style="width:${Math.min(p.path_score*60,100).toFixed(0)}%;background:${scoreColor}"></div>
          </div>
          <span class="score-val" style="color:${scoreColor}; font-weight:700;">${p.path_score.toFixed(3)}</span>
        </div>
      </td>
      <td><span class="risk-badge ${p.risk_tier}">${p.risk_tier}</span></td>
      <td class="mono" style="text-align:center; font-weight:700;">${p.hop_count}</td>
      <td class="mono" style="max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${p.entry_point}">${p.entry_point}</td>
      <td class="mono" style="max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${p.terminal_point}">${p.terminal_point}</td>
      <td style="color:var(--text-secondary);font-size:12px">${dur}</td>
      <td class="mono" style="font-size:10px;color:var(--text-muted)">${p.path_id.slice(0,16)}…</td>
    </tr>`;
  }).join('');

  renderPathsPagination(data);
}

function renderPathsPagination(data) {
  const el = document.getElementById('paths-pagination');
  const s = window._pathsState;
  const { page, pages, total, page_size } = data;

  const from = (page - 1) * page_size + 1;
  const to = Math.min(page * page_size, total);

  el.innerHTML = `
    <button class="page-btn" onclick="goPathPage(1)" ${page===1?'disabled':''}>«</button>
    <button class="page-btn" onclick="goPathPage(${page-1})" ${page===1?'disabled':''}>‹</button>
    <span class="page-info">${from}–${to} of ${total.toLocaleString()}</span>
    <button class="page-btn" onclick="goPathPage(${page+1})" ${page>=pages?'disabled':''}>›</button>
    <button class="page-btn" onclick="goPathPage(${pages})" ${page>=pages?'disabled':''}>»</button>
  `;
}

window.goPathPage = function(p) {
  window._pathsState.page = p;
  loadPaths();
};

window.sortPaths = function(field) {
  if (window._pathsState.sortBy === field) {
    window._pathsState.sortDesc = !window._pathsState.sortDesc;
  } else {
    window._pathsState.sortBy = field;
    window._pathsState.sortDesc = true;
  }
  window._pathsState.page = 1;
  loadPaths();
};

window.applyPathsFilter = function() {
  window._pathsState.sortBy = document.getElementById('paths-sort-by').value;
  window._pathsState.sortDesc = document.getElementById('paths-sort-dir').value === 'true';
  window._pathsState.pageSize = parseInt(document.getElementById('paths-page-size').value, 10);
  window._pathsState.page = 1;
  loadPaths();
};

window.openPathDetail = function(pathId) {
  // Delegate to evidence panel
  openEvidenceDrawer(pathId);
};

function formatDuration(seconds) {
  if (seconds < 60) return `${Math.round(seconds)}s`;
  if (seconds < 3600) return `${Math.round(seconds/60)}m`;
  if (seconds < 86400) return `${(seconds/3600).toFixed(1)}h`;
  return `${(seconds/86400).toFixed(1)}d`;
}

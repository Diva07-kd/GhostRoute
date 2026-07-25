/* ─────────────────────────────────────────────────
   GhostRoute — Evidence Table + Detail Drawer
   Paginated evidence packets with detail slide-out
   ───────────────────────────────────────────────── */

window._evidenceState = { page: 1, pageSize: 50, riskTier: '', entryPoint: '', sortBy: 'risk_score', sortDesc: true };

window.renderEvidence = async function(container) {
  container.innerHTML = `
    <div class="section-title">Evidence Packets <span id="evidence-total-label"></span></div>

    <div class="filter-bar">
      <select class="filter-select" id="ev-risk-tier" onchange="applyEvidenceFilter()">
        <option value="">All Risk Tiers</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
      </select>
      <input class="filter-input" id="ev-entry-point" placeholder="Filter by entry entity…" oninput="applyEvidenceFilter()" />
      <select class="filter-select" id="ev-sort-by" onchange="applyEvidenceFilter()">
        <option value="risk_score">Sort by Risk Score</option>
        <option value="time_span_seconds">Sort by Duration</option>
        <option value="hop_count">Sort by Hops</option>
      </select>
      <select class="filter-select" id="ev-page-size" onchange="applyEvidenceFilter()">
        <option value="25">25 / page</option>
        <option value="50" selected>50 / page</option>
        <option value="100">100 / page</option>
      </select>
    </div>

    <div class="card">
      <div class="table-container">
        <table>
          <thead>
            <tr>
              <th>Risk</th>
              <th onclick="sortEvidence('risk_score')">Risk Score ↕</th>
              <th>Entry Point</th>
              <th>Terminal</th>
              <th>Hops</th>
              <th onclick="sortEvidence('time_span_seconds')">Duration ↕</th>
              <th>Techniques</th>
              <th>Consensus</th>
            </tr>
          </thead>
          <tbody id="evidence-tbody">
            ${[...Array(10)].map(() => `<tr><td colspan="8"><div class="skeleton skeleton-row"></div></td></tr>`).join('')}
          </tbody>
        </table>
      </div>
      <div class="pagination" id="evidence-pagination"></div>
    </div>
  `;

  await loadEvidence();
};

async function loadEvidence() {
  const s = window._evidenceState;
  try {
    const params = new URLSearchParams({
      page: s.page, page_size: s.pageSize,
      sort_by: s.sortBy, sort_desc: s.sortDesc,
    });
    if (s.riskTier) params.set('risk_tier', s.riskTier);
    if (s.entryPoint) params.set('entry_point', s.entryPoint);
    const data = await API.get(`/evidence?${params}`);
    renderEvidenceTable(data);
  } catch(e) {
    showToast('Failed to load evidence: ' + e.message, 'error');
  }
}

function renderEvidenceTable(data) {
  document.getElementById('evidence-total-label').textContent =
    `${data.total.toLocaleString()} packets`;

  const tbody = document.getElementById('evidence-tbody');
  if (!data.items.length) {
    tbody.innerHTML = `
      <tr>
        <td colspan="8" style="text-align:center;padding:48px;">
          <div style="display:flex; flex-direction:column; align-items:center; justify-content:center; color:var(--text-muted);">
            <div style="font-size:32px; margin-bottom:12px;">🛡️</div>
            <div style="font-weight:600; color:var(--text-secondary); font-size:13px; font-family:var(--font-sans)">No packets matching filter — system nominal.</div>
            <div style="font-size:11px; margin-top:4px; font-family:var(--font-sans)">There are no suspicious evidence packages observed under the current selections.</div>
          </div>
        </td>
      </tr>
    `;
    renderEvidencePagination(data);
    return;
  }

  tbody.innerHTML = data.items.map(p => {
    const dur = formatDuration(p.time_span_seconds);
    const techs = p.techniques.map(t => `<span class="technique-pill">${t}</span>`).join('');
    const consensus = p.has_consensus
      ? `<span class="agree-badge agrees">✓ Agrees</span>`
      : `<span class="agree-badge anomaly_only">⊘ None</span>`;
    const riskFill = Math.min(p.risk_score, 100).toFixed(0);
    return `
    <tr onclick="openEvidenceDrawer('${p.path_id}')">
      <td><span class="risk-badge ${p.risk_tier}">${p.risk_tier}</span></td>
      <td>
        <div class="score-bar-wrap">
          <div class="score-bar" style="width:70px">
            <div class="score-bar-fill" style="width:${riskFill}%"></div>
          </div>
          <span class="score-val" style="font-weight:700;">${p.risk_score.toFixed(1)}</span>
        </div>
      </td>
      <td class="mono" style="max-width:140px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${p.entry_point}">${p.entry_point}</td>
      <td class="mono" style="max-width:140px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${p.terminal_point}">${p.terminal_point}</td>
      <td class="mono" style="text-align:center">${p.hop_count}</td>
      <td style="color:var(--text-secondary);font-size:12px">${dur}</td>
      <td style="max-width:180px">${techs}</td>
      <td>${consensus}</td>
    </tr>`;
  }).join('');

  renderEvidencePagination(data);
}

function renderEvidencePagination(data) {
  const el = document.getElementById('evidence-pagination');
  const { page, pages, total, page_size } = data;
  const from = total > 0 ? (page - 1) * page_size + 1 : 0;
  const to = Math.min(page * page_size, total);
  el.innerHTML = `
    <button class="page-btn" onclick="goEvidencePage(1)" ${page===1?'disabled':''}>«</button>
    <button class="page-btn" onclick="goEvidencePage(${page-1})" ${page===1?'disabled':''}>‹</button>
    <span class="page-info">${from}–${to} of ${total.toLocaleString()}</span>
    <button class="page-btn" onclick="goEvidencePage(${page+1})" ${page>=pages?'disabled':''}>›</button>
    <button class="page-btn" onclick="goEvidencePage(${pages})" ${page>=pages?'disabled':''}>»</button>
  `;
}

window.goEvidencePage = function(p) { window._evidenceState.page = p; loadEvidence(); };
window.sortEvidence = function(f) {
  if (window._evidenceState.sortBy === f) window._evidenceState.sortDesc = !window._evidenceState.sortDesc;
  else { window._evidenceState.sortBy = f; window._evidenceState.sortDesc = true; }
  window._evidenceState.page = 1; loadEvidence();
};
window.applyEvidenceFilter = function() {
  window._evidenceState.riskTier = document.getElementById('ev-risk-tier').value;
  window._evidenceState.entryPoint = document.getElementById('ev-entry-point').value;
  window._evidenceState.sortBy = document.getElementById('ev-sort-by').value;
  window._evidenceState.pageSize = parseInt(document.getElementById('ev-page-size').value, 10);
  window._evidenceState.page = 1;
  loadEvidence();
};

/* ── Evidence Drawer ─────────────────────────────────────────── */
window.openEvidenceDrawer = async function(pathId) {
  const drawer = document.getElementById('evidence-drawer');
  const overlay = document.getElementById('drawer-overlay');
  const body = document.getElementById('drawer-body');

  body.innerHTML = `<div style="color:var(--text-muted);font-size:13px;padding:20px">Loading…</div>`;
  drawer.classList.add('open');
  overlay.classList.add('visible');
  document.body.style.overflow = 'hidden';

  try {
    const pkt = await API.get(`/evidence/${pathId}`);
    renderDrawerContent(pkt);
  } catch(e) {
    body.innerHTML = `<div style="color:var(--accent-red);font-size:13px">${e.message}</div>`;
  }
};

window.closeDrawer = function() {
  document.getElementById('evidence-drawer').classList.remove('open');
  document.getElementById('drawer-overlay').classList.remove('visible');
  document.body.style.overflow = '';
};

function renderDrawerContent(pkt) {
  const body = document.getElementById('drawer-body');
  const riskFill = Math.min(pkt.risk_score, 100).toFixed(0);
  const riskColor = { low: 'var(--accent-blue)', medium: 'var(--accent-amber)', high: 'var(--accent-amber)', critical: 'var(--accent-red)' }[pkt.risk_tier] || 'var(--accent-amber)';

  const techs = pkt.attack_techniques_observed.map(t => `
    <div style="background:rgba(255,90,54,0.05);border:1px solid var(--border-accent);border-radius:var(--radius-md);padding:10px 14px;margin-bottom:8px">
      <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">
        <span class="technique-pill">${t.technique_id}</span>
        <span style="font-size:12px;font-weight:600;color:var(--text-primary)">${t.name}</span>
      </div>
      <span style="font-size:11px;color:var(--text-muted)">Tactic: ${t.tactic}</span>
    </div>
  `).join('');

  const hops = pkt.hops.map((h, i) => {
    const agClass = h.ml_agreement;
    const agLabel = { agrees: '✓ Agrees', disagrees: '⚠ Disagrees', rule_only: '⊞ Rule Only', anomaly_only: '⊘ Anomaly Only', ml_only: '⚡ ML Only' }[agClass] || agClass;
    const rules = h.rule_match_ids.length
      ? `<div style="margin-top:6px"><span style="color:var(--text-muted);font-size:11px">Rules matched:</span> ${h.rule_match_ids.map(r => `<span class="mono" style="font-size:10px;color:var(--accent-blue)">${r.slice(0,8)}…</span>`).join(' ')}</div>`
      : '';
    const mlPred = h.ml_predicted_technique
      ? `<span class="technique-pill">${h.ml_predicted_technique}</span>` : '';
    const ccmProb = h.campaign_link_probability !== undefined && h.campaign_link_probability !== null
      ? `<div style="font-size:11px;color:var(--text-muted)">Campaign transition: <span style="font-family:var(--font-mono);color:var(--accent-green);font-weight:bold">${(h.campaign_link_probability * 100).toFixed(1)}%</span></div>`
      : '';
    const transConf = h.transition_confidence !== undefined && h.transition_confidence !== null
      ? `<div style="font-size:11px;color:var(--text-muted)">Transition confidence: <span style="font-family:var(--font-mono);color:var(--accent-blue);font-weight:bold">${(h.transition_confidence * 100).toFixed(1)}%</span></div>`
      : '';
 
    return `
    <div class="hop-item">
      <div class="hop-dot">${i + 1}</div>
      <div class="hop-content">
        <div class="hop-header">
          <span class="hop-timestamp">${h.timestamp.replace('T', ' ').slice(0, 19)} UTC</span>
          <span class="agree-badge ${agClass}">${agLabel}</span>
          ${mlPred}
        </div>
        <div class="hop-entities">
          <span class="hop-entity">${h.src_entity}</span>
          <span class="hop-arrow">→</span>
          <span class="hop-entity">${h.dst_entity || '—'}</span>
        </div>
        ${ccmProb}
        ${transConf}
        ${h.anomaly_score !== null ? `<div style="font-size:11px;color:var(--text-muted)">Anomaly score: <span style="font-family:var(--font-mono);color:var(--accent-purple)">${h.anomaly_score.toFixed(4)}</span></div>` : ''}
        ${rules}
      </div>
    </div>`;
  }).join('');

  body.innerHTML = `
    <!-- Path ID + Meta -->
    <div style="background:var(--bg-secondary);border:1px solid var(--border);border-radius:var(--radius-md);padding:14px;margin-bottom:20px">
      <div style="font-size:11px;color:var(--text-muted);margin-bottom:4px">Path ID</div>
      <div class="mono" style="font-size:11px;word-break:break-all;color:var(--text-primary)">${pkt.path_id}</div>
    </div>

    <!-- Path flow -->
    <div style="margin-bottom:20px">
      <div class="kpi-label" style="margin-bottom:8px">Attack Chain</div>
      <div class="path-flow">
        <span class="path-entity">${pkt.entry_point}</span>
        <span class="path-arrow">⟶</span>
        <span style="color:var(--text-muted);font-size:11px">${pkt.hops.length} hops</span>
        <span class="path-arrow">⟶</span>
        <span class="path-entity">${pkt.terminal_point}</span>
      </div>
    </div>

    <!-- Risk Meter -->
    <div class="risk-meter" style="margin-bottom:20px">
      <div class="risk-meter-label">
        <span style="font-size:12px;font-weight:600;color:${riskColor}">Risk: ${pkt.risk_tier.toUpperCase()}</span>
        <span style="font-family:var(--font-mono);font-size:12px;color:${riskColor}">${pkt.risk_score.toFixed(2)} / 100</span>
      </div>
      <div class="risk-meter-bar">
        <div class="risk-meter-fill" id="risk-fill-bar" style="width:0%"></div>
      </div>
    </div>

    <!-- ATT&CK Techniques -->
    <div style="margin-bottom:20px">
      <div class="kpi-label" style="margin-bottom:10px">ATT&CK Techniques Observed</div>
      ${techs}
    </div>

    <!-- Hop Timeline -->
    <div style="margin-bottom:20px">
      <div class="kpi-label" style="margin-bottom:12px">Hop Timeline (${pkt.hops.length} events)</div>
      <div class="hop-timeline">${hops}</div>
    </div>

    <!-- Narrative -->
    <div style="margin-bottom:20px">
      <div class="kpi-label" style="margin-bottom:10px">Analyst Narrative</div>
      <div class="narrative-block">${pkt.narrative}</div>
    </div>
  `;

  // Animate risk bar
  requestAnimationFrame(() => {
    setTimeout(() => {
      const fill = document.getElementById('risk-fill-bar');
      if (fill) fill.style.width = riskFill + '%';
    }, 100);
  });
}

function formatDuration(s) {
  if (s < 60) return `${Math.round(s)}s`;
  if (s < 3600) return `${Math.round(s/60)}m`;
  if (s < 86400) return `${(s/3600).toFixed(1)}h`;
  return `${(s/86400).toFixed(1)}d`;
}

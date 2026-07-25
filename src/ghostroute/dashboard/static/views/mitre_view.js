/**
 * GhostRoute — MITRE ATT&CK Matrix View
 */

async function renderMitreView() {
  const container = document.getElementById("view-mitre");
  if (!container) return;

  container.innerHTML = `
    <div class="view-header">
      <div>
        <h1 class="view-title">MITRE ATT&CK Enterprise Risk Matrix</h1>
        <p class="view-subtitle">Real-time organizational risk posture across all 14 ATT&CK tactics</p>
      </div>
      <div id="mitre-kpi" class="view-kpi-group"></div>
    </div>
    <div class="card card-full">
      <div id="mitre-matrix-grid" class="mitre-matrix-grid">
        <div class="loading-state">Loading MITRE ATT&CK matrix...</div>
      </div>
    </div>
  `;

  try {
    const res = await fetch("/api/v1/mitre-matrix");
    const data = await res.json();

    const kpiEl = document.getElementById("mitre-kpi");
    if (kpiEl) {
      kpiEl.innerHTML = `
        <div class="kpi-pill">
          <span class="kpi-label">Active Tactics</span>
          <span class="kpi-val">${data.active_tactics_count} / 14</span>
        </div>
        <div class="kpi-pill">
          <span class="kpi-label">Overall Risk Score</span>
          <span class="kpi-val" style="color: ${data.overall_enterprise_risk >= 0.7 ? 'var(--accent-red)' : 'var(--accent-amber)'}">
            ${(data.overall_enterprise_risk * 100).toFixed(1)}%
          </span>
        </div>
      `;
    }

    const grid = document.getElementById("mitre-matrix-grid");
    if (!grid) return;

    let html = `<div class="tactic-columns">`;
    for (const [tName, tData] of Object.entries(data.tactics)) {
      const riskClass = tData.risk_level.toLowerCase();
      html += `
        <div class="tactic-col tactic-risk-${riskClass}">
          <div class="tactic-header">
            <span class="tactic-name">${tName}</span>
            <span class="tactic-badge badge-${riskClass}">${tData.risk_level}</span>
          </div>
          <div class="tactic-body">
            <div class="tactic-stat">Events: <strong>${tData.event_count}</strong></div>
            <div class="tactic-stat">Max Confidence: <strong>${(tData.max_confidence * 100).toFixed(0)}%</strong></div>
            <div class="technique-tags">
              ${(tData.techniques_detected || []).map(t => `<span class="tech-tag">${t}</span>`).join('') || '<span class="text-muted">None</span>'}
            </div>
          </div>
        </div>
      `;
    }
    html += `</div>`;
    grid.innerHTML = html;

  } catch (err) {
    console.error("Failed to load MITRE matrix:", err);
  }
}

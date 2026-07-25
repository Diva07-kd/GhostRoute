/**
 * GhostRoute — SOAR Active Defense & Playbook View
 */

async function renderSoarView() {
  const container = document.getElementById("view-soar");
  if (!container) return;

  container.innerHTML = `
    <div class="view-header">
      <div>
        <h1 class="view-title">Autonomous SOAR Active Defense Engine</h1>
        <p class="view-subtitle">Active Directory User Isolation, Host Firewall Containment & Honeytoken Traps</p>
      </div>
      <div id="soar-kpi" class="view-kpi-group"></div>
    </div>
    <div class="card card-full">
      <h3>Automated Playbook Execution Audit History</h3>
      <div id="soar-history-table" style="margin-top: 15px;">
        <div class="loading-state">Loading SOAR audit log...</div>
      </div>
    </div>
  `;

  try {
    const res = await fetch("/api/v1/soar-history");
    const data = await res.json();

    const kpiEl = document.getElementById("soar-kpi");
    if (kpiEl) {
      kpiEl.innerHTML = `
        <div class="kpi-pill">
          <span class="kpi-label">Auto-Contain Threshold</span>
          <span class="kpi-val">${(data.auto_contain_threshold * 100).toFixed(0)}% Confidence</span>
        </div>
        <div class="kpi-pill">
          <span class="kpi-label">Active Honeytoken Traps</span>
          <span class="kpi-val">${data.honeytoken_count} Traps</span>
        </div>
      `;
    }

    const tableEl = document.getElementById("soar-history-table");
    if (!tableEl) return;

    if (!data.history || data.history.length === 0) {
      tableEl.innerHTML = `
        <div style="background: var(--accent-green-dim); border: 1px solid var(--border-accent); padding: 20px; border-radius: var(--radius-lg); color: var(--accent-green); font-size: 0.9rem; font-family: var(--font-sans);">
          🛡️ <strong>Active Defense Ready:</strong> No automated isolation playbooks triggered yet. High-confidence threats (≥80%) and Honeytoken traps will automatically appear here.
        </div>
      `;
      return;
    }

    let html = `
      <div class="table-container">
        <table>
          <thead>
            <tr>
              <th>Action ID</th>
              <th>Type</th>
              <th>Target Entity</th>
              <th>Status</th>
              <th>Timestamp</th>
            </tr>
          </thead>
          <tbody>
    `;

    data.history.forEach(item => {
      html += `
        <tr>
          <td><code class="mono" style="font-size:11px;">${item.action_id}</code></td>
          <td><span class="badge-critical" style="font-size:10px; padding:2px 6px; border-radius:4px; font-weight:700; font-family:var(--font-sans); text-transform:uppercase;">${item.action_type}</span></td>
          <td class="mono" style="font-weight:700; color:var(--text-primary);">${item.target_entity}</td>
          <td><span class="badge-medium" style="font-size:10px; padding:2px 6px; border-radius:4px; font-weight:700; font-family:var(--font-sans); text-transform:uppercase;">${item.status}</span></td>
          <td style="font-size:12px; color:var(--text-secondary);">${new Date(item.timestamp).toLocaleString()}</td>
        </tr>
      `;
    });

    html += `</tbody></table></div>`;
    tableEl.innerHTML = html;

  } catch (err) {
    console.error("Failed to load SOAR history:", err);
  }
}

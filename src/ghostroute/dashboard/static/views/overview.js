/* ─────────────────────────────────────────────────
   GhostRoute — Overview View
   KPI cards, risk donut, timeline, top techniques
   ───────────────────────────────────────────────── */

window.renderOverview = async function(container) {
  container.innerHTML = `
    <div class="section-title">
      SOC Overview
      <span id="overview-timestamp"></span>
    </div>

    <!-- KPI Grid -->
    <div class="kpi-grid" id="kpi-grid">
      ${[1,2,3,4,5,6].map(() => `<div class="kpi-card skeleton-card skeleton"></div>`).join('')}
    </div>

    <!-- Charts Row 1: Risk Donut + Timeline -->
    <div class="charts-grid wide" style="margin-bottom:16px">
      <div class="card">
        <div class="card-header"><span class="card-title">Detection Timeline (Hourly)</span></div>
        <div class="card-body">
          <div class="chart-wrap"><canvas id="chart-timeline"></canvas></div>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">Risk Distribution</span></div>
        <div class="card-body">
          <div class="chart-wrap" style="height:220px"><canvas id="chart-risk-donut"></canvas></div>
        </div>
      </div>
    </div>

    <!-- Charts Row 2: Techniques + Agreement + Fanout -->
    <div class="charts-grid" style="margin-bottom:16px">
      <div class="card">
        <div class="card-header"><span class="card-title">ATT&CK Technique Frequency</span></div>
        <div class="card-body">
          <div class="chart-wrap"><canvas id="chart-techniques"></canvas></div>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">ML/Signature Agreement</span></div>
        <div class="card-body">
          <div class="chart-wrap"><canvas id="chart-agreement"></canvas></div>
        </div>
      </div>
    </div>

    <!-- Top Entities -->
    <div class="card">
      <div class="card-header"><span class="card-title">Top Entities by Outgoing Connections</span></div>
      <div class="card-body">
        <div id="entity-fanout-list"></div>
      </div>
    </div>
  `;

  try {
    const stats = await API.get('/dashboard');
    renderKPIs(stats);
    renderTimeline(stats.timeline_bins);
    renderRiskDonut(stats.risk_distribution);
    renderTechniques(stats.top_techniques);
    renderAgreement(stats.agreement_breakdown);
    renderEntityFanout(stats.top_entities_by_fanout);

    document.getElementById('overview-timestamp').textContent =
      `Last updated ${new Date().toLocaleTimeString()}`;

    // Update sidebar badges
    document.getElementById('paths-badge').textContent = stats.total_attack_paths.toLocaleString();
    document.getElementById('evidence-badge').textContent = stats.total_evidence_packets.toLocaleString();
  } catch(e) {
    showToast('Failed to load overview stats: ' + e.message, 'error');
  }
};

function renderKPIs(stats) {
  const kpis = [
    { label: 'Evidence Packets', value: stats.total_evidence_packets.toLocaleString(), sub: 'Phase 6 output', color: '#00ff88', icon: '📋' },
    { label: 'Attack Paths', value: stats.total_attack_paths.toLocaleString(), sub: `Mean ${stats.mean_hops} hops`, color: '#1e90ff', icon: '🔀' },
    { label: 'Events Processed', value: stats.total_events.toLocaleString(), sub: 'Phase 3 detections', color: '#a55eea', icon: '⚡' },
    { label: 'Mean Risk Score', value: stats.mean_risk_score.toFixed(1), sub: 'Scale 0–100', color: '#ffa502', icon: '⚠️' },
    { label: 'Entity Nodes', value: stats.total_entities.toLocaleString(), sub: `${stats.total_graph_edges.toLocaleString()} graph edges`, color: '#00ccff', icon: '🌐' },
    { label: 'ATT&CK Techniques', value: stats.distinct_techniques.toLocaleString(), sub: 'Distinct observed', color: '#ff6b7a', icon: '🎯' },
  ];

  document.getElementById('kpi-grid').innerHTML = kpis.map(k => `
    <div class="kpi-card" style="--kpi-color:${k.color}">
      <div class="kpi-icon" style="font-size:28px">${k.icon}</div>
      <div class="kpi-label">${k.label}</div>
      <div class="kpi-value" style="color:${k.color}">${k.value}</div>
      <div class="kpi-sub">${k.sub}</div>
    </div>
  `).join('');
}

function renderTimeline(bins) {
  const ctx = document.getElementById('chart-timeline');
  if (!ctx || !bins.length) return;
  const labels = bins.map(b => b.hour.split('T')[1] || b.hour);
  new Chart(ctx, {
    type: 'line',
    data: {
      labels,
      datasets: [
        {
          label: 'Total Events',
          data: bins.map(b => b.event_count),
          borderColor: '#1e90ff', backgroundColor: 'rgba(30,144,255,0.1)',
          fill: true, tension: 0.4, pointRadius: 3, pointHoverRadius: 5,
        },
        {
          label: 'Flagged Events',
          data: bins.map(b => b.flagged_count),
          borderColor: '#ff4757', backgroundColor: 'rgba(255,71,87,0.08)',
          fill: true, tension: 0.4, pointRadius: 3, pointHoverRadius: 5,
        },
      ],
    },
    options: chartDefaults({ xLabel: 'Hour (UTC)', yLabel: 'Events' }),
  });
}

function renderRiskDonut(dist) {
  const ctx = document.getElementById('chart-risk-donut');
  if (!ctx) return;
  const labels = ['Low', 'Medium', 'High', 'Critical'];
  const data = [dist.low, dist.medium, dist.high, dist.critical];
  const colors = ['#1e90ff', '#ffa502', '#ff4757', '#ff2233'];
  new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels,
      datasets: [{ data, backgroundColor: colors, borderColor: '#0d1226', borderWidth: 2, hoverOffset: 6 }],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: {
        legend: { position: 'bottom', labels: { color: '#8892a4', font: { size: 11 }, padding: 12 } },
        tooltip: { callbacks: { label: ctx => ` ${ctx.label}: ${ctx.parsed.toLocaleString()}` } }
      },
      cutout: '68%',
    },
  });
}

function renderTechniques(techniques) {
  const ctx = document.getElementById('chart-techniques');
  if (!ctx || !techniques.length) return;
  new Chart(ctx, {
    type: 'bar',
    data: {
      labels: techniques.map(t => t.technique_id),
      datasets: [{
        label: 'Occurrences',
        data: techniques.map(t => t.count),
        backgroundColor: techniques.map((_, i) => `hsla(${140 + i * 25},100%,55%,0.7)`),
        borderRadius: 4,
      }],
    },
    options: {
      ...chartDefaults({ xLabel: 'Technique', yLabel: 'Count' }),
      plugins: {
        ...chartDefaults({}).plugins,
        tooltip: {
          callbacks: {
            title: ctx => techniques[ctx[0].dataIndex].name,
            label: ctx => ` Count: ${ctx.parsed.y}`,
            afterLabel: ctx => ` Tactic: ${techniques[ctx.dataIndex].tactic}`,
          }
        }
      }
    },
  });
}

function renderAgreement(ag) {
  const ctx = document.getElementById('chart-agreement');
  if (!ctx) return;
  const labels = ['Agrees', 'Disagrees', 'Rule Only', 'Anomaly Only'];
  const data = [ag.agrees, ag.disagrees, ag.rule_only, ag.anomaly_only];
  const colors = ['#00ff88', '#ffa502', '#1e90ff', '#a55eea'];
  new Chart(ctx, {
    type: 'polarArea',
    data: {
      labels,
      datasets: [{ data, backgroundColor: colors.map(c => c + '55'), borderColor: colors, borderWidth: 1.5 }],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      scales: { r: { ticks: { color: '#4a5568', font: { size: 9 } }, grid: { color: 'rgba(255,255,255,0.05)' } } },
      plugins: { legend: { labels: { color: '#8892a4', font: { size: 11 } } } },
    },
  });
}

function renderEntityFanout(entities) {
  const el = document.getElementById('entity-fanout-list');
  if (!el || !entities.length) return;
  const max = entities[0].outgoing_edges || 1;
  el.innerHTML = entities.slice(0, 8).map(e => `
    <div style="margin-bottom:12px">
      <div style="display:flex;justify-content:space-between;margin-bottom:4px;font-size:12px">
        <span style="font-family:var(--font-mono);color:var(--text-primary)">${e.entity}</span>
        <span style="color:var(--text-muted)">${e.node_type} · ${e.outgoing_edges} edges</span>
      </div>
      <div class="score-bar-wrap">
        <div class="score-bar">
          <div class="score-bar-fill" style="width:${(e.outgoing_edges/max*100).toFixed(1)}%;background:var(--accent-green)"></div>
        </div>
        <span class="score-val">${e.outgoing_edges}</span>
      </div>
    </div>
  `).join('');
}

function chartDefaults({ xLabel = '', yLabel = '' } = {}) {
  return {
    responsive: true, maintainAspectRatio: false,
    plugins: {
      legend: { labels: { color: '#8892a4', font: { size: 11 } } },
      tooltip: { backgroundColor: 'rgba(8,12,24,0.95)', titleColor: '#e8eaf0', bodyColor: '#8892a4', borderColor: 'rgba(0,255,136,0.3)', borderWidth: 1 },
    },
    scales: {
      x: { ticks: { color: '#4a5568', maxTicksLimit: 8, font: { size: 10 } }, grid: { color: 'rgba(255,255,255,0.04)' }, title: { display: !!xLabel, text: xLabel, color: '#4a5568', font: { size: 10 } } },
      y: { ticks: { color: '#4a5568', font: { size: 10 } }, grid: { color: 'rgba(255,255,255,0.04)' }, title: { display: !!yLabel, text: yLabel, color: '#4a5568', font: { size: 10 } } },
    },
  };
}

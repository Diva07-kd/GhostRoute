/* ─────────────────────────────────────────────────
   GhostRoute — Metrics View
   Histograms, timelines, heatmaps, rule breakdown
   ───────────────────────────────────────────────── */

window.renderMetrics = async function(container) {
  container.innerHTML = `
    <div class="section-title">Detection Metrics</div>

    <div class="charts-grid" style="margin-bottom:16px">
      <div class="card">
        <div class="card-header"><span class="card-title">Anomaly Score Distribution (IF)</span></div>
        <div class="card-body">
          <div class="chart-wrap"><canvas id="chart-anomaly-hist"></canvas></div>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">Risk Score Distribution</span></div>
        <div class="card-body">
          <div class="chart-wrap"><canvas id="chart-risk-hist"></canvas></div>
        </div>
      </div>
    </div>

    <div class="card" style="margin-bottom:16px">
      <div class="card-header"><span class="card-title">Top Sigma Rule Matches</span></div>
      <div class="card-body">
        <div class="chart-wrap" style="height:300px"><canvas id="chart-rules"></canvas></div>
      </div>
    </div>

    <div class="card" style="margin-bottom:16px">
      <div class="card-header"><span class="card-title">Detection Activity Timeline</span></div>
      <div class="card-body">
        <div class="chart-wrap"><canvas id="chart-metrics-timeline"></canvas></div>
      </div>
    </div>

    <div class="card">
      <div class="card-header"><span class="card-title">Entity × Technique Activity (Top 20)</span></div>
      <div class="card-body" id="heatmap-container" style="overflow-x:auto">
        <div style="color:var(--text-muted);font-size:13px">Loading…</div>
      </div>
    </div>
  `;

  try {
    const data = await API.get('/metrics');
    renderAnomalyHist(data.anomaly_score_histogram);
    renderRiskHist(data.risk_score_histogram);
    renderRuleChart(data.top_rule_matches);
    renderMetricsTimeline(data.detection_timeline);
    renderHeatmap(data.technique_heatmap);
  } catch(e) {
    showToast('Failed to load metrics: ' + e.message, 'error');
  }
};

function renderAnomalyHist(bins) {
  const ctx = document.getElementById('chart-anomaly-hist');
  if (!ctx || !bins.length) return;
  new Chart(ctx, {
    type: 'bar',
    data: {
      labels: bins.map(b => b.bin_start.toFixed(2)),
      datasets: [{
        label: 'Events',
        data: bins.map(b => b.count),
        backgroundColor: 'rgba(255, 90, 54, 0.7)',
        borderRadius: 3,
      }],
    },
    options: metricsChartOpts('IF Score (lower = more anomalous)', 'Count'),
  });
}

function renderRiskHist(bins) {
  const ctx = document.getElementById('chart-risk-hist');
  if (!ctx || !bins.length) return;
  new Chart(ctx, {
    type: 'bar',
    data: {
      labels: bins.map(b => b.bin_start.toFixed(0)),
      datasets: [{
        label: 'Paths',
        data: bins.map(b => b.count),
        backgroundColor: bins.map(b => {
          const v = b.bin_start;
          if (v >= 85) return 'var(--accent-red)';
          if (v >= 60) return 'rgba(255, 90, 54, 0.8)';
          if (v >= 30) return 'var(--accent-amber)';
          return 'var(--accent-blue)';
        }),
        borderRadius: 3,
      }],
    },
    options: metricsChartOpts('Risk Score (0–100)', 'Paths'),
  });
}

function renderRuleChart(rules) {
  const ctx = document.getElementById('chart-rules');
  if (!ctx || !rules.length) return;
  new Chart(ctx, {
    type: 'bar',
    data: {
      labels: rules.map(r => r.rule_title.slice(0, 30) + (r.rule_title.length > 30 ? '…' : '')),
      datasets: [{
        label: 'Matches',
        data: rules.map(r => r.count),
        backgroundColor: 'rgba(255, 90, 54, 0.7)',
        borderRadius: 4,
      }],
    },
    options: {
      indexAxis: 'y',
      ...metricsChartOpts('Matches', 'Rule'),
      plugins: {
        ...metricsChartOpts('','').plugins,
        tooltip: {
          callbacks: {
            title: ctx => rules[ctx[0].dataIndex].rule_title,
            label: ctx => ` Matches: ${ctx.parsed.x}`,
            afterLabel: ctx => ` Technique: ${rules[ctx.dataIndex].technique}`,
          }
        }
      }
    },
  });
}

function renderMetricsTimeline(bins) {
  const ctx = document.getElementById('chart-metrics-timeline');
  if (!ctx || !bins.length) return;
  const labels = bins.map(b => b.hour.split('T')[1] || b.hour);
  new Chart(ctx, {
    type: 'line',
    data: {
      labels,
      datasets: [
        { label: 'Total Events', data: bins.map(b => b.event_count), borderColor: 'var(--accent-blue)', backgroundColor: 'rgba(46,134,222,0.03)', fill: true, tension: 0.4, pointRadius: 2 },
        { label: 'Flagged', data: bins.map(b => b.flagged_count), borderColor: 'var(--accent-red)', backgroundColor: 'rgba(255,56,56,0.02)', fill: true, tension: 0.4, pointRadius: 2 },
      ],
    },
    options: metricsChartOpts('Hour (UTC)', 'Count'),
  });
}

function renderHeatmap(data) {
  const el = document.getElementById('heatmap-container');
  if (!data.length) { el.innerHTML = '<div style="color:var(--text-muted)">No heatmap data.</div>'; return; }

  const entities = [...new Set(data.map(d => d.entity))].slice(0, 12);
  const techniques = [...new Set(data.map(d => d.technique))];
  const maxCount = Math.max(...data.map(d => d.count), 1);
  const lookup = Object.fromEntries(data.map(d => [`${d.entity}|${d.technique}`, d.count]));

  el.innerHTML = `
    <table style="border-collapse:collapse;font-size:11px;min-width:400px">
      <thead>
        <tr>
          <th style="padding:8px 12px;color:var(--text-muted);text-align:left;border-bottom:1px solid var(--border)">Entity</th>
          ${techniques.map(t => `<th style="padding:8px 10px;color:var(--text-muted);text-align:center;border-bottom:1px solid var(--border);font-family:var(--font-mono)">${t}</th>`).join('')}
        </tr>
      </thead>
      <tbody>
        ${entities.map(entity => `
          <tr>
            <td style="padding:8px 12px;font-family:var(--font-mono);color:var(--text-secondary);border-bottom:1px solid var(--border);white-space:nowrap">${entity}</td>
            ${techniques.map(tech => {
              const count = lookup[`${entity}|${tech}`] || 0;
              const intensity = count / maxCount;
              const bg = count ? `rgba(255,90,54,${0.08 + intensity * 0.55})` : 'transparent';
              return `<td style="padding:8px 10px;text-align:center;background:${bg};border:1px solid rgba(255,255,255,0.03);font-family:var(--font-mono);color:${count ? 'var(--text-primary)' : 'var(--text-muted)'}">${count || ''}</td>`;
            }).join('')}
          </tr>
        `).join('')}
      </tbody>
    </table>
  `;
}

function metricsChartOpts(xLabel = '', yLabel = '') {
  return {
    responsive: true, maintainAspectRatio: false,
    plugins: {
      legend: { labels: { color: 'var(--text-secondary)', font: { size: 11 } } },
      tooltip: { backgroundColor: 'var(--bg-secondary)', titleColor: 'var(--text-primary)', bodyColor: 'var(--text-secondary)', borderColor: 'var(--border-accent)', borderWidth: 1 },
    },
    scales: {
      x: { ticks: { color: 'var(--text-muted)', maxTicksLimit: 10, font: { size: 10 } }, grid: { color: 'rgba(255,255,255,0.04)' }, title: { display: !!xLabel, text: xLabel, color: 'var(--text-muted)', font: { size: 10 } } },
      y: { ticks: { color: 'var(--text-muted)', font: { size: 10 } }, grid: { color: 'rgba(255,255,255,0.04)' }, title: { display: !!yLabel, text: yLabel, color: 'var(--text-muted)', font: { size: 10 } } },
    },
  };
}

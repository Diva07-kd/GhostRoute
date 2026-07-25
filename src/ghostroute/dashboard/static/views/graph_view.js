/* ─────────────────────────────────────────────────
   GhostRoute — D3 Force-Directed Entity Graph View
   ───────────────────────────────────────────────── */

window.renderGraph = async function(container) {
  container.innerHTML = `
    <div class="section-title">Entity Interaction Graph</div>

    <div class="card" style="padding:16px;margin-bottom:16px">
      <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:12px">
        <label style="font-size:12px;color:var(--text-muted)">Filter edges:</label>
        <select class="filter-select" id="graph-edge-filter" onchange="applyGraphFilter()">
          <option value="all">All Edges</option>
          <option value="flagged">Flagged Only</option>
          <option value="agrees">Agrees (Consensus)</option>
          <option value="disagrees">Disagrees</option>
          <option value="anomaly_only">Anomaly Only</option>
        </select>
        <button class="btn-primary" onclick="resetGraphZoom()">Reset Zoom</button>
        <span style="font-size:12px;color:var(--text-muted)" id="graph-edge-count"></span>
      </div>
      <div id="graph-svg-container">
        <div style="display:flex;align-items:center;justify-content:center;height:100%;color:var(--text-muted);font-size:13px">
          Loading graph…
        </div>
      </div>
      <div class="graph-legend" id="graph-legend">
        <div class="legend-item"><div class="legend-dot" style="background:#00ff88"></div>Host</div>
        <div class="legend-item"><div class="legend-dot" style="background:#1e90ff"></div>User</div>
        <div class="legend-item"><div class="legend-dot" style="background:#a55eea"></div>Unknown</div>
        <div class="legend-item"><div class="legend-dot" style="background:rgba(255,255,255,0.15);border:1px solid rgba(0,255,136,0.4)"></div>Flagged Edge</div>
        <div class="legend-item"><div class="legend-dot" style="background:rgba(255,255,255,0.05);border:1px dashed rgba(255,255,255,0.2)"></div>Clean Edge</div>
      </div>
    </div>
  `;

  // Inject D3 tooltip
  const tooltip = document.createElement('div');
  tooltip.className = 'graph-tooltip';
  tooltip.id = 'graph-tooltip';
  document.body.appendChild(tooltip);

  try {
    const data = await API.get('/graph');
    renderD3Graph(data);
  } catch(e) {
    document.getElementById('graph-svg-container').innerHTML =
      `<div style="color:var(--accent-red);padding:32px;font-size:13px">Failed to load graph: ${e.message}</div>`;
  }
};

let _graphSim = null;
let _graphData = null;
let _graphSvg = null;
let _graphZoom = null;

window.applyGraphFilter = function() {
  if (!_graphData) return;
  const filter = document.getElementById('graph-edge-filter').value;
  renderD3Graph(_graphData, filter);
};

window.resetGraphZoom = function() {
  if (_graphSvg && _graphZoom) {
    _graphSvg.transition().duration(600).call(_graphZoom.transform, d3.zoomIdentity);
  }
};

function renderD3Graph(data, edgeFilter = 'all') {
  _graphData = data;
  if (_graphSim) _graphSim.stop();

  const container = document.getElementById('graph-svg-container');
  container.innerHTML = '';

  const W = container.clientWidth || 900;
  const H = 620;

  // Filter edges
  let edges = data.edges;
  if (edgeFilter === 'flagged') edges = edges.filter(e => e.is_flagged);
  else if (edgeFilter !== 'all') edges = edges.filter(e => e.ml_agreement === edgeFilter);

  // Get active node IDs
  const activeNodeIds = new Set();
  edges.forEach(e => { activeNodeIds.add(e.source); activeNodeIds.add(e.target); });
  const nodes = data.nodes.filter(n => activeNodeIds.has(n.id) || data.nodes.length < 30);

  document.getElementById('graph-edge-count').textContent =
    `${nodes.length} nodes · ${edges.length} edges`;

  const svg = d3.select(container).append('svg')
    .attr('width', W).attr('height', H)
    .style('display', 'block');

  _graphSvg = svg;

  // Zoom
  const zoomG = svg.append('g');
  _graphZoom = d3.zoom()
    .scaleExtent([0.1, 4])
    .on('zoom', ev => zoomG.attr('transform', ev.transform));
  svg.call(_graphZoom);

  // Arrow marker
  svg.append('defs').append('marker')
    .attr('id', 'arrowhead')
    .attr('viewBox', '-0 -5 10 10')
    .attr('refX', 20).attr('refY', 0)
    .attr('orient', 'auto').attr('markerWidth', 6).attr('markerHeight', 6)
    .append('path')
    .attr('d', 'M 0,-5 L 10,0 L 0,5')
    .attr('fill', 'rgba(255,90,54,0.4)');

  // Build sim
  const nodeMap = Object.fromEntries(nodes.map(n => [n.id, n]));
  const simEdges = edges.map(e => ({ ...e, source: e.source, target: e.target }));

  _graphSim = d3.forceSimulation(nodes)
    .force('link', d3.forceLink(simEdges).id(d => d.id).distance(90).strength(0.6))
    .force('charge', d3.forceManyBody().strength(-260))
    .force('center', d3.forceCenter(W / 2, H / 2))
    .force('collision', d3.forceCollide(28));

  // Edges
  const link = zoomG.append('g').selectAll('line')
    .data(simEdges).enter().append('line')
    .attr('stroke', d => {
      if (!d.is_flagged) return 'rgba(255,255,255,0.07)';
      const c = { agrees: '#ff5a36', disagrees: '#ff9f43', rule_only: '#2e86de', anomaly_only: '#8395a7' };
      return c[d.ml_agreement] || '#ff3838';
    })
    .attr('stroke-width', d => d.is_flagged ? 1.5 : 0.6)
    .attr('stroke-opacity', d => d.is_flagged ? 0.7 : 0.3)
    .attr('stroke-dasharray', d => d.is_flagged ? 'none' : '4,4')
    .attr('marker-end', d => d.is_flagged ? 'url(#arrowhead)' : 'none');

  // Nodes
  const nodeTypeColor = { host: '#ff5a36', user: '#2e86de', unknown: '#8395a7' };

  const node = zoomG.append('g').selectAll('g')
    .data(nodes).enter().append('g')
    .style('cursor', 'pointer')
    .call(d3.drag()
      .on('start', (ev, d) => { if (!ev.active) _graphSim.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
      .on('drag', (ev, d) => { d.fx = ev.x; d.fy = ev.y; })
      .on('end', (ev, d) => { if (!ev.active) _graphSim.alphaTarget(0); d.fx = null; d.fy = null; }));

  // Outer ring (glow)
  node.append('circle')
    .attr('r', 20)
    .attr('fill', 'none')
    .attr('stroke', d => (nodeTypeColor[d.node_type] || '#8892a4') + '30')
    .attr('stroke-width', 6);

  // Node circle
  node.append('circle')
    .attr('r', 14)
    .attr('fill', d => (nodeTypeColor[d.node_type] || '#8892a4') + '22')
    .attr('stroke', d => nodeTypeColor[d.node_type] || '#8892a4')
    .attr('stroke-width', 1.5);

  // Node label
  node.append('text')
    .text(d => d.id.split('.')[0].slice(0, 10))
    .attr('text-anchor', 'middle')
    .attr('dy', 28)
    .attr('fill', 'var(--text-secondary)')
    .attr('font-size', '9px')
    .attr('font-family', 'var(--font-mono)');

  // Tooltip
  const tt = document.getElementById('graph-tooltip');
  node
    .on('mouseover', (ev, d) => {
      tt.style.opacity = '1';
      tt.innerHTML = `
        <div style="color:var(--text-primary);font-weight:700;margin-bottom:4px">${d.id}</div>
        <div style="color:var(--text-secondary);font-size:11px">Type: ${d.node_type}</div>
        <div style="color:var(--text-secondary);font-size:11px">Out: ${d.out_degree} · In: ${d.in_degree}</div>
        <div style="color:var(--text-muted);font-size:10px;margin-top:4px">First: ${d.first_seen.slice(0,16)}</div>
      `;
    })
    .on('mousemove', ev => {
      tt.style.left = (ev.pageX + 14) + 'px';
      tt.style.top = (ev.pageY - 10) + 'px';
    })
    .on('mouseout', () => { tt.style.opacity = '0'; });

  _graphSim.on('tick', () => {
    link
      .attr('x1', d => d.source.x).attr('y1', d => d.source.y)
      .attr('x2', d => d.target.x).attr('y2', d => d.target.y);
    node.attr('transform', d => `translate(${d.x},${d.y})`);
  });
}

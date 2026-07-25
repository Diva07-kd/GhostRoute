/**
 * GhostRoute — Vector DB Attack Similarity View
 */

async function renderVectorsView() {
  const container = document.getElementById("view-vectors");
  if (!container) return;

  container.innerHTML = `
    <div class="view-header">
      <div>
        <h1 class="view-title">Vector Database & Attack Similarity Engine</h1>
        <p class="view-subtitle">High-dimensional 32-dim context embeddings similarity search ($k$-NN)</p>
      </div>
    </div>
    <div class="card card-full" style="margin-bottom: 20px; padding: 20px;">
      <h3 style="font-family: var(--font-sans); font-size: 14px; font-weight: 600; color: var(--text-primary); text-transform: uppercase; letter-spacing: 0.05em;">k-Nearest Neighbors Incident Lookup</h3>
      <div class="search-form" style="display: flex; gap: 10px; margin-top: 15px;">
        <input type="text" id="vector-query-input" placeholder="Query event ID or 32-dim vector embedding..." class="input-text" style="flex: 1; padding: 10px 14px; border-radius: var(--radius-md); background: var(--bg-secondary); border: 1px solid var(--border); color: var(--text-primary); outline: none; font-family: var(--font-mono); font-size: 12px;" />
        <button class="btn-primary" onclick="executeVectorSearch()">Execute k-NN Search</button>
      </div>
    </div>
    <div class="card card-full" style="padding: 20px;">
      <h3 style="font-family: var(--font-sans); font-size: 14px; font-weight: 600; color: var(--text-primary); text-transform: uppercase; letter-spacing: 0.05em;">Similar Historical Attack Candidates</h3>
      <div id="vector-results-list" style="margin-top: 15px;">
        <div class="loading-state" style="color:var(--text-muted); font-size:12px;">Loading Vector Store similarity index...</div>
      </div>
    </div>
  `;

  executeVectorSearch();
}

async function executeVectorSearch() {
  const resultsEl = document.getElementById("vector-results-list");
  if (!resultsEl) return;

  try {
    const res = await fetch("/api/v1/vector-search?top_k=5&min_similarity=0.3");
    const data = await res.json();

    if (!data.results || data.results.length === 0) {
      resultsEl.innerHTML = `<div class="text-muted" style="color:var(--text-muted); font-size:12px; font-family:var(--font-sans);">No historical attack candidates matched similarity threshold.</div>`;
      return;
    }

    let html = `<div class="vector-results-grid" style="display: grid; gap: 12px;">`;
    data.results.forEach((item, idx) => {
      const simPct = (item.similarity * 100).toFixed(1);
      html += `
        <div class="vector-item-card" style="background: var(--bg-secondary); border: 1px solid var(--border); padding: 14px 18px; border-radius: var(--radius-lg); display: flex; justify-content: space-between; align-items: center; transition: all var(--transition);">
          <div>
            <div style="font-weight: 700; color: var(--accent-green); margin-bottom: 4px; font-family: var(--font-mono); font-size: 13px;">Candidate #${idx + 1}: ${item.event_id}</div>
            <div style="font-size: 11px; color: var(--text-secondary); font-family: var(--font-sans);">Matched via Cosine Similarity on TabTransformer 32-dim Latent Space</div>
          </div>
          <div style="text-align: right;">
            <div style="font-size: 20px; font-weight: 700; color: ${item.similarity >= 0.8 ? 'var(--accent-green)' : 'var(--accent-amber)'}; font-family: var(--font-mono);">${simPct}%</div>
            <div style="font-size: 10px; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.05em; font-family: var(--font-sans);">Similarity</div>
          </div>
        </div>
      `;
    });
    html += `</div>`;
    resultsEl.innerHTML = html;

  } catch (err) {
    console.error("Failed vector search:", err);
  }
}

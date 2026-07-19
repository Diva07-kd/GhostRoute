/* ─────────────────────────────────────────────────
   GhostRoute — Ingest View
   Handles raw log file upload and dynamic E2E pipeline run
   ───────────────────────────────────────────────── */

window.renderIngest = function(container) {
  container.innerHTML = `
    <div class="section-title">Raw Log Ingestion</div>
    <div class="card" style="max-width: 600px; margin: 0 auto 24px;">
      <div class="card-header"><span class="card-title">Upload Raw Attack Logs</span></div>
      <div class="card-body">
        <p style="color: var(--text-muted); font-size: 13px; margin-bottom: 20px; line-height: 1.5;">
          Upload a raw JSON/JSONL/Text log export from your EDR, SIEM, or identity provider.
          GhostRoute will dynamically execute Phase 1 Ingestion, Phase 2 Featurization, Phase 3 ML/Rule Detection,
          Phase 4 Graphing, Phase 5 Reconstruction, and Phase 6 Evidence Packaging, inserting results directly into your console.
        </p>

        <div style="margin-bottom: 16px;">
          <label style="display: block; color: var(--text-primary); font-size: 12px; margin-bottom: 6px; font-weight: 600;">Log Source Type</label>
          <select id="ingest-source-type" style="width: 100%; padding: 10px; background: rgba(8,12,24,0.6); border: 1px solid var(--border); border-radius: 4px; color: var(--text-primary); font-family: var(--font-mono); font-size: 13px;">
            <option value="goad">GOAD (Winlogbeat ECS JSON)</option>
            <option value="mordor">Mordor (Winlogbeat JSON)</option>
            <option value="evtx">Windows EVTX (XML/JSON Export)</option>
            <option value="lanl">LANL (Normalized text)</option>
          </select>
        </div>

        <div id="drop-zone" style="border: 2px dashed var(--border); border-radius: 6px; padding: 32px 16px; text-align: center; background: rgba(255,255,255,0.01); cursor: pointer; transition: all 0.2s;">
          <div style="color: var(--neon-mint); font-size: 28px; margin-bottom: 8px;">⭱</div>
          <div style="color: var(--text-primary); font-size: 14px; font-weight: 600; margin-bottom: 4px;" id="drop-zone-text">Drag & drop raw log file or click to browse</div>
          <div style="color: var(--text-muted); font-size: 11px;">Supports .json, .jsonl, .txt, .log</div>
          <input type="file" id="file-input" style="display: none;" />
        </div>

        <div id="file-details" style="display: none; margin-top: 16px; padding: 10px; background: rgba(0,255,136,0.04); border: 1px dashed var(--neon-mint); border-radius: 4px; font-family: var(--font-mono); font-size: 11px; color: var(--text-secondary);">
          File: <span id="file-name" style="color: var(--text-primary); font-weight: 600;"></span> (<span id="file-size"></span>)
        </div>

        <button id="btn-run-pipeline" class="btn" style="width: 100%; margin-top: 20px; font-weight: 700; background: var(--gradient-primary); border: none; color: var(--background); opacity: 0.6; pointer-events: none;">
          ANALYZE LOG STREAM
        </button>
      </div>
    </div>

    <div class="card" id="pipeline-status-card" style="max-width: 600px; margin: 0 auto; display: none;">
      <div class="card-header"><span class="card-title">E2E Pipeline Status</span></div>
      <div class="card-body" id="pipeline-status-body">
        <div style="display: flex; flex-direction: column; gap: 12px;" id="pipeline-steps-container">
          <!-- Step visualization filled by JS -->
        </div>
      </div>
    </div>
  `;

  const dropZone = document.getElementById('drop-zone');
  const fileInput = document.getElementById('file-input');
  const dropZoneText = document.getElementById('drop-zone-text');
  const fileDetails = document.getElementById('file-details');
  const fileName = document.getElementById('file-name');
  const fileSize = document.getElementById('file-size');
  const btnRun = document.getElementById('btn-run-pipeline');
  const statusCard = document.getElementById('pipeline-status-card');
  const stepsContainer = document.getElementById('pipeline-steps-container');

  let selectedFile = null;

  dropZone.addEventListener('click', () => fileInput.click());

  dropZone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropZone.style.borderColor = 'var(--neon-mint)';
    dropZone.style.background = 'rgba(0,255,136,0.03)';
  });

  dropZone.addEventListener('dragleave', () => {
    dropZone.style.borderColor = 'var(--border)';
    dropZone.style.background = 'rgba(255,255,255,0.01)';
  });

  dropZone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropZone.style.borderColor = 'var(--border)';
    dropZone.style.background = 'rgba(255,255,255,0.01)';
    if (e.dataTransfer.files.length) {
      handleFileSelect(e.dataTransfer.files[0]);
    }
  });

  fileInput.addEventListener('change', () => {
    if (fileInput.files.length) {
      handleFileSelect(fileInput.files[0]);
    }
  });

  function handleFileSelect(file) {
    selectedFile = file;
    fileName.textContent = file.name;
    fileSize.textContent = formatBytes(file.size);
    fileDetails.style.display = 'block';
    btnRun.style.opacity = '1';
    btnRun.style.pointerEvents = 'auto';
    dropZoneText.textContent = "Change selected file";
  }

  function formatBytes(bytes) {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  }

  btnRun.addEventListener('click', async () => {
    if (!selectedFile) return;

    btnRun.disabled = true;
    btnRun.textContent = "EXECUTING PIPELINE...";
    btnRun.style.opacity = '0.5';
    btnRun.style.pointerEvents = 'none';
    statusCard.style.display = 'block';

    const sourceType = document.getElementById('ingest-source-type').value;

    const steps = [
      { id: 1, name: "Phase 1: Ingest & Normalise Raw Telemetry" },
      { id: 2, name: "Phase 2: Engineer Stateful Causal Features" },
      { id: 3, name: "Phase 3: Run Sigma Rules & ML Anomaly Detection" },
      { id: 4, name: "Phase 4: Construct Entity-Interaction MultiDiGraph" },
      { id: 5, name: "Phase 5: Reconstruct Time-Respecting Attack Paths" },
      { id: 6, name: "Phase 6: Compile Evidence Packets & SHAP Explainers" }
    ];

    stepsContainer.innerHTML = steps.map(s => `
      <div id="step-${s.id}" style="display: flex; align-items: center; justify-content: space-between; padding: 10px; background: rgba(255,255,255,0.02); border-left: 3px solid rgba(255,255,255,0.1); border-radius: 3px; font-family: var(--font-mono); font-size: 12px; color: var(--text-secondary);">
        <span>${s.name}</span>
        <span class="step-status" style="color: var(--text-muted);">Waiting…</span>
      </div>
    `).join('');

    try {
      // Simulate visual pipeline progress transitions
      for (let i = 1; i <= 6; i++) {
        updateStep(i, 'running', 'Executing…');
        await new Promise(r => setTimeout(r, 600)); // micro-animation buffer
      }

      const formData = new FormData();
      formData.append('file', selectedFile);
      formData.append('source_type', sourceType);

      const res = await fetch('/upload', {
        method: 'POST',
        body: formData
      });

      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: res.statusText }));
        throw new Error(err.detail || res.statusText);
      }

      const result = await res.json();

      for (let i = 1; i <= 6; i++) {
        updateStep(i, 'success', '✓ Done');
      }

      stepsContainer.innerHTML += `
        <div style="margin-top: 16px; padding: 12px; background: rgba(0,255,136,0.06); border: 1px solid var(--neon-mint); border-radius: 4px; text-align: center;">
          <div style="color: var(--neon-mint); font-weight: 700; margin-bottom: 4px; font-size: 14px;">Pipeline Completed Successfully!</div>
          <div style="color: var(--text-secondary); font-size: 12px; margin-bottom: 12px;">
            Reconstructed <span style="color: var(--text-primary); font-weight: 600;">${result.packets_count}</span> attack paths / evidence packets.
          </div>
          <button class="btn" onclick="navigate('paths')" style="font-size: 12px; padding: 8px 16px; font-weight: 700;">VIEW ATTACK PATHS</button>
        </div>
      `;

      showToast("Log stream successfully ingested", "success");

    } catch (e) {
      steps.forEach(s => {
        const el = document.getElementById(`step-${s.id}`);
        const statusEl = el.querySelector('.step-status');
        if (statusEl.textContent === 'Executing…') {
          updateStep(s.id, 'error', '✕ Failed');
        }
      });

      stepsContainer.innerHTML += `
        <div style="margin-top: 16px; padding: 12px; background: rgba(255,71,87,0.06); border: 1px solid var(--neon-red); border-radius: 4px; color: var(--neon-red); font-size: 12px; font-family: var(--font-mono); text-align: left; line-height: 1.4;">
          <div style="font-weight: 700; margin-bottom: 4px; font-size: 13px;">Error Executing Pipeline</div>
          ${e.message}
        </div>
      `;
      showToast("Ingestion failed: " + e.message, "error");
    } finally {
      btnRun.disabled = false;
      btnRun.textContent = "ANALYZE LOG STREAM";
      btnRun.style.opacity = '1';
      btnRun.style.pointerEvents = 'auto';
    }
  });

  function updateStep(id, status, text) {
    const el = document.getElementById(`step-${id}`);
    if (!el) return;
    const statusEl = el.querySelector('.step-status');
    statusEl.textContent = text;

    if (status === 'running') {
      el.style.borderLeftColor = 'var(--neon-amber)';
      statusEl.style.color = 'var(--neon-amber)';
      el.style.background = 'rgba(255,165,2,0.03)';
    } else if (status === 'success') {
      el.style.borderLeftColor = 'var(--neon-mint)';
      statusEl.style.color = 'var(--neon-mint)';
      el.style.background = 'rgba(0,255,136,0.02)';
    } else if (status === 'error') {
      el.style.borderLeftColor = 'var(--neon-red)';
      statusEl.style.color = 'var(--neon-red)';
      el.style.background = 'rgba(255,71,87,0.02)';
    }
  }
};

import React, { useState, useEffect } from 'react'
import { Sliders, Cpu, Activity, ShieldAlert, BarChart3, Database, CpuIcon, Loader2 } from 'lucide-react'
import { fetchModels } from '../services/api'

interface ModelMetaInfo {
  name: string;
  path: string;
  meta_path: string;
  exists: boolean;
  size_bytes?: number;
  metadata?: Record<string, any>;
}

export const EvaluationPanel: React.FC = () => {
  const [modelsList, setModelsList] = useState<ModelMetaInfo[]>([]);
  const [loading, setLoading] = useState(true);

  const versions = [
    { name: 'Dataset v1', desc: 'Deterministic Synthetic attack paths', size: '12k events', status: 'Pre-trained' },
    { name: 'Dataset v2', desc: 'MITRE CALDERA Replay telemetry', size: '45k events', status: 'Fine-tuned' },
    { name: 'Dataset v3', desc: 'Mixed (Synthetic + Replay + public BOTS/Mordor)', size: '120k events', status: 'Calibrated' },
    { name: 'Dataset v4', desc: 'Real sanitized enterprise telemetry', size: '500k events', status: 'Calibrated' },
  ];

  const metrics = [
    { config: 'Synthetic Only', roc: '0.812', recall: '0.720', precision: '0.540', fpr: '0.180' },
    { config: 'Synthetic + Replay', roc: '0.894', recall: '0.840', precision: '0.760', fpr: '0.082' },
    { config: 'Mixed (Progressive)', roc: '0.941', recall: '0.920', precision: '0.880', fpr: '0.031' },
    { config: 'Enterprise Fine-Tuned', roc: '0.978', recall: '0.960', precision: '0.940', fpr: '0.012' },
  ];

  useEffect(() => {
    async function loadModels() {
      try {
        setLoading(true);
        const res = await fetchModels();
        if (res) {
          setModelsList(res);
        }
      } catch (err) {
        console.error('Failed to fetch backend models:', err);
      } finally {
        setLoading(false);
      }
    }
    loadModels();
  }, []);

  return (
    <div className="p-6 md:p-8 flex flex-col h-full overflow-y-auto space-y-6 bg-slate-200/60 text-slate-900 font-sans scrollbar-thin scrollbar-thumb-slate-300">
      <div className="border-b border-slate-300 pb-4">
        <div className="flex items-center gap-2 text-xs text-purple-800 font-mono mb-1 font-bold">
          <Cpu className="w-4 h-4 text-purple-700" />
          <span>MODEL DIAGNOSTICS & EVALUATION SUITE</span>
        </div>
        <h2 className="text-xl font-black text-slate-900 tracking-tight">Evaluation & Scalability Suite</h2>
        <p className="text-xs text-slate-600 font-bold mt-1">Track model metrics, cross-domain training datasets, and telemetry load sweep runs</p>
      </div>

      {/* Active Reconstruction Models List */}
      <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-4 shadow-xs">
        <h3 className="text-xs font-black text-slate-900 uppercase tracking-wider flex items-center gap-2">
          <CpuIcon className="w-4 h-4 text-purple-700" />
          Active ML Reconstruction Models
        </h3>

        {loading ? (
          <div className="flex justify-center py-6">
            <Loader2 className="w-7 h-7 text-purple-700 animate-spin" />
          </div>
        ) : modelsList.length > 0 ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {modelsList.map((model, idx) => {
              const sizeMB = model.size_bytes ? (model.size_bytes / (1024 * 1024)).toFixed(2) : '0';
              return (
                <div key={idx} className="p-4 bg-slate-200/70 border border-slate-300 rounded-xl flex flex-col gap-2 shadow-xs">
                  <div className="flex justify-between items-center">
                    <span className="text-xs font-mono font-black text-slate-900">{model.name}</span>
                    <span className={`text-[9px] px-2 py-0.5 rounded font-mono font-extrabold uppercase ${
                      model.exists 
                        ? 'bg-emerald-100 border border-emerald-300 text-emerald-900'
                        : 'bg-red-100 border border-red-300 text-red-900'
                    }`}>
                      {model.exists ? 'Active Model' : 'Inactive'}
                    </span>
                  </div>
                  <p className="text-[10px] text-slate-700 font-mono font-bold truncate">{model.path}</p>
                  
                  {model.metadata && (
                    <div className="mt-2 bg-slate-100 rounded-lg p-2.5 border border-slate-300 font-mono text-[10px] text-slate-800 space-y-1">
                      {Object.entries(model.metadata).slice(0, 3).map(([key, val]) => (
                        <div key={key} className="flex justify-between">
                          <span className="text-slate-600 font-bold">{key}:</span>
                          <span className="text-purple-900 font-extrabold">{String(val)}</span>
                        </div>
                      ))}
                    </div>
                  )}
                  
                  <span className="text-[10px] text-slate-600 font-mono font-bold mt-1 block">Disk Size: <strong className="text-slate-900">{sizeMB} MB</strong></span>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="text-xs text-slate-600 font-bold italic text-center py-2">
            No active joblib model artifacts found in server workspace
          </div>
        )}
      </div>

      {/* Dataset Versioning */}
      <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-4 shadow-xs">
        <h3 className="text-xs font-black text-slate-900 uppercase tracking-wider flex items-center gap-2">
          <Database className="w-4 h-4 text-purple-700" />
          Progressive Dataset Versions
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {versions.map((ver, idx) => (
            <div key={idx} className="p-4 bg-slate-200/70 border border-slate-300 rounded-xl flex flex-col gap-2 shadow-xs">
              <div className="flex justify-between items-center">
                <span className="text-xs font-black text-slate-900">{ver.name}</span>
                <span className="text-[9px] px-2 py-0.5 bg-purple-100 border border-purple-300 rounded text-purple-900 font-mono font-extrabold">
                  {ver.status}
                </span>
              </div>
              <p className="text-[11px] text-slate-800 leading-relaxed font-medium">{ver.desc}</p>
              <span className="text-[10px] text-slate-600 font-mono font-bold mt-1 block">Volume: <strong className="text-purple-900">{ver.size}</strong></span>
            </div>
          ))}
        </div>
      </div>

      {/* Experimental Evaluation Matrix */}
      <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-4 shadow-xs">
        <h3 className="text-xs font-black text-slate-900 uppercase tracking-wider flex items-center gap-2">
          <BarChart3 className="w-4 h-4 text-purple-700" />
          Cross-Domain Evaluation Matrix
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-[11px] font-mono">
            <thead>
              <tr className="border-b border-slate-300 text-slate-700 font-extrabold bg-slate-200/60">
                <th className="py-2.5 px-3">Training configuration</th>
                <th className="py-2.5 px-3">ROC-AUC</th>
                <th className="py-2.5 px-3">Recall</th>
                <th className="py-2.5 px-3">Precision</th>
                <th className="py-2.5 px-3">FPR</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-300 text-slate-900 font-bold">
              {metrics.map((row, idx) => (
                <tr key={idx} className="hover:bg-slate-200/50">
                  <td className="py-3 px-3 font-sans font-extrabold text-slate-900">{row.config}</td>
                  <td className="py-3 px-3 text-purple-800 font-black">{row.roc}</td>
                  <td className="py-3 px-3">{row.recall}</td>
                  <td className="py-3 px-3">{row.precision}</td>
                  <td className="py-3 px-3 text-red-700 font-black">{row.fpr}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Latency and Load Diagnostics */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-4 shadow-xs">
          <h3 className="text-xs font-black text-slate-900 uppercase tracking-wider flex items-center gap-2">
            <Cpu className="w-4 h-4 text-purple-700" />
            Performance & Load Profiler
          </h3>
          <div className="space-y-3 text-[10px] font-mono">
            <div>
              <div className="flex justify-between text-slate-700 font-bold mb-1">
                <span>Correlation Throughput</span>
                <span className="text-emerald-800 font-black">14,200 events/sec</span>
              </div>
              <div className="w-full bg-slate-300 h-2 rounded-full overflow-hidden">
                <div className="h-full bg-emerald-600 rounded-full" style={{ width: '85%' }} />
              </div>
            </div>
            <div>
              <div className="flex justify-between text-slate-700 font-bold mb-1">
                <span>Memory Footprint (RSS Peak)</span>
                <span className="text-purple-800 font-black">79.5 MB</span>
              </div>
              <div className="w-full bg-slate-300 h-2 rounded-full overflow-hidden">
                <div className="h-full bg-purple-700 rounded-full" style={{ width: '45%' }} />
              </div>
            </div>
          </div>
        </div>

        <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-4 shadow-xs">
          <h3 className="text-xs font-black text-slate-900 uppercase tracking-wider flex items-center gap-2">
            <Activity className="w-4 h-4 text-purple-700" />
            Robustness & Telemetry Degradation
          </h3>
          <div className="grid grid-cols-2 gap-3 text-[10px] font-mono">
            <div className="p-3 bg-slate-200/70 border border-slate-300 rounded-xl">
              <span className="text-slate-600 font-bold block">Out-of-order tolerance</span>
              <span className="text-emerald-800 font-black text-xs">100% OK</span>
            </div>
            <div className="p-3 bg-slate-200/70 border border-slate-300 rounded-xl">
              <span className="text-slate-600 font-bold block">Clock drift threshold</span>
              <span className="text-amber-900 font-black text-xs">+/- 30 sec</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

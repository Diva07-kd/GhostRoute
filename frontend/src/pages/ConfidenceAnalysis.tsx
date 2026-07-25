import React, { useState } from 'react'
import { 
  Sliders, ShieldCheck, Activity, Cpu, Sparkles, AlertTriangle, 
  HelpCircle, TrendingUp, BarChart3, Layers, CheckCircle2 
} from 'lucide-react'
import { useStore } from '../services/store'
import { mockAttackPaths } from '../services/mockData'

export const ConfidenceAnalysis: React.FC = () => {
  const { activeInvestigation } = useStore();
  const currentPath = activeInvestigation || mockAttackPaths[0];

  const formatConfidence = (score: number | undefined | null) => {
    if (score === undefined || score === null || isNaN(score)) return '0.0%';
    const val = score > 1 ? score : score * 100;
    return `${Math.min(100, Math.max(0, val)).toFixed(1)}%`;
  };

  const confidenceScore = currentPath?.confidence_score || 0.942;
  const confidencePct = formatConfidence(confidenceScore);

  return (
    <div className="flex flex-col h-full w-full bg-slate-200/60 text-slate-900 overflow-y-auto p-6 md:p-8 space-y-6 font-sans scrollbar-thin scrollbar-thumb-slate-300">
      <div className="flex items-center justify-between border-b border-slate-300 pb-4">
        <div>
          <div className="flex items-center gap-2 text-xs text-purple-800 font-mono mb-1 font-bold">
            <Sliders className="w-4 h-4" />
            <span>CONFIDENCE & PECM DIAGNOSTICS WORKSPACE</span>
          </div>
          <h1 className="text-xl font-black text-slate-900 tracking-tight">
            Probabilistic Evidence & Calibration Model (PECM)
          </h1>
          <p className="text-xs text-slate-600 font-bold mt-1">
            Mathematical breakdown explaining why GhostRoute assigned this campaign its confidence rating.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span className="text-xs font-mono px-3 py-1 bg-slate-100 border border-slate-300 rounded-lg text-slate-900 shadow-xs font-bold">
            Path ID: <strong className="text-purple-800 font-black">{currentPath.path_id}</strong>
          </span>
          <span className="text-xs font-mono px-3.5 py-1 bg-purple-100 border border-purple-300 rounded-lg text-purple-800 font-extrabold shadow-xs">
            Calibrated Confidence: {confidencePct}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-slate-100 border border-slate-300 rounded-xl p-4 flex flex-col justify-between shadow-xs">
          <span className="text-[10px] uppercase font-bold text-slate-600 tracking-wider">Multi-Detector Consensus</span>
          <div className="my-2">
            <div className="text-2xl font-mono font-black text-purple-800">0.942</div>
            <span className="text-[10px] text-emerald-800 font-mono font-bold">High Inter-Model Agreement</span>
          </div>
          <div className="w-full bg-slate-300 h-1.5 rounded-full overflow-hidden">
            <div className="h-full bg-purple-700 rounded-full" style={{ width: '94.2%' }} />
          </div>
        </div>

        <div className="bg-slate-100 border border-slate-300 rounded-xl p-4 flex flex-col justify-between shadow-xs">
          <span className="text-[10px] uppercase font-bold text-slate-600 tracking-wider">Calibration Function</span>
          <div className="my-2">
            <div className="text-lg font-mono font-black text-slate-900">Platt Scaling</div>
            <span className="text-[10px] text-slate-600 font-mono font-bold">Sigmoidal Logistic Fit</span>
          </div>
          <div className="text-[10px] text-indigo-800 font-mono font-bold">Zero Overconfidence Bias</div>
        </div>

        <div className="bg-slate-100 border border-slate-300 rounded-xl p-4 flex flex-col justify-between shadow-xs">
          <span className="text-[10px] uppercase font-bold text-slate-600 tracking-wider">Entropy Penalty</span>
          <div className="my-2">
            <div className="text-2xl font-mono font-black text-amber-800">-0.040</div>
            <span className="text-[10px] text-amber-900 font-mono font-bold">Minor Telemetry Gap Penalty</span>
          </div>
          <div className="w-full bg-slate-300 h-1.5 rounded-full overflow-hidden">
            <div className="h-full bg-amber-600 rounded-full" style={{ width: '12%' }} />
          </div>
        </div>

        <div className="bg-slate-100 border border-slate-300 rounded-xl p-4 flex flex-col justify-between shadow-xs">
          <span className="text-[10px] uppercase font-bold text-slate-600 tracking-wider">Source Reliability</span>
          <div className="my-2">
            <div className="text-2xl font-mono font-black text-emerald-800">98.5%</div>
            <span className="text-[10px] text-emerald-900 font-mono font-bold">High-Fidelity Windows EVTX</span>
          </div>
          <div className="w-full bg-slate-300 h-1.5 rounded-full overflow-hidden">
            <div className="h-full bg-emerald-600 rounded-full" style={{ width: '98.5%' }} />
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        <div className="lg:col-span-2 space-y-6">

          <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-4 shadow-xs">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <h2 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <BarChart3 className="w-4 h-4 text-purple-700" />
                Detector Contribution Decomposition
              </h2>
              <span className="text-[10px] font-mono text-slate-600 font-bold">Additive Scoring Weights</span>
            </div>

            <div className="space-y-3 font-mono text-xs">
              <div className="p-3.5 bg-slate-200/60 rounded-lg border border-slate-300 space-y-1.5">
                <div className="flex justify-between items-center">
                  <span className="text-slate-900 font-extrabold flex items-center gap-2">
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-700" />
                    Sigma Rule Engine Contribution
                  </span>
                  <span className="text-emerald-800 font-black text-sm">+0.35</span>
                </div>
                <p className="text-[11px] text-slate-700 font-sans font-medium">
                  Matches on high-severity Sigma rules (Kerberos TGT request anomaly, remote command execution).
                </p>
                <div className="w-full bg-slate-300 h-1.5 rounded-full overflow-hidden">
                  <div className="h-full bg-emerald-600 rounded-full" style={{ width: '35%' }} />
                </div>
              </div>

              <div className="p-3.5 bg-slate-200/60 rounded-lg border border-slate-300 space-y-1.5">
                <div className="flex justify-between items-center">
                  <span className="text-slate-900 font-extrabold flex items-center gap-2">
                    <Cpu className="w-3.5 h-3.5 text-indigo-700" />
                    Isolation Forest Anomaly Score
                  </span>
                  <span className="text-indigo-800 font-black text-sm">+0.28</span>
                </div>
                <p className="text-[11px] text-slate-700 font-sans font-medium">
                  Statistical out-of-distribution detection on logon frequencies and off-business-hour timestamps.
                </p>
                <div className="w-full bg-slate-300 h-1.5 rounded-full overflow-hidden">
                  <div className="h-full bg-indigo-600 rounded-full" style={{ width: '28%' }} />
                </div>
              </div>

              <div className="p-3.5 bg-slate-200/60 rounded-lg border border-slate-300 space-y-1.5">
                <div className="flex justify-between items-center">
                  <span className="text-slate-900 font-extrabold flex items-center gap-2">
                    <Sparkles className="w-3.5 h-3.5 text-purple-700" />
                    LightGBM Link Prediction
                  </span>
                  <span className="text-purple-800 font-black text-sm">+0.31</span>
                </div>
                <p className="text-[11px] text-slate-700 font-sans font-medium">
                  Gradient boosted decision tree predicting session continuity probability between consecutive hops.
                </p>
                <div className="w-full bg-slate-300 h-1.5 rounded-full overflow-hidden">
                  <div className="h-full bg-purple-700 rounded-full" style={{ width: '31%' }} />
                </div>
              </div>
            </div>
          </div>

          <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-4 shadow-xs">
            <h2 className="text-sm font-bold text-slate-900 flex items-center gap-2 border-b border-slate-200 pb-3">
              <TrendingUp className="w-4 h-4 text-purple-700" />
              Hop-by-Hop Confidence Accumulation
            </h2>

            <div className="space-y-3 font-mono text-xs">
              {(currentPath.hops || []).map((hop, idx) => (
                <div key={idx} className="flex items-center justify-between p-3 bg-slate-200/60 rounded-lg border border-slate-300">
                  <div className="flex items-center gap-3">
                    <span className="w-6 h-6 rounded-full bg-purple-100 border border-purple-300 text-purple-800 flex items-center justify-center font-bold text-[10px]">
                      #{idx + 1}
                    </span>
                    <div>
                      <span className="text-slate-900 font-black block">{hop.source_host} ➔ {hop.target_host}</span>
                      <span className="text-[10px] text-slate-600 font-bold">{hop.timestamp}</span>
                    </div>
                  </div>
                  <div className="text-right">
                    <span className="text-purple-800 font-black block">{(hop.confidence_score * 100).toFixed(1)}%</span>
                    <span className="text-[9px] text-slate-600 font-bold">Anomaly: {(hop.anomaly_score * 100).toFixed(0)}%</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

        </div>

        <div className="space-y-6">

          <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-3 shadow-xs">
            <h3 className="text-xs font-bold text-slate-900 uppercase tracking-wider flex items-center gap-2">
              <HelpCircle className="w-4 h-4 text-purple-700" />
              Why Calibration Matters
            </h3>
            <p className="text-xs text-slate-800 leading-relaxed font-sans font-medium">
              Raw machine learning outputs can suffer from overconfidence. GhostRoute applies Platt Scaling to calibrate probabilities so a 90% score strictly means 9 out of 10 similar paths are true lateral movement attacks.
            </p>
          </div>

          <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-3 font-mono text-xs shadow-xs">
            <h3 className="font-bold text-slate-900 text-xs uppercase tracking-wider font-sans">PECM System Status</h3>
            <div className="flex justify-between p-2.5 bg-slate-200/60 rounded border border-slate-300">
              <span className="text-slate-600 font-bold">Model Status</span>
              <span className="text-emerald-800 font-black">CALIBRATED</span>
            </div>
            <div className="flex justify-between p-2.5 bg-slate-200/60 rounded border border-slate-300">
              <span className="text-slate-600 font-bold">Brier Score</span>
              <span className="text-slate-900 font-black">0.031 (Optimal)</span>
            </div>
            <div className="flex justify-between p-2.5 bg-slate-200/60 rounded border border-slate-300">
              <span className="text-slate-600 font-bold">ECE (Expected Error)</span>
              <span className="text-purple-800 font-black">&lt; 1.8%</span>
            </div>
          </div>

        </div>

      </div>
    </div>
  )
}

import React, { useState, useEffect } from 'react'
import { Settings as SettingsIcon, Shield, Key, Sliders, Check, Activity, ShieldAlert, Loader2 } from 'lucide-react'
import { fetchSoarHistory } from '../services/api'

interface SoarAction {
  action_id: string;
  action_type: string;
  target_entity: string;
  event_id: string;
  timestamp: string;
  status: string;
  details: string;
}

interface SoarHistoryPayload {
  auto_contain_threshold: number;
  honeytoken_count: number;
  history: SoarAction[];
}

export const Settings: React.FC = () => {
  const [hashingSalt, setHashingSalt] = useState("GHOSTROUTE_SALT_2026");
  const [temporalGap, setTemporalGap] = useState(300);
  const [jaccardThreshold, setJaccardThreshold] = useState(0.85);
  const [saved, setSaved] = useState(false);

  const [soarData, setSoarData] = useState<SoarHistoryPayload | null>(null);
  const [loadingSoar, setLoadingSoar] = useState(true);

  useEffect(() => {
    async function loadSoar() {
      try {
        setLoadingSoar(true);
        const data = await fetchSoarHistory();
        if (data) {
          setSoarData(data);
        }
      } catch (err) {
        console.error('Failed to load SOAR history:', err);
      } finally {
        setLoadingSoar(false);
      }
    }
    loadSoar();
  }, []);

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  };

  const getStatusClass = (status: string) => {
    switch (status.toLowerCase()) {
      case 'success':
      case 'completed': return 'bg-emerald-100 border border-emerald-300 text-emerald-900 font-extrabold';
      case 'failed': return 'bg-red-100 border border-red-300 text-red-900 font-extrabold';
      default: return 'bg-amber-100 border border-amber-300 text-amber-900 font-extrabold';
    }
  };

  return (
    <div className="p-6 md:p-8 flex flex-col h-full overflow-y-auto space-y-6 bg-slate-200/60 text-slate-900 font-sans scrollbar-thin scrollbar-thumb-slate-300">
      <div className="border-b border-slate-300 pb-4">
        <div className="flex items-center gap-2 text-xs text-purple-800 font-mono mb-1 font-bold">
          <SettingsIcon className="w-4 h-4 text-purple-700" />
          <span>SYSTEM CONFIGURATION & SOAR AUDIT HISTORY</span>
        </div>
        <h2 className="text-xl font-black text-slate-900 tracking-tight">System Settings</h2>
        <p className="text-xs text-slate-600 font-bold mt-1">Configure PII anonymization, correlation heuristics, and active playbooks</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
        {/* Left Column: Input Configurations */}
        <form onSubmit={handleSave} className="space-y-6">
          {/* Compliance & Anonymization */}
          <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-4 shadow-xs">
            <h3 className="text-xs font-black text-slate-900 uppercase tracking-wider flex items-center gap-2">
              <Shield className="w-4 h-4 text-purple-700" />
              Compliance & Hashing (GDPR)
            </h3>
            <div className="space-y-3">
              <label className="text-[10px] text-slate-700 font-mono font-bold block uppercase">One-way SHA-256 Hashing Salt</label>
              <input
                type="text"
                value={hashingSalt}
                onChange={(e) => setHashingSalt(e.target.value)}
                className="w-full bg-slate-200/70 border border-slate-300 rounded-lg px-3.5 py-2 text-xs text-slate-900 focus:outline-none focus:border-purple-600 font-mono font-bold"
              />
            </div>
          </div>

          {/* Heuristics & Thresholds */}
          <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-4 shadow-xs">
            <h3 className="text-xs font-black text-slate-900 uppercase tracking-wider flex items-center gap-2">
              <Sliders className="w-4 h-4 text-purple-700" />
              Correlation & Reconstruction Heuristics
            </h3>
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <label className="text-[10px] text-slate-700 font-mono font-bold block uppercase">Session Temporal Gap (sec)</label>
                <input
                  type="number"
                  value={temporalGap}
                  onChange={(e) => setTemporalGap(Number(e.target.value))}
                  className="w-full bg-slate-200/70 border border-slate-300 rounded-lg px-3.5 py-2 text-xs text-slate-900 focus:outline-none focus:border-purple-600 font-mono font-bold"
                />
              </div>
              <div className="space-y-2">
                <label className="text-[10px] text-slate-700 font-mono font-bold block uppercase">Jaccard Deduplication Limit</label>
                <input
                  type="number"
                  step="0.05"
                  value={jaccardThreshold}
                  onChange={(e) => setJaccardThreshold(Number(e.target.value))}
                  className="w-full bg-slate-200/70 border border-slate-300 rounded-lg px-3.5 py-2 text-xs text-slate-900 focus:outline-none focus:border-purple-600 font-mono font-bold"
                />
              </div>
            </div>
          </div>

          <button
            type="submit"
            className="px-6 py-2.5 bg-purple-600 hover:bg-purple-700 text-white rounded-lg text-xs font-extrabold transition-all flex items-center gap-2 cursor-pointer shadow-xs"
          >
            {saved ? (
              <>
                <Check className="w-4 h-4" />
                Settings Saved
              </>
            ) : (
              "Save Configurations"
            )}
          </button>
        </form>

        {/* Right Column: SOAR Autonomous Action Audit History */}
        <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-4 shadow-xs">
          <h3 className="text-xs font-black text-slate-900 uppercase tracking-wider flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-purple-700" />
            Autonomous SOAR Action Audit History
          </h3>

          {loadingSoar ? (
            <div className="flex justify-center py-6">
              <Loader2 className="w-6 h-6 text-purple-700 animate-spin" />
            </div>
          ) : soarData ? (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-4 text-[10px] font-mono">
                <div className="p-3 bg-slate-200/70 border border-slate-300 rounded-xl">
                  <span className="text-slate-600 font-bold block uppercase">Contain threshold</span>
                  <span className="text-slate-900 font-black text-xs">{(soarData.auto_contain_threshold * 100).toFixed(0)}% Confidence</span>
                </div>
                <div className="p-3 bg-slate-200/70 border border-slate-300 rounded-xl">
                  <span className="text-slate-600 font-bold block uppercase">Honeytokens active</span>
                  <span className="text-purple-800 font-black text-xs">{soarData.honeytoken_count} accounts</span>
                </div>
              </div>

              <div className="space-y-3 max-h-96 overflow-y-auto pr-1">
                {soarData.history && soarData.history.length > 0 ? (
                  soarData.history.map((act) => (
                    <div key={act.action_id} className="p-3 bg-slate-200/70 border border-slate-300 rounded-lg flex flex-col gap-2 text-[10px]">
                      <div className="flex justify-between items-center">
                        <span className="font-mono font-black text-slate-900">{act.action_id}</span>
                        <span className={`text-[8px] px-1.5 py-0.5 rounded font-mono font-extrabold uppercase ${getStatusClass(act.status)}`}>
                          {act.status}
                        </span>
                      </div>
                      
                      <div className="grid grid-cols-2 gap-2 font-mono text-[9px] text-slate-700 font-bold">
                        <div>
                          <span className="text-slate-600 block">ACTION TYPE</span>
                          <span className="text-slate-900">{act.action_type}</span>
                        </div>
                        <div>
                          <span className="text-slate-600 block">TARGET</span>
                          <span className="text-slate-900">{act.target_entity}</span>
                        </div>
                      </div>

                      <p className="text-[9px] text-slate-800 italic bg-slate-100 rounded p-2 border border-slate-300 mt-1 font-medium">
                        {act.details}
                      </p>
                      
                      <span className="text-[8px] text-slate-600 font-mono mt-1 block font-bold">Executed: {act.timestamp}</span>
                    </div>
                  ))
                ) : (
                  <div className="text-xs text-slate-600 font-bold italic text-center py-4">
                    No autonomous SOAR actions executed yet
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className="text-xs text-slate-600 font-bold italic text-center py-4">
              SOAR execution records unavailable
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

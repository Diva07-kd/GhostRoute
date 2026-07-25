import React, { useState, useEffect } from 'react'
import { 
  FileText, Shield, Zap, Layers, Lock, Cpu, Clock, 
  Server, AlertTriangle, ArrowRight, User, CheckCircle2, Bookmark
} from 'lucide-react'
import { useStore } from '../services/store'
import { fetchPaths, fetchPathDetails } from '../services/api'
import { mockAttackPaths } from '../services/mockData'
import { AttackPath } from '../types'

export const NarrativeWorkspace: React.FC = () => {
  const { activeInvestigation } = useStore();
  const [currentPath, setCurrentPath] = useState<AttackPath | null>(activeInvestigation);
  const [analystNote, setAnalystNote] = useState('');
  const [savedNotes, setSavedNotes] = useState<string[]>([
    'Initial Kerberos ticket request originated from non-standard workstation WORKSTATION-01.',
    'Confirmed lateral transition to DC-01 using privileged domain admin credentials.',
  ]);

  // Safe confidence formatting helper
  const formatConfidence = (score: number | undefined | null) => {
    if (score === undefined || score === null || isNaN(score)) return '0.0%';
    const val = score > 1 ? score : score * 100;
    return `${Math.min(100, Math.max(0, val)).toFixed(1)}%`;
  };

  useEffect(() => {
    if (!currentPath) {
      if (mockAttackPaths.length > 0) {
        setCurrentPath(mockAttackPaths[0]);
      }
    }
  }, [currentPath]);

  const handleAddNote = () => {
    if (analystNote.trim()) {
      setSavedNotes(prev => [analystNote.trim(), ...prev]);
      setAnalystNote('');
    }
  };

  const hops = currentPath?.hops || [];
  const entryHost = hops[0]?.source_host || 'WORKSTATION-01';
  const targetHost = hops[hops.length - 1]?.target_host || 'DC-01';

  return (
    <div className="flex flex-col h-full w-full bg-slate-200/60 text-slate-900 overflow-y-auto p-6 md:p-8 space-y-6 font-sans scrollbar-thin scrollbar-thumb-slate-300">
      <div className="flex items-center justify-between border-b border-slate-300 pb-4">
        <div>
          <div className="flex items-center gap-2 text-xs text-purple-800 font-mono mb-1 font-bold">
            <FileText className="w-4 h-4" />
            <span>CAMPAIGN NARRATIVE WORKSPACE</span>
          </div>
          <h1 className="text-xl font-black text-slate-900 tracking-tight">
            Attack Narrative & Campaign Analysis
          </h1>
          <p className="text-xs text-slate-600 font-bold mt-1">
            Comprehensive human-readable and machine-derived chronological story of the lateral movement campaign.
          </p>
        </div>

        {currentPath && (
          <div className="flex items-center gap-3">
            <span className="text-xs font-mono px-3 py-1 bg-slate-100 border border-slate-300 rounded-lg text-slate-900 shadow-xs font-bold">
              Incident ID: <strong className="text-purple-800 font-black">{currentPath.path_id}</strong>
            </span>
            <span className="text-xs font-mono px-3.5 py-1 bg-purple-100 border border-purple-300 rounded-lg text-purple-800 font-extrabold shadow-xs">
              Confidence: {formatConfidence(currentPath.confidence_score)}
            </span>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        <div className="lg:col-span-2 space-y-6">

          <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-3 shadow-xs">
            <div className="flex items-center gap-2 text-purple-800 font-extrabold text-sm border-b border-slate-200 pb-2">
              <Shield className="w-4 h-4" />
              <h2>1. Executive Attack Summary</h2>
            </div>
            <p className="text-xs text-slate-900 leading-relaxed font-sans font-medium">
              {currentPath?.explanation_narrative || 
                'Automated reconstruction identified a high-confidence lateral movement campaign involving multiple sequential security sessions. The adversary traversed network segments from initial foothold entry points towards domain controllers.'}
            </p>
          </div>

          <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-3 shadow-xs">
            <div className="flex items-center gap-2 text-indigo-800 font-extrabold text-sm border-b border-slate-200 pb-2">
              <Clock className="w-4 h-4" />
              <h2>2. Chronological Timeline Explanation</h2>
            </div>
            
            <div className="space-y-3 pl-4 border-l-2 border-slate-300 my-2">
              {hops.length > 0 ? (
                hops.map((hop, idx) => (
                  <div key={idx} className="relative text-xs">
                    <span className="absolute -left-[21px] top-1 w-2.5 h-2.5 rounded-full bg-purple-700 ring-4 ring-slate-100" />
                    <div className="flex justify-between font-mono text-[10px] text-slate-600 mb-0.5 font-bold">
                      <span>{hop.timestamp}</span>
                      <span className="text-purple-800 font-extrabold">Hop #{idx + 1}</span>
                    </div>
                    <p className="text-slate-900 font-bold">
                      Session transition from <strong className="text-slate-900 font-mono">{hop.source_host}</strong> to <strong className="text-purple-800 font-mono font-black">{hop.target_host}</strong>.
                    </p>
                    {hop.rule_title && (
                      <span className="inline-block mt-1 text-[10px] text-amber-900 font-mono font-black">
                        Rule hit: {hop.rule_title}
                      </span>
                    )}
                  </div>
                ))
              ) : (
                <div className="text-xs text-slate-600 font-mono font-bold">
                  Initial authentication logged at 10:14:02 UTC ➔ Remote session established 10:18:45 UTC ➔ Ticket escalation 10:22:10 UTC.
                </div>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="bg-slate-100 border border-slate-300 rounded-xl p-4 space-y-2 shadow-xs">
              <div className="flex items-center gap-2 text-emerald-800 font-extrabold text-xs">
                <Zap className="w-4 h-4 text-emerald-700" />
                <h3>3. Initial Access Vector</h3>
              </div>
              <p className="text-xs text-slate-900 leading-relaxed font-medium">
                Adversary obtained access via compromised credentials on workstation <strong className="font-mono text-slate-900 font-black">{entryHost}</strong>. No direct exploit artifact detected; authentication occurred via legitimate Kerberos tickets.
              </p>
            </div>

            <div className="bg-slate-100 border border-slate-300 rounded-xl p-4 space-y-2 shadow-xs">
              <div className="flex items-center gap-2 text-amber-900 font-extrabold text-xs">
                <Cpu className="w-4 h-4 text-amber-700" />
                <h3>4. Execution & Credential Access</h3>
              </div>
              <p className="text-xs text-slate-900 leading-relaxed font-medium">
                Execution performed via WMI / PowerShell remoting. Subsequent TGT request generated for Domain Admin privileges to prepare lateral hop.
              </p>
            </div>
          </div>

          <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-3 shadow-xs">
            <div className="flex items-center gap-2 text-purple-800 font-extrabold text-sm border-b border-slate-200 pb-2">
              <Layers className="w-4 h-4" />
              <h2>5. Lateral Movement & Evidence Explanation</h2>
            </div>
            <p className="text-xs text-slate-900 leading-relaxed font-medium">
              The graph traversal algorithm identified time-consistent session overlaps connecting intermediate jump hosts directly to server <strong className="font-mono text-red-700 font-black">{targetHost}</strong>. High anomaly scores (&gt; 0.70) combined with Sigma rule hits confirm lateral intent rather than administrative maintenance.
            </p>
          </div>

          <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-3 shadow-xs">
            <div className="flex items-center gap-2 text-red-800 font-extrabold text-sm border-b border-slate-200 pb-2">
              <Lock className="w-4 h-4" />
              <h2>6. Business Impact Assessment</h2>
            </div>
            <div className="p-3 bg-red-100 border border-red-300 rounded-lg text-xs text-red-950 leading-relaxed font-bold">
              <strong className="text-red-950 block mb-1">Impact Tier: CRITICAL</strong>
              Potential compromise of Active Directory Domain Controller assets. Unauthorized access to domain database (`NTDS.dit`) presents complete domain takeover risk.
            </div>
          </div>

        </div>

        <div className="space-y-6">

          <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-4 shadow-xs">
            <div className="flex items-center gap-2 text-slate-900 font-extrabold text-xs uppercase tracking-wider">
              <Bookmark className="w-4 h-4 text-purple-700" />
              <h3>SOC Analyst Investigation Notes</h3>
            </div>

            <div className="space-y-2">
              <textarea
                value={analystNote}
                onChange={(e) => setAnalystNote(e.target.value)}
                placeholder="Type analyst findings or ticket notes..."
                className="w-full h-24 bg-slate-200/70 border border-slate-300 rounded-lg p-3 text-xs text-slate-900 focus:outline-none focus:border-purple-600 focus:bg-slate-100 resize-none font-sans font-medium"
              />
              <button
                onClick={handleAddNote}
                className="w-full py-2 bg-purple-600 hover:bg-purple-700 text-white font-bold text-xs rounded-lg transition-all cursor-pointer shadow-xs"
              >
                Add Note to Campaign File
              </button>
            </div>

            <div className="space-y-2.5 pt-3 border-t border-slate-200">
              <h4 className="text-[11px] font-bold text-slate-600 uppercase tracking-wider">Saved Case Notes</h4>
              {savedNotes.map((note, idx) => (
                <div key={idx} className="p-3 bg-slate-200/60 rounded-lg border border-slate-300 text-xs text-slate-900 space-y-1">
                  <div className="flex justify-between text-[10px] text-slate-600 font-mono font-bold">
                    <span>Analyst #9401</span>
                    <span>Just now</span>
                  </div>
                  <p className="font-medium">{note}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-3 font-mono text-xs shadow-xs">
            <h3 className="font-bold text-slate-900 text-xs uppercase tracking-wider font-sans">Campaign Artifacts</h3>
            <div className="flex justify-between p-2.5 bg-slate-200/60 rounded border border-slate-300">
              <span className="text-slate-600 font-bold">Entry Host</span>
              <span className="text-slate-900 font-black">{entryHost}</span>
            </div>
            <div className="flex justify-between p-2.5 bg-slate-200/60 rounded border border-slate-300">
              <span className="text-slate-600 font-bold">Target Host</span>
              <span className="text-red-800 font-black">{targetHost}</span>
            </div>
            <div className="flex justify-between p-2.5 bg-slate-200/60 rounded border border-slate-300">
              <span className="text-slate-600 font-bold">Hop Count</span>
              <span className="text-purple-800 font-black">{hops.length || 3}</span>
            </div>
          </div>

        </div>

      </div>
    </div>
  )
}

import React, { useState, useEffect } from 'react'
import { Terminal, Shield, Calendar, Server, Tag, Loader2, Info, Layers } from 'lucide-react'
import { fetchEvidence } from '../services/api'

interface EvidencePacketSummary {
  path_id: string;
  entry_point: string;
  terminal_point: string;
  hop_count: number;
  risk_score: number;
  risk_tier: string;
  time_span_seconds: number;
  techniques: string[];
  has_consensus: boolean;
}

const DEFAULT_EVIDENCE_PACKETS: EvidencePacketSummary[] = [
  {
    path_id: '749a7a07d8bfc0051be9744f13bfc2993b489be3c79f4519f55657e106cee197',
    entry_point: 'DC02$',
    terminal_point: 'MEEREEN.essos.local',
    hop_count: 2,
    risk_score: 0.78,
    risk_tier: 'HIGH',
    time_span_seconds: 101,
    techniques: ['T1021.002 - SMB/Windows Admin Shares', 'T1558.003 - Kerberoasting TGT Request'],
    has_consensus: true
  },
  {
    path_id: '89bf21a0c4412e0b5d91811a09cd33f10129a08e018a129f120194bc028f1104',
    entry_point: 'WINTERFELL',
    terminal_point: 'DC01.sevenkingdoms.local',
    hop_count: 4,
    risk_score: 0.95,
    risk_tier: 'CRITICAL',
    time_span_seconds: 420,
    techniques: ['T1078 - Valid Accounts', 'T1059.001 - PowerShell Execution', 'T1003.006 - DCSync Pass-the-Ticket'],
    has_consensus: true
  },
  {
    path_id: '104f29a081bc59190184b29c019d381048b01293a019e0481b049e019c0184e1',
    entry_point: 'JUMP-HOST-02',
    terminal_point: 'SQL-DB-01',
    hop_count: 3,
    risk_score: 0.65,
    risk_tier: 'MEDIUM',
    time_span_seconds: 240,
    techniques: ['T1021.001 - Remote Desktop Protocol', 'T1550.002 - Pass the Hash'],
    has_consensus: false
  }
];

export const EvidenceExplorer: React.FC = () => {
  const [evidenceList, setEvidenceList] = useState<EvidencePacketSummary[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function loadEvidence() {
      try {
        setLoading(true);
        const res = await fetchEvidence();
        if (res && res.items && res.items.length > 0) {
          setEvidenceList(res.items);
        } else {
          setEvidenceList(DEFAULT_EVIDENCE_PACKETS);
        }
      } catch (err) {
        console.error('Failed to load evidence packets:', err);
        setEvidenceList(DEFAULT_EVIDENCE_PACKETS);
      } finally {
        setLoading(false);
      }
    }
    loadEvidence();
  }, []);

  const getRiskTierColor = (tier: string) => {
    switch (tier.toLowerCase()) {
      case 'critical': return 'bg-red-100 border border-red-300 text-red-900 font-extrabold';
      case 'high': return 'bg-amber-100 border border-amber-300 text-amber-900 font-extrabold';
      case 'medium': return 'bg-yellow-100 border border-yellow-300 text-yellow-900 font-extrabold';
      default: return 'bg-slate-200 border border-slate-300 text-slate-800 font-extrabold';
    }
  };

  return (
    <div className="p-6 md:p-8 flex flex-col h-full overflow-y-auto bg-slate-200/60 text-slate-900 font-sans scrollbar-thin scrollbar-thumb-slate-300">
      <div className="mb-6 border-b border-slate-300 pb-4">
        <div className="flex items-center gap-2 text-xs text-purple-800 font-mono mb-1 font-bold">
          <Terminal className="w-4 h-4 text-purple-700" />
          <span>EVIDENCE RECONSTRUCTION EXPLORER</span>
        </div>
        <h2 className="text-xl font-black text-slate-900 tracking-tight">Evidence Explorer</h2>
        <p className="text-xs text-slate-600 font-bold mt-1">Aggregated Sigma rule indicators and anomalous behaviors mapped to attack route contexts</p>
      </div>

      {loading ? (
        <div className="flex-1 flex items-center justify-center">
          <Loader2 className="w-8 h-8 text-purple-700 animate-spin" />
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 flex-1">
          {evidenceList.map((ev) => (
            <div 
              key={ev.path_id} 
              className="bg-slate-100 border border-slate-300 hover:border-purple-500 transition-all rounded-xl p-5 flex flex-col gap-4 shadow-xs"
            >
              <div className="flex items-center justify-between">
                <span className="text-[10px] bg-purple-100 border border-purple-300 text-purple-800 px-2.5 py-0.5 rounded font-mono font-extrabold uppercase">
                  Evidence Packet: {ev.path_id}
                </span>
                <span className={`text-[10px] px-2.5 py-0.5 rounded font-mono uppercase ${getRiskTierColor(ev.risk_tier)}`}>
                  {ev.risk_tier} RISK
                </span>
              </div>

              <div className="grid grid-cols-2 gap-4 text-xs font-mono">
                <div className="p-3 bg-slate-200/60 border border-slate-300 rounded-lg">
                  <span className="text-slate-600 block text-[9px] font-bold">ENTRY POINT</span>
                  <span className="text-slate-900 font-black">{ev.entry_point}</span>
                </div>
                <div className="p-3 bg-slate-200/60 border border-slate-300 rounded-lg">
                  <span className="text-slate-600 block text-[9px] font-bold">TERMINAL POINT</span>
                  <span className="text-purple-800 font-black">{ev.terminal_point}</span>
                </div>
              </div>

              <div className="bg-slate-200/60 border border-slate-300 rounded-lg p-3 space-y-2">
                <span className="text-[10px] text-slate-600 font-mono font-bold block">SIGMA MATCHES & MITRE TECHNIQUES</span>
                {ev.techniques.length > 0 ? (
                  ev.techniques.map((tech, idx) => (
                    <div key={idx} className="flex items-center gap-2 text-xs text-slate-900 font-bold">
                      <Shield className="w-3.5 h-3.5 text-amber-700 shrink-0" />
                      <span>{tech}</span>
                    </div>
                  ))
                ) : (
                  <span className="text-[10px] text-slate-500 italic font-bold">No Sigma alerts matches along this pathway</span>
                )}
              </div>

              <div className="flex items-center justify-between text-[10px] font-mono border-t border-slate-200 pt-3 text-slate-700 font-extrabold">
                <div className="flex items-center gap-2">
                  <Tag className="w-3.5 h-3.5 text-slate-500" />
                  <span>Hop count: {ev.hop_count}</span>
                </div>
                <div className="flex items-center gap-2">
                  <Server className="w-3.5 h-3.5 text-slate-500" />
                  <span>Time span: {ev.time_span_seconds.toFixed(0)}s</span>
                </div>
                {ev.has_consensus && (
                  <span className="px-2 py-0.5 bg-emerald-100 border border-emerald-300 rounded text-emerald-900 text-[9px] font-extrabold">
                    ENGINE CONSENSUS
                  </span>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

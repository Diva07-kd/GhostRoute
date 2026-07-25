import React, { useState, useEffect } from 'react'
import { CheckCircle2, Loader2, AlertTriangle, X } from 'lucide-react'
import { uploadTelemetry } from '../../services/api'

interface ProcessingMonitorProps {
  file: File;
  onComplete: (result: any) => void;
  onClose: () => void;
}

export const ProcessingMonitor: React.FC<ProcessingMonitorProps> = ({ file, onComplete, onClose }) => {
  const [currentStageIdx, setCurrentStageIdx] = useState<number>(0);
  const [elapsedTime, setElapsedTime] = useState<number>(0);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const stages = [
    { name: 'Adapter Ingestion', desc: 'Parsing binary EVTX and file log structures' },
    { name: 'Canonical Mapping', desc: 'Mapping fields to uniform CanonicalEvent schema' },
    { name: 'Session Correlation', desc: 'Grouping events into chronological security sessions' },
    { name: 'CCM Prediction', desc: 'Evaluating Campaign Continuity Model transition likelihoods' },
    { name: 'Graph Construction', desc: 'Assembling directed NetworkX topology graphs' },
    { name: 'PECM Scoring', desc: 'Running Platt calibration and calculating route confidence' },
    { name: 'APRPE Ranking', desc: 'Executing Top-N greedy Jaccard route prioritization' },
  ];

  const getSourceType = (filename: string): string => {
    const ext = filename.split('.').pop()?.toLowerCase();
    if (ext === 'evtx') return 'evtx';
    if (filename.includes('goad')) return 'goad';
    if (filename.includes('lanl') || filename.includes('auth')) return 'lanl';
    if (filename.includes('mordor')) return 'mordor';
    return 'universal';
  };

  useEffect(() => {
    const timer = setInterval(() => {
      setElapsedTime(prev => prev + 1);
    }, 1000);

    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (currentStageIdx < stages.length - 2) {
      const stageTimer = setTimeout(() => {
        setCurrentStageIdx(prev => prev + 1);
      }, 1000);

      return () => clearTimeout(stageTimer);
    }
  }, [currentStageIdx, stages.length]);

  useEffect(() => {
    let active = true;

    async function runIngestion() {
      try {
        const sourceType = getSourceType(file.name);
        const result = await uploadTelemetry(file, sourceType);
        if (!active) return;
        
        setCurrentStageIdx(stages.length);
        setTimeout(() => {
          onComplete(result);
        }, 800);
      } catch (err: any) {
        if (!active) return;
        setErrorMsg(err.message || 'Pipeline execution failed. Verify target data schema.');
      }
    }

    runIngestion();

    return () => {
      active = false;
    };
  }, [file, onComplete, stages.length]);

  return (
    <div className="fixed inset-0 bg-slate-900/60 backdrop-blur flex items-center justify-center z-50 p-4 font-sans">
      <div className="bg-slate-100 border border-slate-300 rounded-2xl w-full max-w-lg p-6 flex flex-col gap-6 relative shadow-2xl">
        
        <div className="flex justify-between items-center border-b border-slate-300 pb-4">
          <div>
            <h2 className="text-base font-black text-slate-900">Pipeline Processing Active</h2>
            <p className="text-xs text-slate-600 font-bold mt-0.5">Executing 6-phase threat reconstruction backend on {file.name}</p>
          </div>
          <button 
            onClick={onClose} 
            className="p-1.5 rounded-lg hover:bg-slate-200 text-slate-500 hover:text-slate-900 cursor-pointer transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {errorMsg ? (
          <div className="p-4 bg-red-100 border border-red-300 rounded-xl flex flex-col gap-3">
            <div className="flex items-center gap-2 text-xs text-red-900 font-extrabold">
              <AlertTriangle className="w-4 h-4 text-red-700 shrink-0" />
              <span>Pipeline Ingestion Failed</span>
            </div>
            <p className="text-xs font-mono text-slate-900 leading-relaxed font-medium">{errorMsg}</p>
            <button 
              onClick={onClose}
              className="mt-2 w-full py-2 bg-slate-300 hover:bg-slate-400 text-slate-900 rounded-lg text-xs font-extrabold cursor-pointer transition-all"
            >
              Close Monitor Overlay
            </button>
          </div>
        ) : (
          <>
            <div className="grid grid-cols-2 gap-4 text-xs font-mono">
              <div className="p-3 bg-slate-200/70 border border-slate-300 rounded-xl">
                <span className="text-slate-600 font-bold block">ELAPSED TIME</span>
                <span className="text-slate-900 font-black text-sm">{elapsedTime}s</span>
              </div>
              <div className="p-3 bg-slate-200/70 border border-slate-300 rounded-xl">
                <span className="text-slate-600 font-bold block">STATUS</span>
                <span className="text-purple-800 font-black text-xs animate-pulse">Running Ingestion</span>
              </div>
            </div>

            <div className="space-y-3 flex-1 overflow-y-auto max-h-80 pr-1">
              {stages.map((stage, idx) => {
                const isCompleted = idx < currentStageIdx;
                const isActive = idx === currentStageIdx;

                return (
                  <div 
                    key={idx} 
                    className={`p-3 border rounded-xl flex items-center justify-between text-xs transition-all ${
                      isActive 
                        ? 'border-purple-500 bg-purple-100 ring-2 ring-purple-300' 
                        : isCompleted 
                          ? 'border-emerald-300 bg-emerald-50'
                          : 'border-slate-300 bg-slate-200/50 opacity-60'
                    }`}
                  >
                    <div>
                      <h4 className="font-extrabold text-slate-900">{stage.name}</h4>
                      <p className="text-[10px] text-slate-600 font-bold mt-0.5">{stage.desc}</p>
                    </div>

                    <div>
                      {isCompleted ? (
                        <CheckCircle2 className="w-5 h-5 text-emerald-700" />
                      ) : isActive ? (
                        <Loader2 className="w-5 h-5 text-purple-700 animate-spin" />
                      ) : (
                        <div className="w-5 h-5 rounded-full border border-slate-400" />
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </>
        )}
      </div>
    </div>
  )
}

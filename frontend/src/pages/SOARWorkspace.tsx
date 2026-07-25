import React, { useState } from 'react'
import { 
  Zap, ShieldAlert, CheckCircle2, Lock, Server, User, 
  Terminal, ShieldCheck, Play, RefreshCw, AlertTriangle, Cpu
} from 'lucide-react'
import { useStore } from '../services/store'
import { mockAttackPaths } from '../services/mockData'

export const SOARWorkspace: React.FC = () => {
  const { 
    activeInvestigation, 
    soarContainmentActive, 
    setSoarContainmentActive 
  } = useStore();

  const currentPath = activeInvestigation || mockAttackPaths[0];
  const [isExecuting, setIsExecuting] = useState(false);
  const [executionLogs, setExecutionLogs] = useState<string[]>([
    '[INIT] SOAR Active Directory Playbook engine initialized.',
    '[INFO] Target hosts identified: DC-01, WORKSTATION-01.',
    '[READY] Prepared playbooks: #PB-882 (Host Isolation), #PB-104 (Credential Revocation).'
  ]);
  const [actionsCompleted, setActionsCompleted] = useState({
    hostIsolation: false,
    credentialReset: false,
    firewallRules: false,
    kerberosRevoke: false
  });

  const handleRunPlaybook = (actionName: keyof typeof actionsCompleted, logMsg: string) => {
    setIsExecuting(true);
    setSoarContainmentActive(true);
    
    setExecutionLogs(prev => [
      `[EXEC 10:14:${Math.floor(Math.random() * 50 + 10)}] Triggering ${logMsg}...`,
      ...prev
    ]);

    setTimeout(() => {
      setActionsCompleted(prev => ({ ...prev, [actionName]: true }));
      setExecutionLogs(prev => [
        `[SUCCESS 10:14:${Math.floor(Math.random() * 50 + 10)}] ${logMsg} completed successfully!`,
        ...prev
      ]);
      setIsExecuting(false);
      setSoarContainmentActive(false);
    }, 2000);
  };

  return (
    <div className="flex flex-col h-full w-full bg-slate-200/60 text-slate-900 overflow-y-auto p-6 md:p-8 space-y-6 font-sans scrollbar-thin scrollbar-thumb-slate-300">
      <div className="flex items-center justify-between border-b border-slate-300 pb-4">
        <div>
          <div className="flex items-center gap-2 text-xs text-red-800 font-mono mb-1 font-bold">
            <Zap className="w-4 h-4 text-red-700" />
            <span>SOAR RESPONSE & CONTAINMENT WORKSPACE</span>
          </div>
          <h1 className="text-xl font-black text-slate-900 tracking-tight">
            Automated Response Center & Playbook Orchestration
          </h1>
          <p className="text-xs text-slate-600 font-bold mt-1">
            Execute host isolation, credential revocations, and firewall containment rules directly against Active Directory.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span className="text-xs font-mono px-3 py-1 bg-slate-100 border border-slate-300 rounded-lg text-slate-900 shadow-xs font-bold">
            Active Incident: <strong className="text-red-800 font-black">{currentPath.path_id}</strong>
          </span>
          {isExecuting ? (
            <span className="text-xs font-mono px-3.5 py-1 bg-amber-100 border border-amber-300 rounded-lg text-amber-900 font-extrabold flex items-center gap-1.5 animate-pulse shadow-xs">
              <RefreshCw className="w-3.5 h-3.5 animate-spin text-amber-700" />
              Executing Playbook...
            </span>
          ) : (
            <span className="text-xs font-mono px-3.5 py-1 bg-emerald-100 border border-emerald-300 rounded-lg text-emerald-900 font-extrabold flex items-center gap-1.5 shadow-xs">
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-700" />
              SOAR Ready
            </span>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        <div className="lg:col-span-2 space-y-6">

          <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-4 shadow-xs">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <h2 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <Lock className="w-4 h-4 text-red-700" />
                Recommended Automated Containment Playbooks
              </h2>
              <span className="text-[10px] font-mono text-slate-600 font-bold">Playbook Suite #PB-882</span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">

              <div className="p-4 bg-slate-200/70 rounded-xl border border-slate-300 flex flex-col justify-between space-y-3">
                <div className="flex items-start justify-between">
                  <div className="flex items-center gap-2">
                    <Server className="w-4 h-4 text-purple-700" />
                    <div>
                      <h3 className="text-xs font-bold text-slate-900">Active Directory Host Isolation</h3>
                      <span className="text-[10px] text-slate-600 font-mono font-bold">Playbook #PB-882-A</span>
                    </div>
                  </div>
                  {actionsCompleted.hostIsolation && (
                    <CheckCircle2 className="w-4 h-4 text-emerald-700 shrink-0" />
                  )}
                </div>

                <p className="text-[11px] text-slate-800 leading-relaxed font-sans font-medium">
                  Enforces network isolation via GPO to block inbound/outbound non-essential traffic on target servers.
                </p>

                <button
                  disabled={isExecuting}
                  onClick={() => handleRunPlaybook('hostIsolation', 'Host Isolation GPO')}
                  className={`w-full py-2 rounded-lg text-xs font-bold font-mono transition-all flex items-center justify-center gap-2 cursor-pointer shadow-xs ${
                    actionsCompleted.hostIsolation 
                      ? 'bg-emerald-100 text-emerald-900 border border-emerald-300 font-extrabold' 
                      : 'bg-red-600 hover:bg-red-700 text-white'
                  }`}
                >
                  <Play className="w-3.5 h-3.5" />
                  {actionsCompleted.hostIsolation ? 'Host Isolated (Enforced)' : 'Enforce Host Isolation'}
                </button>
              </div>

              <div className="p-4 bg-slate-200/70 rounded-xl border border-slate-300 flex flex-col justify-between space-y-3">
                <div className="flex items-start justify-between">
                  <div className="flex items-center gap-2">
                    <User className="w-4 h-4 text-indigo-700" />
                    <div>
                      <h3 className="text-xs font-bold text-slate-900">Kerberos TGT & Credential Reset</h3>
                      <span className="text-[10px] text-slate-600 font-mono font-bold">Playbook #PB-882-B</span>
                    </div>
                  </div>
                  {actionsCompleted.credentialReset && (
                    <CheckCircle2 className="w-4 h-4 text-emerald-700 shrink-0" />
                  )}
                </div>

                <p className="text-[11px] text-slate-800 leading-relaxed font-sans font-medium">
                  Revokes Kerberos TGT/ST tickets and forces password reset for compromised domain identities.
                </p>

                <button
                  disabled={isExecuting}
                  onClick={() => handleRunPlaybook('credentialReset', 'Kerberos Ticket Revocation')}
                  className={`w-full py-2 rounded-lg text-xs font-bold font-mono transition-all flex items-center justify-center gap-2 cursor-pointer shadow-xs ${
                    actionsCompleted.credentialReset 
                      ? 'bg-emerald-100 text-emerald-900 border border-emerald-300 font-extrabold' 
                      : 'bg-purple-600 hover:bg-purple-700 text-white'
                  }`}
                >
                  <Play className="w-3.5 h-3.5" />
                  {actionsCompleted.credentialReset ? 'Credentials Revoked' : 'Revoke & Reset Credentials'}
                </button>
              </div>

              <div className="p-4 bg-slate-200/70 rounded-xl border border-slate-300 flex flex-col justify-between space-y-3">
                <div className="flex items-start justify-between">
                  <div className="flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-amber-700" />
                    <div>
                      <h3 className="text-xs font-bold text-slate-900">Firewall Block Rule Injection</h3>
                      <span className="text-[10px] text-slate-600 font-mono font-bold">Playbook #PB-104-F</span>
                    </div>
                  </div>
                  {actionsCompleted.firewallRules && (
                    <CheckCircle2 className="w-4 h-4 text-emerald-700 shrink-0" />
                  )}
                </div>

                <p className="text-[11px] text-slate-800 leading-relaxed font-sans font-medium">
                  Injects dynamic firewall rules at core switches to terminate active SMB and Remote Desktop sessions.
                </p>

                <button
                  disabled={isExecuting}
                  onClick={() => handleRunPlaybook('firewallRules', 'Firewall Block Rule Injection')}
                  className={`w-full py-2 rounded-lg text-xs font-bold font-mono transition-all flex items-center justify-center gap-2 cursor-pointer shadow-xs ${
                    actionsCompleted.firewallRules 
                      ? 'bg-emerald-100 text-emerald-900 border border-emerald-300 font-extrabold' 
                      : 'bg-slate-800 hover:bg-slate-900 text-white'
                  }`}
                >
                  <Play className="w-3.5 h-3.5" />
                  {actionsCompleted.firewallRules ? 'Firewall Rule Active' : 'Inject Firewall Rules'}
                </button>
              </div>

              <div className="p-4 bg-slate-200/70 rounded-xl border border-slate-300 flex flex-col justify-between space-y-3">
                <div className="flex items-start justify-between">
                  <div className="flex items-center gap-2">
                    <Zap className="w-4 h-4 text-red-700" />
                    <div>
                      <h3 className="text-xs font-bold text-slate-900">Emergency Campaign Shutdown</h3>
                      <span className="text-[10px] text-slate-600 font-mono font-bold">Playbook #PB-EMERGENCY</span>
                    </div>
                  </div>
                </div>

                <p className="text-[11px] text-slate-800 leading-relaxed font-sans font-medium">
                  Triggers all containment playbooks simultaneously across affected domain controllers.
                </p>

                <button
                  disabled={isExecuting}
                  onClick={() => {
                    handleRunPlaybook('hostIsolation', 'FULL EMERGENCY CONTAINMENT');
                    setActionsCompleted({
                      hostIsolation: true,
                      credentialReset: true,
                      firewallRules: true,
                      kerberosRevoke: true
                    });
                  }}
                  className="w-full py-2 bg-gradient-to-r from-red-600 to-rose-600 hover:from-red-500 hover:to-rose-500 text-white rounded-lg text-xs font-black font-mono transition-all shadow-xs flex items-center justify-center gap-2 cursor-pointer"
                >
                  <Zap className="w-3.5 h-3.5" />
                  Trigger Full Emergency Isolation
                </button>
              </div>

            </div>
          </div>

        </div>

        <div className="space-y-6">

          <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-4 shadow-xs">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <h3 className="text-xs font-extrabold text-slate-900 uppercase tracking-wider flex items-center gap-2">
                <Terminal className="w-4 h-4 text-purple-700" />
                SOAR Execution Terminal
              </h3>
              <span className="w-2.5 h-2.5 rounded-full bg-emerald-600 animate-ping" />
            </div>

            <div className="h-64 bg-slate-900 rounded-lg p-3 border border-slate-800 font-mono text-[10px] text-emerald-400 overflow-y-auto space-y-1.5 scrollbar-thin scrollbar-thumb-slate-700 font-bold">
              {executionLogs.map((log, idx) => (
                <div key={idx} className="break-all">
                  {log}
                </div>
              ))}
            </div>
          </div>

        </div>

      </div>
    </div>
  )
}

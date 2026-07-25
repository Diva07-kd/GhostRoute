import React, { useState, useEffect } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { 
  ShieldAlert, Network, Terminal, Database, Sliders, Settings, 
  Search, Play, AlertCircle, Sun, Moon, Cpu, Server, FileText, Zap 
} from 'lucide-react'
import { useStore } from '../../services/store'

interface AppLayoutProps {
  children: React.ReactNode;
}

export const AppLayout: React.FC<AppLayoutProps> = ({ children }) => {
  const location = useLocation();
  const { selectedDataset, setSelectedDataset, isBackendActive, setIsBackendActive } = useStore();

  useEffect(() => {
    async function checkHealth() {
      try {
        const res = await fetch('http://localhost:8000/health');
        if (res.ok) {
          setIsBackendActive(true);
        } else {
          setIsBackendActive(false);
        }
      } catch (err) {
        setIsBackendActive(false);
      }
    }
    checkHealth();
  }, [setIsBackendActive]);

  const navItems = [
    { path: '/', label: 'Active Investigations', icon: ShieldAlert },
    { path: '/topology', label: 'Enterprise Graph', icon: Network },
    { path: '/evidence', label: 'Evidence Explorer', icon: Terminal },
    { path: '/sessions', label: 'Security Sessions', icon: Database },
    { path: '/narrative', label: 'Attack Narrative', icon: FileText },
    { path: '/confidence', label: 'Confidence Analysis', icon: Sliders },
    { path: '/soar', label: 'SOAR Response Center', icon: Zap },
    { path: '/evaluation', label: 'Evaluation Suite', icon: Cpu },
  ];

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-slate-200/70 text-slate-900 font-sans">
      {/* Left Sidebar */}
      <aside className="w-64 bg-slate-100 border-r border-slate-300 flex flex-col z-20 shadow-sm">
        {/* Brand Header */}
        <div className="p-4 border-b border-slate-200 flex items-center gap-3 bg-slate-100">
          <div className="p-2 rounded-xl bg-purple-600 text-white shadow-xs">
            <ShieldAlert className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-lg font-black tracking-wider text-slate-900">GHOSTROUTE</h1>
            <span className="text-[10px] text-purple-700 font-mono tracking-widest font-bold">ENTERPRISE SOC</span>
          </div>
        </div>

        {/* Sidebar Nav */}
        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto scrollbar-thin scrollbar-thumb-slate-300">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = location.pathname === item.path;
            return (
              <Link
                key={item.path}
                to={item.path}
                className={`flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-xs font-semibold transition-all duration-200 ${
                  isActive 
                    ? 'bg-purple-600 text-white font-bold shadow-md' 
                    : 'text-slate-700 hover:bg-slate-200/80 hover:text-slate-900'
                }`}
              >
                <Icon className={`w-4 h-4 ${isActive ? 'text-white' : 'text-purple-600'}`} />
                {item.label}
              </Link>
            );
          })}
        </nav>

        {/* Bottom Actions */}
        <div className="p-4 border-t border-slate-200 space-y-3 bg-slate-100">
          <Link
            to="/settings"
            className={`flex items-center gap-3 px-3.5 py-2 rounded-lg text-xs font-semibold transition-all ${
              location.pathname === '/settings'
                ? 'bg-purple-600 text-white font-bold shadow-sm'
                : 'text-slate-700 hover:bg-slate-200/80 hover:text-slate-900'
            }`}
          >
            <Settings className="w-4 h-4 text-purple-600" />
            Settings
          </Link>
          <div className="text-[10px] text-slate-500 font-mono text-center font-bold">
            v1.1.0-enterprise-soc
          </div>
        </div>
      </aside>

      {/* Main Panel */}
      <div className="flex-1 flex flex-col overflow-hidden">
        {/* Top Header */}
        <header className="h-15 bg-slate-100 border-b border-slate-300 px-6 flex items-center justify-between z-10 shadow-xs">
          <div className="flex items-center gap-4 flex-1 max-w-lg">
            <div className="relative w-full">
              <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                placeholder="Search hosts, entities, techniques..."
                className="w-full bg-slate-200/60 border border-slate-300 rounded-lg pl-10 pr-4 py-1.5 text-xs text-slate-900 focus:outline-none focus:border-purple-600 focus:bg-white transition-all placeholder:text-slate-500 font-medium"
              />
            </div>
          </div>

          <div className="flex items-center gap-6">
            {/* Dataset Selector */}
            <div className="flex items-center gap-2">
              <span className="text-[10px] text-slate-600 font-mono font-bold">Telemetry:</span>
              <select
                value={selectedDataset}
                onChange={(e) => setSelectedDataset(e.target.value as any)}
                className="bg-slate-200/70 border border-slate-300 text-slate-900 text-xs font-bold rounded-lg px-2.5 py-1 focus:outline-none focus:border-purple-600 cursor-pointer"
              >
                <option value="goad">GOAD Active Directory Lab</option>
                <option value="lanl">LANL Cyber1 Sandbox</option>
                <option value="mordor">Mordor Threat Logs</option>
                <option value="evtx">Windows EVTX Logs</option>
              </select>
            </div>

            {/* Pipeline Diagnostic Status */}
            {isBackendActive === true ? (
              <div className="flex items-center gap-2 px-3 py-1 bg-emerald-100 border border-emerald-300 rounded-full text-emerald-800 text-[10px] font-mono font-bold shadow-xs">
                <span className="w-2 h-2 rounded-full bg-emerald-600 animate-ping" />
                Pipeline: Live API
              </div>
            ) : (
              <div className="flex items-center gap-2 px-3 py-1 bg-amber-100 border border-amber-300 rounded-full text-amber-900 text-[10px] font-mono font-bold shadow-xs">
                <span className="w-2 h-2 rounded-full bg-amber-600" />
                Pipeline: Mock Mode
              </div>
            )}
          </div>
        </header>

        {/* Dynamic Route Container */}
        <main className="flex-1 overflow-hidden relative bg-slate-200/60">
          {children}
        </main>
      </div>
    </div>
  )
}

import React, { useState, useEffect } from 'react'
import { 
  ShieldAlert, ShieldCheck, Info, AlertTriangle, 
  ChevronRight, CheckCircle, Loader2, Upload, Clock,
  Server, User, Terminal, Activity, FileText, Sliders,
  Zap, Sparkles, Layers, Lock, ChevronDown, ChevronUp,
  Target, Cpu, Shield, ArrowRight, PanelLeftClose, PanelLeft,
  X, Filter, Eye, LayoutGrid, Trash2, RotateCcw
} from 'lucide-react'
import { Link } from 'react-router-dom'
import { mockAttackPaths } from '../services/mockData'
import { AttackPath, PathHop } from '../types'
import { useStore } from '../services/store'
import { UploadWizard } from '../components/common/UploadWizard'
import { ProcessingMonitor } from '../components/common/ProcessingMonitor'
import { fetchPaths, fetchPathDetails } from '../services/api'

export const ActiveInvestigations: React.FC = () => {
  const { 
    activeInvestigation, 
    setActiveInvestigation, 
    soarContainmentActive, 
    setSoarContainmentActive,
    isBackendActive,
    clearSession
  } = useStore();

  const [pathsList, setPathsList] = useState<AttackPath[]>([]);
  const [selectedPathId, setSelectedPathId] = useState<string | null>(null);
  const [selectedPath, setSelectedPath] = useState<AttackPath | null>(null);
  const [loadingPaths, setLoadingPaths] = useState(true);
  const [loadingDetails, setLoadingDetails] = useState(false);

  // Layout State: Collapsible Queue & View Switcher
  const [isQueueCollapsed, setIsQueueCollapsed] = useState(false);
  const [activeViewMode, setActiveViewMode] = useState<'timeline' | 'overview'>('timeline');
  const [showOverviewDrawer, setShowOverviewDrawer] = useState(false);

  // Event card expand state map
  const [expandedEvents, setExpandedEvents] = useState<Record<number, boolean>>({});

  // Upload/Ingestion Modal States
  const [showUpload, setShowUpload] = useState(false);
  const [showProcessing, setShowProcessing] = useState(false);
  const [activeUploadFiles, setActiveUploadFiles] = useState<{ name: string; size: number; format: string }[]>([]);
  const [activeRawFile, setActiveRawFile] = useState<File | null>(null);

  const toggleEventExpand = (hopIndex: number) => {
    setExpandedEvents(prev => ({ ...prev, [hopIndex]: !prev[hopIndex] }));
  };

  // Safe confidence score formatting helper
  const formatConfidence = (score: number | undefined | null) => {
    if (score === undefined || score === null || isNaN(score)) return '0.0%';
    const val = score > 1 ? score : score * 100;
    return `${Math.min(100, Math.max(0, val)).toFixed(1)}%`;
  };

  const handleClearSession = () => {
    setPathsList([]);
    setSelectedPathId(null);
    setSelectedPath(null);
    clearSession();
  };

  const mapBackendPathToFrontend = (details: any): AttackPath => {
    return {
      path_id: details.path_id,
      confidence_score: details.risk_score,
      business_impact: details.risk_tier.toUpperCase(),
      route_rank: 1,
      reason_for_ranking: `Lateral Movement from ${details.entry_point || 'unknown'} to ${details.terminal_point || 'unknown'}`,
      explanation_narrative: details.narrative || 'No explanation generated.',
      hops: (details.hops || []).map((hop: any, idx: number) => ({
        hop_index: idx,
        timestamp: hop.timestamp,
        source_host: hop.src_entity,
        target_host: hop.dst_entity || hop.src_entity,
        event_type: hop.observed_event?.event_type || 'other',
        technique_id: hop.rule_derived_technique || hop.ml_predicted_technique || null,
        technique_name: hop.rule_derived_technique ? 'Sigma Match' : (hop.ml_predicted_technique ? 'ML Prediction' : null),
        rule_id: hop.rule_match_ids?.[0] || null,
        rule_title: hop.rule_match_ids?.[0] ? `Sigma Hit ${hop.rule_match_ids[0]}` : null,
        confidence_score: hop.transition_confidence || 0.0,
        anomaly_score: hop.anomaly_score || 0.0,
        command_line: hop.observed_event?.command_line || undefined,
      }))
    };
  };

  const loadPaths = async (selectFirst = true) => {
    try {
      setLoadingPaths(true);
      const res = await fetchPaths();
      if (res && res.items && res.items.length > 0) {
        const mapped: AttackPath[] = res.items.map((item: any, idx: number) => ({
          path_id: item.path_id,
          confidence_score: item.path_score,
          business_impact: item.risk_tier.toUpperCase(),
          route_rank: idx + 1,
          reason_for_ranking: `Lateral Movement to ${item.terminal_point}`,
          explanation_narrative: '',
          hops: []
        }));
        setPathsList(mapped);
        if (selectFirst) {
          setSelectedPathId(mapped[0].path_id);
        }
      } else {
        if (isBackendActive) {
          setPathsList([]);
          setSelectedPathId(null);
          setSelectedPath(null);
          setActiveInvestigation(null);
        } else {
          setPathsList(mockAttackPaths);
          if (selectFirst) {
            setSelectedPathId(mockAttackPaths[0].path_id);
          }
        }
      }
    } catch (err) {
      console.error('Failed to fetch paths, falling back to mock data:', err);
      if (isBackendActive) {
        setPathsList([]);
        setSelectedPathId(null);
        setSelectedPath(null);
        setActiveInvestigation(null);
      } else {
        setPathsList(mockAttackPaths);
        if (selectFirst) {
          setSelectedPathId(mockAttackPaths[0].path_id);
        }
      }
    } finally {
      setLoadingPaths(false);
    }
  };

  const loadDetails = async (pathId: string) => {
    const isMock = !isBackendActive && mockAttackPaths.some(p => p.path_id === pathId);
    if (isMock) {
      const mockDetails = mockAttackPaths.find(p => p.path_id === pathId) || null;
      setSelectedPath(mockDetails);
      if (mockDetails) {
        setActiveInvestigation(mockDetails);
      }
      return;
    }

    try {
      setLoadingDetails(true);
      const details = await fetchPathDetails(pathId);
      const mapped = mapBackendPathToFrontend(details);
      
      const match = pathsList.find(p => p.path_id === pathId);
      if (match) {
        mapped.route_rank = match.route_rank;
      }
      
      setSelectedPath(mapped);
      setActiveInvestigation(mapped);
    } catch (err) {
      console.error('Failed to fetch path details:', err);
    } finally {
      setLoadingDetails(false);
    }
  };

  useEffect(() => {
    loadPaths();
  }, []);

  useEffect(() => {
    if (selectedPathId) {
      loadDetails(selectedPathId);
    }
  }, [selectedPathId]);

  const getRiskStyles = (impact: string) => {
    switch (impact.toUpperCase()) {
      case 'CRITICAL':
        return {
          badge: 'bg-red-100 text-red-800 border-red-300 font-extrabold shadow-xs',
          dot: 'bg-red-600',
          gradient: 'from-red-600 to-rose-600',
        };
      case 'HIGH':
        return {
          badge: 'bg-amber-100 text-amber-900 border-amber-300 font-extrabold shadow-xs',
          dot: 'bg-amber-600',
          gradient: 'from-amber-500 to-orange-600',
        };
      case 'MEDIUM':
        return {
          badge: 'bg-yellow-100 text-yellow-900 border-yellow-300 font-extrabold shadow-xs',
          dot: 'bg-yellow-600',
          gradient: 'from-yellow-500 to-amber-500',
        };
      case 'LOW':
        return {
          badge: 'bg-blue-100 text-blue-800 border-blue-300 font-extrabold shadow-xs',
          dot: 'bg-blue-600',
          gradient: 'from-blue-500 to-indigo-600',
        };
      default:
        return {
          badge: 'bg-emerald-100 text-emerald-800 border-emerald-300 font-extrabold shadow-xs',
          dot: 'bg-emerald-600',
          gradient: 'from-emerald-500 to-teal-600',
        };
    }
  };

  const getEventCategoryStyles = (hop: PathHop) => {
    if (hop.rule_title || hop.anomaly_score > 0.75) {
      return {
        cardBorder: 'border-red-300 bg-slate-100/90 shadow-sm',
        badge: 'bg-red-100 text-red-800 border-red-300 font-extrabold',
        timelineDot: 'bg-red-600 text-white shadow-md ring-4 ring-red-200',
        label: 'Malicious Event'
      };
    }
    if (hop.source_host !== hop.target_host) {
      return {
        cardBorder: 'border-purple-300 bg-slate-100/90 shadow-sm',
        badge: 'bg-purple-100 text-purple-800 border-purple-300 font-extrabold',
        timelineDot: 'bg-purple-600 text-white shadow-md ring-4 ring-purple-200',
        label: 'Lateral Movement'
      };
    }
    if (hop.anomaly_score > 0.4 || hop.technique_id) {
      return {
        cardBorder: 'border-amber-300 bg-slate-100/90 shadow-sm',
        badge: 'bg-amber-100 text-amber-900 border-amber-300 font-extrabold',
        timelineDot: 'bg-amber-600 text-white shadow-md ring-4 ring-amber-200',
        label: 'Suspicious Activity'
      };
    }
    return {
      cardBorder: 'border-slate-300 bg-slate-100/90 shadow-xs',
      badge: 'bg-blue-100 text-blue-800 border-blue-300 font-extrabold',
      timelineDot: 'bg-blue-600 text-white shadow-md ring-4 ring-blue-200',
      label: 'Observed Session'
    };
  };

  const handleUploadSuccess = (files: { name: string; size: number; format: string }[], rawFile: File) => {
    setActiveUploadFiles(files);
    setActiveRawFile(rawFile);
    setShowUpload(false);
    setShowProcessing(true);
  };

  const handleProcessingComplete = () => {
    setShowProcessing(false);
    loadPaths(true);
  };

  const getAffectedHosts = (hops: PathHop[]) => {
    const set = new Set<string>();
    hops.forEach(h => {
      if (h.source_host) set.add(h.source_host);
      if (h.target_host) set.add(h.target_host);
    });
    return Array.from(set);
  };

  const getUniqueTechniques = (hops: PathHop[]) => {
    const set = new Set<string>();
    hops.forEach(h => {
      if (h.technique_id) set.add(h.technique_id);
    });
    return Array.from(set);
  };

  const getShortIncidentId = (id: string) => {
    if (!id) return 'INC-000';
    if (id.length <= 8) return id.toUpperCase();
    return `INC-${id.slice(-6).toUpperCase()}`;
  };

  const selectedAffectedHosts = selectedPath ? getAffectedHosts(selectedPath.hops) : [];
  const selectedTechniques = selectedPath ? getUniqueTechniques(selectedPath.hops) : [];
  const riskStyles = selectedPath ? getRiskStyles(selectedPath.business_impact) : getRiskStyles('HIGH');

  return (
    <div className="flex flex-col h-full w-full bg-slate-200/60 text-slate-900 overflow-hidden font-sans">

      {/* 1. TOP SUMMARY HEADER */}
      <div className="w-full bg-slate-100 border-b border-slate-300 px-6 py-3.5 flex flex-col gap-3 shadow-xs z-10 shrink-0">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setIsQueueCollapsed(!isQueueCollapsed)}
              className="p-2 bg-slate-200 hover:bg-slate-300 text-slate-800 rounded-lg transition-colors cursor-pointer border border-slate-300"
              title={isQueueCollapsed ? "Expand Queue Sidebar" : "Collapse Queue Sidebar"}
            >
              {isQueueCollapsed ? <PanelLeft className="w-4 h-4 text-purple-700" /> : <PanelLeftClose className="w-4 h-4" />}
            </button>

            <div className="p-2 rounded-xl bg-purple-600 text-white shadow-xs">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-mono font-bold tracking-wider text-purple-800 bg-purple-100 px-2 py-0.5 rounded border border-purple-300">
                  {selectedPath ? getShortIncidentId(selectedPath.path_id) : 'INC-000'}
                </span>
                <span className="text-xs text-slate-600 font-mono hidden sm:inline font-bold">
                  {selectedPath ? `Full ID: ${selectedPath.path_id}` : 'No active investigation'}
                </span>
              </div>
              <h1 className="text-base md:text-lg font-black text-slate-900 tracking-tight mt-0.5">
                {selectedPath?.reason_for_ranking || 'Active Lateral Movement Investigation'}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <div className="flex items-center bg-slate-200 p-1 rounded-lg border border-slate-300 text-xs font-bold">
              <button
                onClick={() => setActiveViewMode('timeline')}
                className={`px-3 py-1.5 rounded-md flex items-center gap-1.5 transition-all cursor-pointer ${
                  activeViewMode === 'timeline'
                    ? 'bg-purple-600 text-white shadow-xs font-bold'
                    : 'text-slate-700 hover:text-slate-900'
                }`}
              >
                <Activity className="w-3.5 h-3.5" />
                <span>Attack Timeline</span>
              </button>
              <button
                onClick={() => setActiveViewMode('overview')}
                className={`px-3 py-1.5 rounded-md flex items-center gap-1.5 transition-all cursor-pointer ${
                  activeViewMode === 'overview'
                    ? 'bg-purple-600 text-white shadow-xs font-bold'
                    : 'text-slate-700 hover:text-slate-900'
                }`}
              >
                <FileText className="w-3.5 h-3.5" />
                <span>Incident Overview</span>
              </button>
            </div>

            {/* Clear Session Button */}
            <button
              onClick={handleClearSession}
              className="p-2 rounded-lg border text-xs font-extrabold transition-all cursor-pointer flex items-center gap-1.5 bg-slate-200 hover:bg-red-100 hover:text-red-800 text-slate-800 border-slate-300"
              title="Clear active investigation session and telemetry"
            >
              <Trash2 className="w-4 h-4 text-red-600" />
              <span className="hidden md:inline">Clear Session</span>
            </button>

            <button
              onClick={() => setShowOverviewDrawer(!showOverviewDrawer)}
              className={`p-2 rounded-lg border text-xs font-bold transition-all cursor-pointer flex items-center gap-1.5 ${
                showOverviewDrawer 
                  ? 'bg-purple-100 text-purple-900 border-purple-400 font-black' 
                  : 'bg-slate-200 hover:bg-slate-300 text-slate-800 border-slate-300'
              }`}
              title="Toggle Overview Slide-Over Drawer"
            >
              <Eye className="w-4 h-4 text-purple-700" />
              <span className="hidden md:inline">Quick Info</span>
            </button>

            <button 
              onClick={() => setShowUpload(true)}
              className="flex items-center gap-2 px-3.5 py-2 bg-purple-600 hover:bg-purple-700 text-white text-xs font-bold rounded-lg shadow-sm transition-all cursor-pointer border border-purple-500"
            >
              <Upload className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Import Telemetry</span>
            </button>
          </div>
        </div>

        {selectedPath ? (
          <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-2.5 pt-2 border-t border-slate-200">
            <div className="bg-slate-200/70 p-2.5 rounded-lg border border-slate-300 flex flex-col justify-between">
              <span className="text-[9px] uppercase tracking-wider font-bold text-slate-600 block mb-0.5">Risk Impact</span>
              <div className="flex items-center gap-1.5">
                <span className={`w-2 h-2 rounded-full ${riskStyles.dot} animate-pulse`} />
                <span className={`text-[11px] font-extrabold px-1.5 py-0.5 rounded border ${riskStyles.badge}`}>
                  {selectedPath.business_impact}
                </span>
              </div>
            </div>

            <div className="bg-slate-200/70 p-2.5 rounded-lg border border-slate-300 flex flex-col justify-between">
              <span className="text-[9px] uppercase tracking-wider font-bold text-slate-600 block mb-0.5">Confidence Score</span>
              <div>
                <div className="flex items-baseline justify-between mb-0.5">
                  <span className="text-xs font-mono font-extrabold text-purple-800">
                    {formatConfidence(selectedPath.confidence_score)}
                  </span>
                  <span className="text-[8px] text-slate-600 font-mono font-bold">Platt Calibrated</span>
                </div>
                <div className="w-full bg-slate-300 h-1.5 rounded-full overflow-hidden">
                  <div 
                    className={`h-full rounded-full bg-gradient-to-r ${riskStyles.gradient}`} 
                    style={{ width: formatConfidence(selectedPath.confidence_score) }}
                  />
                </div>
              </div>
            </div>

            <div className="bg-slate-200/70 p-2.5 rounded-lg border border-slate-300 flex flex-col justify-between">
              <span className="text-[9px] uppercase tracking-wider font-bold text-slate-600 block mb-0.5">Affected Hosts</span>
              <div className="flex items-center justify-between text-slate-900">
                <span className="text-xs font-mono font-bold flex items-center gap-1">
                  <Server className="w-3 h-3 text-purple-700" />
                  {selectedAffectedHosts.length || 1} Hosts
                </span>
                <span className="text-[9px] text-slate-600 font-mono truncate max-w-[70px] font-bold">
                  {selectedAffectedHosts[0] || 'Local'}
                </span>
              </div>
            </div>

            <div className="bg-slate-200/70 p-2.5 rounded-lg border border-slate-300 flex flex-col justify-between">
              <span className="text-[9px] uppercase tracking-wider font-bold text-slate-600 block mb-0.5">Identities</span>
              <div className="flex items-center gap-1 text-slate-900 text-xs font-mono font-bold">
                <User className="w-3 h-3 text-indigo-700" />
                <span>Domain Admin</span>
              </div>
            </div>

            <div className="bg-slate-200/70 p-2.5 rounded-lg border border-slate-300 flex flex-col justify-between">
              <span className="text-[9px] uppercase tracking-wider font-bold text-slate-600 block mb-0.5">Hops & Duration</span>
              <div className="flex items-center justify-between text-slate-900 font-mono text-xs font-bold">
                <span className="flex items-center gap-1">
                  <Layers className="w-3 h-3 text-purple-700" />
                  {selectedPath.hops.length} Hops
                </span>
                <span className="text-slate-600 text-[9px]">~38m</span>
              </div>
            </div>

            <div className="bg-slate-200/70 p-2.5 rounded-lg border border-slate-300 flex flex-col justify-between">
              <span className="text-[9px] uppercase tracking-wider font-bold text-slate-600 block mb-0.5">MITRE ATT&CK</span>
              <div className="flex flex-wrap gap-1">
                {selectedTechniques.length > 0 ? (
                  selectedTechniques.slice(0, 2).map((t, idx) => (
                    <span key={idx} className="text-[8px] font-mono px-1 py-0.5 bg-purple-100 text-purple-800 rounded border border-purple-300 font-extrabold">
                      {t}
                    </span>
                  ))
                ) : (
                  <span className="text-[9px] text-slate-600 font-mono font-bold">T1021, T1078</span>
                )}
              </div>
            </div>

            <div className="bg-slate-200/70 p-2.5 rounded-lg border border-slate-300 flex flex-col justify-between col-span-2 md:col-span-4 lg:col-span-1">
              <span className="text-[9px] uppercase tracking-wider font-bold text-slate-600 block mb-0.5">SOAR Status</span>
              <div className="flex items-center justify-between">
                <span className="text-[9px] text-emerald-800 font-extrabold flex items-center gap-1">
                  <Zap className="w-3 h-3 text-emerald-700 fill-emerald-200" />
                  Ready
                </span>
                <span className="text-[8px] font-mono text-slate-600 font-bold">Playbook #PB-882</span>
              </div>
            </div>
          </div>
        ) : null}
      </div>

      {/* 2. MAIN WORKSPACE CANVAS */}
      <div className="flex-1 flex overflow-hidden w-full relative">

        {!isQueueCollapsed && (
          <div className="w-[300px] border-r border-slate-300 bg-slate-100 flex flex-col overflow-hidden shrink-0 transition-all duration-300 shadow-xs">
            <div className="px-4 py-3 border-b border-slate-200 bg-slate-200/60 flex items-center justify-between">
              <div>
                <h2 className="text-xs font-bold text-slate-900 uppercase tracking-wider">Investigation Queue</h2>
                <p className="text-[10px] text-slate-600 font-bold">Ranked by APRPE & Impact</p>
              </div>
              <span className="text-[10px] font-mono font-bold px-2 py-0.5 bg-purple-100 text-purple-800 rounded-full border border-purple-300">
                {pathsList.length} Active
              </span>
            </div>

            {loadingPaths ? (
              <div className="flex-1 flex flex-col items-center justify-center gap-3 text-slate-500">
                <Loader2 className="w-7 h-7 text-purple-700 animate-spin" />
                <span className="text-xs font-mono font-bold">Loading paths...</span>
              </div>
            ) : pathsList.length > 0 ? (
              <div className="flex-1 overflow-y-auto divide-y divide-slate-200 scrollbar-thin scrollbar-thumb-slate-300">
                {pathsList.map((path) => {
                  const isSelected = selectedPathId === path.path_id;
                  const pathRiskStyles = getRiskStyles(path.business_impact);

                  return (
                    <button
                      key={path.path_id}
                      onClick={() => setSelectedPathId(path.path_id)}
                      className={`w-full text-left p-3.5 transition-all flex flex-col gap-2 relative group cursor-pointer ${
                        isSelected 
                          ? 'bg-purple-100/90 border-l-4 border-purple-700' 
                          : 'hover:bg-slate-200/70'
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-1.5">
                          <span className="text-[10px] font-mono font-bold text-slate-700 bg-slate-200 px-1.5 py-0.5 rounded border border-slate-300">
                            #{path.route_rank}
                          </span>
                          <span className="text-[11px] font-mono font-extrabold text-slate-900">
                            {getShortIncidentId(path.path_id)}
                          </span>
                        </div>

                        <span className={`text-[9px] font-extrabold px-1.5 py-0.5 rounded border ${pathRiskStyles.badge}`}>
                          {path.business_impact}
                        </span>
                      </div>

                      <div className="mt-0.5">
                        <h3 className="text-xs font-bold text-slate-900 line-clamp-1 group-hover:text-purple-800 transition-colors">
                          {path.reason_for_ranking}
                        </h3>
                        <div className="flex items-center justify-between text-[10px] text-slate-600 mt-1 font-mono">
                          <span>Confidence: <strong className="text-purple-800 font-extrabold">{formatConfidence(path.confidence_score)}</strong></span>
                          <span className="font-bold">~30m</span>
                        </div>
                      </div>

                      <div className="w-full bg-slate-300 h-1.5 rounded-full overflow-hidden mt-1">
                        <div 
                          className={`h-full rounded-full bg-gradient-to-r ${pathRiskStyles.gradient}`} 
                          style={{ width: formatConfidence(path.confidence_score) }}
                        />
                      </div>
                    </button>
                  );
                })}
              </div>
            ) : (
              <div className="flex-1 p-6 flex flex-col items-center justify-center text-center text-slate-500 gap-3">
                <Info className="w-8 h-8 text-purple-700 opacity-60" />
                <span className="text-xs font-mono font-bold">Queue is clear</span>
                <p className="text-[10px] text-slate-600">Import new telemetry to begin a fresh threat investigation.</p>
              </div>
            )}
          </div>
        )}

        {/* Center Main Canvas */}
        <div className="flex-1 overflow-y-auto bg-slate-200/60 p-6 md:p-8 flex flex-col scrollbar-thin scrollbar-thumb-slate-300">
          
          {loadingDetails ? (
            <div className="flex-1 flex flex-col items-center justify-center gap-3 text-slate-500">
              <Loader2 className="w-8 h-8 text-purple-700 animate-spin" />
              <span className="text-xs font-mono font-bold">Reconstructing attack session hops...</span>
            </div>
          ) : selectedPath ? (

            activeViewMode === 'timeline' ? (
              <div className="flex flex-col gap-6 max-w-5xl mx-auto w-full">
                <div className="flex items-center justify-between border-b border-slate-300 pb-4">
                  <div>
                    <h2 className="text-lg font-black text-slate-900 tracking-tight flex items-center gap-2">
                      <Activity className="w-5 h-5 text-purple-700" />
                      Attack Timeline & Event Chain
                    </h2>
                    <p className="text-xs text-slate-600 font-bold mt-0.5">
                      Time-ordered sequence of reconstructed session transitions
                    </p>
                  </div>

                  <div className="flex items-center gap-3 font-mono text-xs">
                    <span className="text-slate-600 font-bold">Chain Length:</span>
                    <span className="px-3 py-1 bg-purple-100 text-purple-800 rounded-lg border border-purple-300 font-extrabold">
                      {selectedPath.hops.length} Hops
                    </span>
                  </div>
                </div>

                {/* Event Chain Timeline */}
                <div className="relative pl-8 md:pl-10 border-l-2 border-slate-300 space-y-8 my-2">
                  {selectedPath.hops.map((hop, idx) => {
                    const categoryStyles = getEventCategoryStyles(hop);
                    const isExpanded = !!expandedEvents[hop.hop_index];

                    return (
                      <div key={hop.hop_index} className="relative group">
                        <span className={`absolute -left-[41px] md:-left-[49px] top-3.5 w-8 h-8 rounded-full border border-slate-200 flex items-center justify-center text-xs font-black font-mono transition-transform duration-300 group-hover:scale-110 ${categoryStyles.timelineDot}`}>
                          {hop.hop_index + 1}
                        </span>

                        <div className={`border rounded-xl p-5 md:p-6 transition-all duration-300 shadow-sm ${categoryStyles.cardBorder}`}>
                          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/80 pb-3.5 mb-4">
                            <div className="flex items-center gap-2.5">
                              <Clock className="w-4 h-4 text-slate-500" />
                              <span className="text-xs font-mono font-bold text-slate-800">{hop.timestamp}</span>
                              <span className={`text-[10px] px-2.5 py-0.5 rounded font-mono border ${categoryStyles.badge}`}>
                                {categoryStyles.label}
                              </span>
                            </div>

                            {hop.technique_id && (
                              <span className="px-2.5 py-1 bg-purple-100 border border-purple-300 rounded-lg text-xs text-purple-800 font-mono font-black flex items-center gap-1.5">
                                <Target className="w-3.5 h-3.5 text-purple-700" />
                                {hop.technique_id} - {hop.technique_name}
                              </span>
                            )}
                          </div>

                          <div className="grid grid-cols-1 md:grid-cols-7 items-center gap-4 bg-slate-200/70 p-4 rounded-xl border border-slate-300 my-3">
                            <div className="md:col-span-3 flex items-center gap-3">
                              <Server className="w-5 h-5 text-slate-700 shrink-0" />
                              <div>
                                <span className="text-[10px] text-slate-600 uppercase tracking-wider block font-mono font-bold">Source Entity</span>
                                <span className="font-mono text-sm font-black text-slate-900 truncate block">{hop.source_host}</span>
                              </div>
                            </div>

                            <div className="md:col-span-1 flex items-center justify-center py-2 md:py-0">
                              <ArrowRight className="w-5 h-5 text-purple-700" />
                            </div>

                            <div className="md:col-span-3 flex items-center gap-3">
                              <Server className="w-5 h-5 text-purple-700 shrink-0" />
                              <div>
                                <span className="text-[10px] text-slate-600 uppercase tracking-wider block font-mono font-bold">Target Entity</span>
                                <span className="font-mono text-sm font-black text-purple-800 truncate block">{hop.target_host}</span>
                              </div>
                            </div>
                          </div>

                          <div className="flex flex-wrap items-center gap-2.5 mt-4 text-xs font-mono">
                            {hop.rule_title && (
                              <div className="flex items-center gap-1.5 px-3 py-1.5 bg-amber-100 border border-amber-300 rounded-lg text-amber-900 font-bold">
                                <AlertTriangle className="w-3.5 h-3.5 text-amber-700" />
                                <span>{hop.rule_title}</span>
                              </div>
                            )}

                            <div className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-200/80 border border-slate-300 rounded-lg text-slate-900 font-bold">
                              <Cpu className="w-3.5 h-3.5 text-indigo-700" />
                              <span>Anomaly Score: <strong className="text-indigo-800 font-black">{(hop.anomaly_score * 100).toFixed(0)}%</strong></span>
                            </div>

                            <div className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-200/80 border border-slate-300 rounded-lg text-slate-900 font-bold">
                              <Sparkles className="w-3.5 h-3.5 text-purple-700" />
                              <span>LightGBM Link Prob: <strong className="text-purple-800 font-black">{(hop.confidence_score * 100).toFixed(0)}%</strong></span>
                            </div>
                          </div>

                          <div className="mt-4 pt-3 border-t border-slate-200/80 flex justify-end">
                            <button
                              onClick={() => toggleEventExpand(hop.hop_index)}
                              className="text-xs font-mono font-bold text-slate-600 hover:text-purple-800 flex items-center gap-1 cursor-pointer transition-colors"
                            >
                              <span>{isExpanded ? 'Hide Technical Details' : 'Show Technical Details'}</span>
                              {isExpanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                            </button>
                          </div>

                          {isExpanded && (
                            <div className="mt-4 p-4 bg-slate-200/80 rounded-xl border border-slate-300 text-xs font-mono space-y-3 animate-fadeIn">
                              <div>
                                <span className="text-slate-600 block text-[10px] uppercase tracking-wider mb-1 font-bold">Observed Event Type</span>
                                <span className="text-slate-900 font-extrabold">{hop.event_type}</span>
                              </div>

                              {hop.command_line && (
                                <div>
                                  <span className="text-slate-600 block text-[10px] uppercase tracking-wider mb-1 font-bold">Command Line Telemetry</span>
                                  <div className="p-3 bg-slate-100 rounded-lg border border-slate-300 text-slate-900 break-all select-all font-bold shadow-xs">
                                    {hop.command_line}
                                  </div>
                                </div>
                              )}

                              {hop.rule_id && (
                                <div>
                                  <span className="text-slate-600 block text-[10px] uppercase tracking-wider mb-1 font-bold">Sigma Rule ID</span>
                                  <span className="text-purple-800 font-black">{hop.rule_id}</span>
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            ) : (

              /* MODE 2: INCIDENT OVERVIEW CANVAS */
              <div className="space-y-6 max-w-4xl mx-auto w-full font-sans">
                <div className="border-b border-slate-300 pb-4">
                  <h2 className="text-lg font-black text-slate-900 tracking-tight flex items-center gap-2">
                    <FileText className="w-5 h-5 text-purple-700" />
                    Executive Incident Overview
                  </h2>
                  <p className="text-xs text-slate-600 font-bold mt-0.5">High-level triage summary and asset impact</p>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                  <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-3 md:col-span-2 shadow-xs">
                    <h3 className="text-xs font-bold text-slate-800 uppercase tracking-wider">Executive Summary</h3>
                    <p className="text-xs text-slate-900 leading-relaxed bg-slate-200/60 p-4 rounded-xl border border-slate-300 font-sans font-medium">
                      {selectedPath.explanation_narrative || 'Deterministic path reconstruction identified high-confidence lateral movement transitions across session boundaries.'}
                    </p>
                  </div>

                  <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-3 shadow-xs">
                    <h3 className="text-xs font-bold text-slate-800 uppercase tracking-wider">Risk Impact Rating</h3>
                    <div className="p-4 bg-slate-200/60 rounded-xl border border-slate-300 flex items-center justify-between">
                      <span className={`text-sm font-extrabold px-3 py-1 rounded border ${riskStyles.badge}`}>
                        {selectedPath.business_impact}
                      </span>
                      <span className="text-xs text-slate-600 font-mono font-bold">Critical Tier Asset Impact</span>
                    </div>
                  </div>

                  <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-3 shadow-xs">
                    <h3 className="text-xs font-bold text-slate-800 uppercase tracking-wider">Platt Calibrated Confidence</h3>
                    <div className="p-4 bg-slate-200/60 rounded-xl border border-slate-300 space-y-2">
                      <div className="flex justify-between items-center font-mono">
                        <span className="text-slate-600 text-xs font-bold">Path Score</span>
                        <span className="text-purple-800 font-black text-base">{formatConfidence(selectedPath.confidence_score)}</span>
                      </div>
                      <div className="w-full bg-slate-300 h-2 rounded-full overflow-hidden">
                        <div 
                          className={`h-full rounded-full bg-gradient-to-r ${riskStyles.gradient}`} 
                          style={{ width: formatConfidence(selectedPath.confidence_score) }}
                        />
                      </div>
                    </div>
                  </div>

                  <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-3 shadow-xs">
                    <h3 className="text-xs font-bold text-slate-800 uppercase tracking-wider">Impacted Assets</h3>
                    <div className="space-y-2 font-mono text-xs">
                      {selectedAffectedHosts.map((host, idx) => (
                        <div key={idx} className="p-2.5 bg-slate-200/60 rounded-lg border border-slate-300 flex items-center justify-between">
                          <span className="text-slate-900 font-bold flex items-center gap-2">
                            <Server className="w-4 h-4 text-purple-700" />
                            {host}
                          </span>
                          <span className="text-[10px] text-slate-600 font-bold">Domain Controller / Workstation</span>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="bg-slate-100 border border-slate-300 rounded-xl p-5 space-y-3 shadow-xs">
                    <h3 className="text-xs font-bold text-slate-800 uppercase tracking-wider">Recommended Action</h3>
                    <div className="p-4 bg-red-100 border border-red-300 rounded-xl text-xs text-red-900 leading-relaxed font-bold">
                      Enforce host containment on <strong className="font-mono text-red-950">{selectedAffectedHosts[0] || 'target host'}</strong> via SOAR playbook #PB-882 to block potential credential dumping.
                    </div>
                  </div>
                </div>

                <div className="pt-6 border-t border-slate-300 grid grid-cols-1 md:grid-cols-3 gap-4">
                  <Link
                    to="/narrative"
                    className="p-4 bg-slate-100 hover:bg-slate-200/80 border border-slate-300 rounded-xl text-xs text-purple-800 font-extrabold flex items-center justify-between transition-all group shadow-xs"
                  >
                    <span className="flex items-center gap-2">
                      <FileText className="w-4 h-4" />
                      Full Campaign Narrative
                    </span>
                    <ChevronRight className="w-4 h-4 text-slate-500 group-hover:text-purple-700" />
                  </Link>

                  <Link
                    to="/confidence"
                    className="p-4 bg-slate-100 hover:bg-slate-200/80 border border-slate-300 rounded-xl text-xs text-indigo-800 font-extrabold flex items-center justify-between transition-all group shadow-xs"
                  >
                    <span className="flex items-center gap-2">
                      <Sliders className="w-4 h-4" />
                      Confidence & PECM
                    </span>
                    <ChevronRight className="w-4 h-4 text-slate-500 group-hover:text-indigo-700" />
                  </Link>

                  <Link
                    to="/soar"
                    className="p-4 bg-slate-100 hover:bg-slate-200/80 border border-slate-300 rounded-xl text-xs text-red-800 font-extrabold flex items-center justify-between transition-all group shadow-xs"
                  >
                    <span className="flex items-center gap-2">
                      <Zap className="w-4 h-4" />
                      SOAR Response Center
                    </span>
                    <ChevronRight className="w-4 h-4 text-slate-500 group-hover:text-red-700" />
                  </Link>
                </div>
              </div>
            )
          ) : (
            /* EMPTY STATE WHEN SESSION CLEARED */
            <div className="flex-1 flex flex-col items-center justify-center text-slate-600 gap-4 p-8 border-2 border-dashed border-slate-300 rounded-2xl bg-slate-100/50 my-auto">
              <div className="p-4 rounded-full bg-purple-100 text-purple-700 shadow-xs">
                <Shield className="w-10 h-10" />
              </div>
              <div className="text-center max-w-md space-y-1">
                <h3 className="text-base font-black text-slate-900">Session Workspace Clear</h3>
                <p className="text-xs text-slate-600 font-medium">
                  The active investigation session has been cleared. Import custom EVTX, Sysmon, JSON, or CSV log files to run the attack path reconstruction pipeline.
                </p>
              </div>

              <div className="flex items-center gap-3 mt-2">
                <button
                  onClick={() => setShowUpload(true)}
                  className="px-5 py-2.5 bg-purple-600 hover:bg-purple-700 text-white rounded-xl text-xs font-black transition-all flex items-center gap-2 shadow-md cursor-pointer"
                >
                  <Upload className="w-4 h-4" />
                  Import Telemetry Log Files
                </button>
                <button
                  onClick={() => loadPaths(true)}
                  className="px-4 py-2.5 bg-slate-200 hover:bg-slate-300 text-slate-800 rounded-xl text-xs font-bold transition-all flex items-center gap-1.5 border border-slate-300 cursor-pointer"
                >
                  <RotateCcw className="w-4 h-4 text-slate-600" />
                  Reload Benchmark Data
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Quick Overview Drawer */}
        {showOverviewDrawer && selectedPath && (
          <div className="absolute right-0 top-0 bottom-0 w-80 bg-slate-100 border-l border-slate-300 shadow-2xl p-5 overflow-y-auto z-20 font-sans space-y-5 animate-slideLeft">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <h3 className="text-xs font-extrabold text-slate-900 uppercase tracking-wider flex items-center gap-2">
                <Eye className="w-4 h-4 text-purple-700" />
                Quick Info Drawer
              </h3>
              <button
                onClick={() => setShowOverviewDrawer(false)}
                className="p-1 hover:bg-slate-200 text-slate-500 hover:text-slate-900 rounded cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-4">
              <div>
                <span className="text-[10px] text-slate-600 uppercase font-bold tracking-wider block mb-1">Incident Narrative</span>
                <p className="text-xs text-slate-900 bg-slate-200/60 p-3 rounded-lg border border-slate-300 leading-relaxed font-sans font-medium">
                  {selectedPath.explanation_narrative || 'High confidence lateral movement sequence.'}
                </p>
              </div>

              <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                <div className="p-2.5 bg-slate-200/60 rounded-lg border border-slate-300">
                  <span className="text-[9px] text-slate-600 font-bold block uppercase">Risk</span>
                  <span className={`font-extrabold text-xs px-1.5 py-0.5 rounded border ${riskStyles.badge} inline-block mt-1`}>
                    {selectedPath.business_impact}
                  </span>
                </div>
                <div className="p-2.5 bg-slate-200/60 rounded-lg border border-slate-300">
                  <span className="text-[9px] text-slate-600 font-bold block uppercase">Confidence</span>
                  <span className="text-purple-800 font-extrabold text-xs block mt-1">
                    {formatConfidence(selectedPath.confidence_score)}
                  </span>
                </div>
              </div>

              <div>
                <span className="text-[10px] text-slate-600 uppercase font-bold tracking-wider block mb-1">MITRE ATT&CK</span>
                <div className="flex flex-wrap gap-1">
                  {selectedTechniques.length > 0 ? (
                    selectedTechniques.map((t, idx) => (
                      <span key={idx} className="text-[10px] font-mono px-2 py-0.5 bg-purple-100 text-purple-800 rounded border border-purple-300 font-bold">
                        {t}
                      </span>
                    ))
                  ) : (
                    <span className="text-[10px] text-slate-600 font-mono font-bold">T1021, T1078</span>
                  )}
                </div>
              </div>

              <div className="pt-3 border-t border-slate-200">
                <Link
                  to="/narrative"
                  className="w-full py-2 bg-purple-600 hover:bg-purple-700 text-white rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-1.5 shadow-xs"
                >
                  <span>Open Full Campaign Narrative</span>
                  <ChevronRight className="w-3.5 h-3.5" />
                </Link>
              </div>
            </div>
          </div>
        )}

      </div>

      {showUpload && (
        <UploadWizard 
          onUploadSuccess={handleUploadSuccess} 
          onClose={() => setShowUpload(false)} 
        />
      )}

      {showProcessing && activeRawFile && (
        <ProcessingMonitor 
          file={activeRawFile} 
          onComplete={handleProcessingComplete} 
          onClose={() => setShowProcessing(false)}
        />
      )}
    </div>
  )
}

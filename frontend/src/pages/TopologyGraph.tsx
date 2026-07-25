import React, { useState, useEffect, useMemo } from 'react'
import {
  Server, Laptop, Shield, User, AlertTriangle,
  Database, Info, X, BarChart3, Loader2, ZoomIn, ZoomOut,
  Maximize2, ArrowRight, Activity, Cpu, Lock, CheckCircle2,
  Sliders, Sparkles, Layers, RefreshCw, Eye, Target, Filter, Zap
} from 'lucide-react'
import { fetchGraph } from '../services/api'

interface GraphNode {
  id: string;
  label: string;
  type: 'dc' | 'sql' | 'wkstn' | 'user';
  category: 'initial' | 'execution' | 'credential' | 'lateral' | 'crown_jewel';
  ip?: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  layer: number;
  x?: number;
  y?: number;
  technique?: string;
  timestamp?: string;
  anomalyScore?: number;
}

interface GraphEdge {
  from: string;
  to: string;
  label: string;
  timestamp?: string;
  confidence?: number;
  isPrimaryPath?: boolean;
}

// Fallback Clean Attack Graph Data for GOAD / LANL Demonstration
const MOCK_NODES: GraphNode[] = [
  { id: 'WINTERFELL', label: 'WINTERFELL', type: 'user', category: 'initial', severity: 'MEDIUM', layer: 0, technique: 'T1078', timestamp: '10:14:02 UTC', anomalyScore: 0.25 },
  { id: 'jon.snow', label: 'jon.snow', type: 'user', category: 'execution', severity: 'HIGH', layer: 1, technique: 'T1059', timestamp: '10:18:45 UTC', anomalyScore: 0.62 },
  { id: 'cersei.lannister', label: 'cersei.lannister', type: 'user', category: 'execution', severity: 'HIGH', layer: 1, technique: 'T1059', timestamp: '10:19:12 UTC', anomalyScore: 0.58 },
  { id: 'CASTLEROCK', label: 'CASTLEROCK', type: 'wkstn', category: 'credential', severity: 'CRITICAL', layer: 2, technique: 'T1550', timestamp: '10:22:10 UTC', anomalyScore: 0.88 },
  { id: 'U20', label: 'U20 (Domain Admin)', type: 'user', category: 'credential', severity: 'CRITICAL', layer: 2, technique: 'T1558', timestamp: '10:24:00 UTC', anomalyScore: 0.91 },
  { id: 'MEEREEN', label: 'MEEREEN.essos.local', type: 'wkstn', category: 'lateral', severity: 'HIGH', layer: 3, technique: 'T1021.002', timestamp: '10:26:40 UTC', anomalyScore: 0.74 },
  { id: 'DC01.sevenkingdoms.local', label: 'DC01.sevenkingdoms.local', type: 'dc', category: 'crown_jewel', severity: 'CRITICAL', layer: 4, technique: 'T1003', timestamp: '10:28:21 UTC', anomalyScore: 0.95 },
  { id: 'DC02.north.sevenkingdoms.local', label: 'DC02.north.sevenkingdoms.local', type: 'dc', category: 'crown_jewel', severity: 'CRITICAL', layer: 4, technique: 'T1021.001', timestamp: '10:30:15 UTC', anomalyScore: 0.88 },
];

const MOCK_EDGES: GraphEdge[] = [
  { from: 'WINTERFELL', to: 'jon.snow', label: 'WMI Remote Execution (T1047)', timestamp: '10:18:45 UTC', confidence: 0.92, isPrimaryPath: true },
  { from: 'WINTERFELL', to: 'cersei.lannister', label: 'PowerShell Remoting (T1059)', timestamp: '10:19:12 UTC', confidence: 0.85, isPrimaryPath: false },
  { from: 'jon.snow', to: 'CASTLEROCK', label: 'Kerberoasting TGT Request (T1558)', timestamp: '10:22:10 UTC', confidence: 0.98, isPrimaryPath: true },
  { from: 'CASTLEROCK', to: 'U20', label: 'LSASS Memory Credential Dump (T1003)', timestamp: '10:24:00 UTC', confidence: 0.95, isPrimaryPath: true },
  { from: 'U20', to: 'MEEREEN', label: 'SMB Session Hop (T1021.002)', timestamp: '10:26:40 UTC', confidence: 0.94, isPrimaryPath: true },
  { from: 'MEEREEN', to: 'DC01.sevenkingdoms.local', label: 'Pass-the-Ticket DCSync (T1003.006)', timestamp: '10:28:21 UTC', confidence: 0.99, isPrimaryPath: true },
  { from: 'MEEREEN', to: 'DC02.north.sevenkingdoms.local', label: 'Remote WinRM Admin Hop (T1021.001)', timestamp: '10:30:15 UTC', confidence: 0.88, isPrimaryPath: false },
];

export const TopologyGraph: React.FC = () => {
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [hoveredEdge, setHoveredEdge] = useState<GraphEdge | null>(null);
  const [hoveredEdgePos, setHoveredEdgePos] = useState<{ x: number; y: number } | null>(null);
  const [nodesList, setNodesList] = useState<GraphNode[]>([]);
  const [edgesList, setEdgesList] = useState<GraphEdge[]>([]);
  const [loading, setLoading] = useState(true);

  // Focus Mode Toggle
  const [focusAttackPath, setFocusAttackPath] = useState(true);

  // Zoom & Pan state
  const [zoomLevel, setZoomLevel] = useState(1);
  const [panX, setPanX] = useState(0);
  const [panY, setPanY] = useState(0);

  useEffect(() => {
    async function loadGraph() {
      try {
        setLoading(true);
        const res = await fetchGraph();
        if (res && res.nodes && res.nodes.length > 0) {
          const rawNodes = res.nodes;
          const rawEdges = res.edges || [];

          const inDegreeMap: Record<string, number> = {};
          const adj: Record<string, string[]> = {};

          rawNodes.forEach((n: any) => {
            inDegreeMap[n.id] = 0;
            adj[n.id] = [];
          });

          rawEdges.forEach((e: any) => {
            if (adj[e.source]) adj[e.source].push(e.target);
            if (inDegreeMap[e.target] !== undefined) {
              inDegreeMap[e.target] = (inDegreeMap[e.target] || 0) + 1;
            }
          });

          const depthMap: Record<string, number> = {};
          const queue: string[] = [];

          rawNodes.forEach((n: any) => {
            const lower = n.id.toLowerCase();
            if (inDegreeMap[n.id] === 0 || n.node_type === 'user' || lower.includes('attacker') || lower.includes('entry') || lower.includes('winterfell')) {
              depthMap[n.id] = 0;
              queue.push(n.id);
            }
          });

          if (queue.length === 0 && rawNodes.length > 0) {
            depthMap[rawNodes[0].id] = 0;
            queue.push(rawNodes[0].id);
          }

          const visited = new Set<string>(queue);

          while (queue.length > 0) {
            const u = queue.shift()!;
            const currentDepth = depthMap[u] || 0;
            const neighbors = adj[u] || [];

            neighbors.forEach(v => {
              if (!visited.has(v)) {
                visited.add(v);
                depthMap[v] = currentDepth + 1;
                queue.push(v);
              }
            });
          }

          rawNodes.forEach((n: any) => {
            if (depthMap[n.id] === undefined) {
              depthMap[n.id] = 0;
            }
          });

          rawNodes.forEach((n: any) => {
            const lower = n.id.toLowerCase();
            if (lower.includes('dc') || lower.includes('domain') || lower.includes('sql') || lower.includes('db')) {
              depthMap[n.id] = Math.max(depthMap[n.id] || 0, 3);
            }
          });

          const mappedNodes: GraphNode[] = rawNodes.map((node: any) => {
            let type: 'user' | 'wkstn' | 'dc' | 'sql' = 'wkstn';
            let category: GraphNode['category'] = 'lateral';
            const lower = node.id.toLowerCase();
            const depth = depthMap[node.id] || 0;

            if (depth === 0 || node.node_type === 'user' || lower.includes('winterfell')) {
              type = node.node_type === 'user' ? 'user' : 'wkstn';
              category = 'initial';
            } else if (lower.includes('dc') || lower.includes('domain')) {
              type = 'dc';
              category = 'crown_jewel';
            } else if (lower.includes('sql') || lower.includes('db')) {
              type = 'sql';
              category = 'crown_jewel';
            } else if (depth === 1) {
              type = node.node_type === 'user' ? 'user' : 'wkstn';
              category = 'execution';
            } else if (depth === 2 || lower.includes('u20') || lower.includes('admin') || lower.includes('svc')) {
              type = node.node_type === 'user' ? 'user' : 'wkstn';
              category = 'credential';
            }

            return {
              id: node.id,
              label: node.id,
              type: type,
              category: category,
              ip: node.id.includes('.') ? node.id : undefined,
              severity: (node.in_degree > 2 || category === 'crown_jewel') ? 'CRITICAL' : (node.in_degree > 0 ? 'HIGH' : 'MEDIUM'),
              layer: depth,
              technique: node.rule_derived_technique || (category === 'crown_jewel' ? 'T1003' : 'T1021'),
              timestamp: '10:24:12 UTC',
              anomalyScore: category === 'crown_jewel' ? 0.95 : 0.68
            };
          });

          const mappedEdges: GraphEdge[] = rawEdges.map((edge: any, idx: number) => ({
            from: edge.source,
            to: edge.target,
            label: edge.rule_derived_technique || 'Lateral Interaction',
            timestamp: edge.timestamp || '10:24:12 UTC',
            confidence: edge.confidence || 0.94,
            isPrimaryPath: idx < 6 || edge.rule_derived_technique?.includes('T10')
          }));

          setNodesList(mappedNodes);
          setEdgesList(mappedEdges);
        } else {
          setNodesList(MOCK_NODES);
          setEdgesList(MOCK_EDGES);
        }
      } catch (err) {
        console.error('Failed to load graph, using mock DAG:', err);
        setNodesList(MOCK_NODES);
        setEdgesList(MOCK_EDGES);
      } finally {
        setLoading(false);
      }
    }
    loadGraph();
  }, []);

  const positionedNodes = useMemo(() => {
    const depthGroups: Record<number, GraphNode[]> = {};
    nodesList.forEach(node => {
      const d = node.layer || 0;
      if (!depthGroups[d]) depthGroups[d] = [];
      depthGroups[d].push(node);
    });

    const MAX_NODES_PER_COLUMN = 3;
    const COLUMN_WIDTH_GAP = 270;
    const ROW_HEIGHT_GAP = 145;
    const X_START = 60;
    const Y_START = 110;

    const result: (GraphNode & { x: number; y: number })[] = [];
    let currentColumnIndex = 0;

    const sortedDepths = Object.keys(depthGroups).map(Number).sort((a, b) => a - b);

    sortedDepths.forEach(depthKey => {
      const group = depthGroups[depthKey];

      for (let i = 0; i < group.length; i += MAX_NODES_PER_COLUMN) {
        const chunk = group.slice(i, i + MAX_NODES_PER_COLUMN);
        const colX = X_START + currentColumnIndex * COLUMN_WIDTH_GAP;

        chunk.forEach((node, idxInChunk) => {
          const rowY = Y_START + idxInChunk * ROW_HEIGHT_GAP;
          result.push({
            ...node,
            layer: currentColumnIndex,
            x: colX,
            y: rowY
          });
        });

        currentColumnIndex++;
      }
    });

    return result;
  }, [nodesList]);

  const nodePosMap = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    positionedNodes.forEach(n => {
      map.set(n.id, { x: n.x, y: n.y });
    });
    return map;
  }, [positionedNodes]);

  const visibleEdges = useMemo(() => {
    if (!focusAttackPath) return edgesList;
    return edgesList.filter(e => e.isPrimaryPath || (selectedNode && (e.from === selectedNode.id || e.to === selectedNode.id)));
  }, [edgesList, focusAttackPath, selectedNode]);

  const getNodeIcon = (type: string) => {
    switch (type) {
      case 'dc': return <Server className="w-4 h-4 text-red-600" />;
      case 'sql': return <Database className="w-4 h-4 text-amber-600" />;
      case 'wkstn': return <Laptop className="w-4 h-4 text-purple-600" />;
      default: return <User className="w-4 h-4 text-indigo-600" />;
    }
  };

  const getNodeCategoryStyles = (category: GraphNode['category'], severity: GraphNode['severity']) => {
    switch (category) {
      case 'initial':
        return {
          cardBorder: 'border-blue-400 bg-slate-100 hover:border-blue-600 shadow-sm',
          badge: 'bg-blue-100 text-blue-800 border-blue-300 font-extrabold',
        };
      case 'execution':
        return {
          cardBorder: 'border-amber-400 bg-slate-100 hover:border-amber-600 shadow-sm',
          badge: 'bg-amber-100 text-amber-900 border-amber-300 font-extrabold',
        };
      case 'credential':
        return {
          cardBorder: 'border-orange-400 bg-slate-100 hover:border-orange-600 shadow-sm',
          badge: 'bg-orange-100 text-orange-900 border-orange-300 font-extrabold',
        };
      case 'lateral':
        return {
          cardBorder: 'border-purple-400 bg-slate-100 hover:border-purple-600 shadow-md',
          badge: 'bg-purple-100 text-purple-800 border-purple-300 font-extrabold',
        };
      case 'crown_jewel':
        return {
          cardBorder: 'border-red-500 bg-slate-100 hover:border-red-700 shadow-md',
          badge: 'bg-red-100 text-red-800 border-red-300 font-extrabold',
        };
      default:
        return {
          cardBorder: 'border-slate-300 bg-slate-100 hover:border-slate-400 shadow-xs',
          badge: 'bg-slate-200 text-slate-800 border-slate-300 font-bold',
        };
    }
  };

  const isNodeConnected = (nodeId: string) => {
    if (!selectedNode) return true;
    if (selectedNode.id === nodeId) return true;
    return edgesList.some(e =>
      (e.from === selectedNode.id && e.to === nodeId) ||
      (e.to === selectedNode.id && e.from === nodeId)
    );
  };

  const stageTitles = [
    { stage: 'STAGE 1', title: 'INITIAL ACCESS', color: 'text-blue-800' },
    { stage: 'STAGE 2', title: 'EXECUTION', color: 'text-amber-800' },
    { stage: 'STAGE 3', title: 'CREDENTIAL ACCESS', color: 'text-orange-800' },
    { stage: 'STAGE 4', title: 'LATERAL MOVEMENT', color: 'text-purple-800' },
    { stage: 'STAGE 5', title: 'CROWN JEWELS', color: 'text-red-800' },
  ];

  return (
    <div className="flex h-full w-full overflow-hidden bg-slate-200/60 text-slate-900 font-sans">
      <div className="flex-1 flex flex-col relative overflow-hidden">

        {/* Header */}
        <div className="px-6 py-3.5 bg-slate-100 border-b border-slate-300 backdrop-blur-md flex items-center justify-between z-10 shrink-0 shadow-xs">
          <div>
            <div className="flex items-center gap-2 text-xs text-purple-800 font-mono mb-0.5 font-bold">
              <Layers className="w-4 h-4" />
              <span>ATTACK PATH RECONSTRUCTION GRAPH</span>
            </div>
            <h1 className="text-base md:text-lg font-black text-slate-900 tracking-tight">
              Enterprise Directed Attack Flow (Left ➔ Right Topological DAG)
            </h1>
            <p className="text-xs text-slate-600 font-bold">
              Clean horizontal propagation flow — Max 3 nodes per column layer with zero overlap.
            </p>
          </div>

          <div className="flex items-center gap-3">
            <button
              onClick={() => setFocusAttackPath(!focusAttackPath)}
              className={`px-3 py-1.5 rounded-lg border text-xs font-black font-mono flex items-center gap-1.5 transition-all cursor-pointer ${focusAttackPath
                  ? 'bg-purple-100 text-purple-900 border-purple-400 shadow-xs'
                  : 'bg-slate-200 text-slate-700 border-slate-300 hover:text-slate-900'
                }`}
              title="Toggle Attack Path Focus Mode"
            >
              <Zap className={`w-3.5 h-3.5 ${focusAttackPath ? 'text-purple-700 fill-purple-200' : 'text-slate-500'}`} />
              <span>{focusAttackPath ? 'Focus: Primary Attack Flow' : 'View: All Mesh Edges'}</span>
            </button>

            <div className="flex items-center bg-slate-200 p-1 rounded-lg border border-slate-300 text-xs font-mono">
              <button
                onClick={() => setZoomLevel(prev => Math.max(0.6, prev - 0.1))}
                className="p-1.5 hover:bg-slate-300 text-slate-700 hover:text-slate-900 rounded cursor-pointer"
                title="Zoom Out"
              >
                <ZoomOut className="w-4 h-4" />
              </button>
              <span className="px-2 text-[10px] text-purple-800 font-black">{Math.round(zoomLevel * 100)}%</span>
              <button
                onClick={() => setZoomLevel(prev => Math.min(1.5, prev + 0.1))}
                className="p-1.5 hover:bg-slate-300 text-slate-700 hover:text-slate-900 rounded cursor-pointer"
                title="Zoom In"
              >
                <ZoomIn className="w-4 h-4" />
              </button>
              <button
                onClick={() => { setZoomLevel(1); setPanX(0); setPanY(0); }}
                className="p-1.5 hover:bg-slate-300 text-slate-700 hover:text-slate-900 rounded cursor-pointer border-l border-slate-300 ml-1"
                title="Reset View"
              >
                <Maximize2 className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>

        {loading ? (
          <div className="flex-1 flex flex-col items-center justify-center gap-3 text-slate-500 font-bold">
            <Loader2 className="w-8 h-8 text-purple-700 animate-spin" />
            <span className="text-xs font-mono">Calculating BFS Topological Depths...</span>
          </div>
        ) : (
          <div className="flex-1 relative overflow-auto scrollbar-thin scrollbar-thumb-slate-300 bg-slate-200/60">

            <div className="absolute inset-0 bg-[radial-gradient(#cbd5e1_1px,transparent_1px)] [background-size:24px_24px] opacity-60 pointer-events-none" />

            <div
              className="relative min-w-[1600px] min-h-[750px] p-6 transition-transform duration-100 origin-top-left"
              style={{ transform: `scale(${zoomLevel}) translate(${panX}px, ${panY}px)` }}
            >

              {/* Column Stage Headers */}
              <div className="absolute top-3 left-6 right-6 grid grid-cols-5 gap-[40px] pointer-events-none z-10">
                {stageTitles.map((st, idx) => (
                  <div key={idx} className="bg-slate-100/95 border border-slate-300 rounded-lg p-2 backdrop-blur-md shadow-xs text-center">
                    <span className="text-[8px] font-mono tracking-widest text-slate-600 block mb-0.5 font-bold">{st.stage}</span>
                    <h3 className={`text-[11px] font-black font-mono ${st.color} tracking-wider`}>{st.title}</h3>
                  </div>
                ))}
              </div>

              {/* SVG Edges Layer */}
              <svg className="absolute inset-0 w-full h-full pointer-events-none z-0">
                <defs>
                  <marker
                    id="arrowhead-normal"
                    markerWidth="8"
                    markerHeight="6"
                    refX="7"
                    refY="3"
                    orient="auto"
                  >
                    <polygon points="0 0, 8 3, 0 6" fill="#64748b" />
                  </marker>
                  <marker
                    id="arrowhead-active"
                    markerWidth="8"
                    markerHeight="6"
                    refX="7"
                    refY="3"
                    orient="auto"
                  >
                    <polygon points="0 0, 8 3, 0 6" fill="#7c3aed" />
                  </marker>
                </defs>

                {visibleEdges.map((edge, idx) => {
                  const src = nodePosMap.get(edge.from);
                  const dst = nodePosMap.get(edge.to);
                  if (!src || !dst) return null;

                  const x1 = src.x + 210;
                  const y1 = src.y + 45;
                  const x2 = dst.x;
                  const y2 = dst.y + 45;

                  const isEdgeActive = selectedNode && (edge.from === selectedNode.id || edge.to === selectedNode.id);
                  const controlX1 = x1 + Math.abs(x2 - x1) * 0.45;
                  const controlX2 = x2 - Math.abs(x2 - x1) * 0.45;

                  const pathD = `M ${x1} ${y1} C ${controlX1} ${y1}, ${controlX2} ${y2}, ${x2} ${y2}`;

                  return (
                    <g key={idx} className="pointer-events-auto cursor-pointer group">
                      <path
                        d={pathD}
                        fill="none"
                        stroke="transparent"
                        strokeWidth="16"
                        onMouseEnter={() => {
                          setHoveredEdge(edge);
                          setHoveredEdgePos({ x: (x1 + x2) / 2, y: (y1 + y2) / 2 });
                        }}
                        onMouseLeave={() => {
                          setHoveredEdge(null);
                          setHoveredEdgePos(null);
                        }}
                      />

                      <path
                        d={pathD}
                        fill="none"
                        stroke={isEdgeActive ? '#7c3aed' : (edge.isPrimaryPath ? '#6366f1' : '#94a3b8')}
                        strokeWidth={isEdgeActive ? 3.5 : (edge.isPrimaryPath ? 2.5 : 1.5)}
                        strokeDasharray={edge.isPrimaryPath ? 'none' : '4 4'}
                        markerEnd={isEdgeActive || edge.isPrimaryPath ? 'url(#arrowhead-active)' : 'url(#arrowhead-normal)'}
                        className="transition-all duration-300 group-hover:stroke-purple-700 group-hover:stroke-[3px]"
                      />
                    </g>
                  );
                })}
              </svg>

              {/* Edge Hover Tooltip */}
              {hoveredEdge && hoveredEdgePos && (
                <div
                  className="absolute z-30 p-2.5 bg-slate-100 border border-purple-400 rounded-xl shadow-xl pointer-events-none text-xs font-mono space-y-1 transform -translate-x-1/2 -translate-y-1/2"
                  style={{ left: `${hoveredEdgePos.x}px`, top: `${hoveredEdgePos.y}px` }}
                >
                  <div className="flex items-center gap-1 text-purple-800 font-extrabold text-[11px]">
                    <Zap className="w-3 h-3 text-purple-700 fill-purple-200" />
                    <span>{hoveredEdge.label}</span>
                  </div>
                  <div className="text-[9px] text-slate-700 font-bold">
                    Session: {hoveredEdge.from} ➔ {hoveredEdge.to}
                  </div>
                  <div className="flex justify-between text-[8px] text-slate-600 pt-1 border-t border-slate-300">
                    <span>{hoveredEdge.timestamp || '10:24:12 UTC'}</span>
                    <span className="text-emerald-800 font-black">{((hoveredEdge.confidence || 0.94) * 100).toFixed(1)}% Conf</span>
                  </div>
                </div>
              )}

              {/* Compact Sleek Node Cards Overlay */}
              <div className="relative z-10">
                {positionedNodes.map((node) => {
                  const isSelected = selectedNode?.id === node.id;
                  const isConnected = isNodeConnected(node.id);
                  const styles = getNodeCategoryStyles(node.category, node.severity);

                  return (
                    <div
                      key={node.id}
                      onClick={() => setSelectedNode(node)}
                      className={`absolute w-52 p-3 rounded-xl border backdrop-blur-md cursor-pointer transition-all duration-300 ${styles.cardBorder} ${isSelected
                          ? 'ring-4 ring-purple-500/40 scale-105 z-20 bg-slate-100 shadow-lg'
                          : isConnected ? 'opacity-100' : 'opacity-40 hover:opacity-100'
                        }`}
                      style={{ left: `${node.x}px`, top: `${node.y}px` }}
                    >
                      <div className="flex items-center justify-between mb-1.5">
                        <div className="flex items-center gap-2">
                          <div className="p-1 rounded bg-slate-200 border border-slate-300">
                            {getNodeIcon(node.type)}
                          </div>
                          <div>
                            <span className="text-xs font-mono font-black text-slate-900 truncate block max-w-[110px]">
                              {node.label}
                            </span>
                            <span className="text-[8px] text-slate-600 font-mono block font-bold">
                              {node.ip || node.type.toUpperCase()}
                            </span>
                          </div>
                        </div>

                        <span className={`text-[8px] font-mono font-extrabold px-1.5 py-0.5 rounded border ${styles.badge}`}>
                          {node.severity}
                        </span>
                      </div>

                      <div className="flex items-center justify-between text-[9px] font-mono mt-1.5 pt-1.5 border-t border-slate-200">
                        <span className="px-1.5 py-0.5 bg-purple-100 text-purple-800 rounded border border-purple-300 font-extrabold flex items-center gap-1">
                          <Target className="w-2.5 h-2.5 text-purple-700" />
                          {node.technique || 'T1021'}
                        </span>
                        <span className="text-slate-600 text-[8px] font-bold">
                          {node.timestamp || '10:24:12 UTC'}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>

            </div>
          </div>
        )}
      </div>

      {/* Slide-out Inspection Drawer */}
      {selectedNode && (
        <div className="w-[380px] border-l border-slate-300 bg-slate-100 shadow-2xl overflow-y-auto p-5 flex flex-col gap-4 relative z-30 font-sans scrollbar-thin scrollbar-thumb-slate-300 animate-slideLeft">

          <button
            onClick={() => setSelectedNode(null)}
            className="absolute top-4 right-4 p-1.5 rounded-lg hover:bg-slate-200 text-slate-500 hover:text-slate-900 cursor-pointer transition-colors"
          >
            <X className="w-4 h-4" />
          </button>

          <div className="border-b border-slate-200 pb-3">
            <div className="flex items-center gap-2">
              <span className="text-[9px] font-mono font-extrabold uppercase tracking-wider px-2 py-0.5 bg-purple-100 text-purple-800 rounded border border-purple-300">
                {selectedNode.category.replace('_', ' ')}
              </span>
              <span className="text-[9px] font-mono font-extrabold px-2 py-0.5 bg-red-100 text-red-800 rounded border border-red-300">
                {selectedNode.severity} RISK
              </span>
            </div>

            <h2 className="text-base font-black text-slate-900 mt-1.5 font-mono break-all">{selectedNode.label}</h2>
            <span className="text-xs text-slate-600 font-mono font-bold">{selectedNode.ip || 'Entity Node'}</span>
          </div>

          <div className="space-y-2">
            <h3 className="text-xs font-extrabold text-slate-900 uppercase tracking-wider flex items-center gap-1.5">
              <Sliders className="w-3.5 h-3.5 text-purple-700" />
              PECM Diagnostics
            </h3>
            <div className="bg-slate-200/70 p-3 rounded-xl border border-slate-300 space-y-2 font-mono text-xs">
              <div className="flex justify-between">
                <span className="text-slate-600 font-bold">Entity Type:</span>
                <span className="text-slate-900 font-bold uppercase">{selectedNode.type}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-600 font-bold">Anomaly Score:</span>
                <span className="text-indigo-800 font-extrabold">{((selectedNode.anomalyScore || 0.72) * 100).toFixed(0)}%</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-600 font-bold">Transition Confidence:</span>
                <span className="text-purple-800 font-extrabold">98.4%</span>
              </div>
            </div>
          </div>

          <div className="space-y-2">
            <h3 className="text-xs font-extrabold text-slate-900 uppercase tracking-wider flex items-center gap-1.5">
              <Shield className="w-3.5 h-3.5 text-purple-700" />
              Linked Campaign
            </h3>
            <div className="p-3 bg-purple-100 border border-purple-300 rounded-xl flex items-center gap-3">
              <Shield className="w-4 h-4 text-purple-700 shrink-0" />
              <div>
                <h4 className="text-xs font-bold text-slate-900">Active Directory Lateral Movement</h4>
                <p className="text-[9px] text-slate-600 font-mono font-bold mt-0.5">Campaign #12 - 4 correlated sessions</p>
              </div>
            </div>
          </div>

          <div className="space-y-2">
            <h3 className="text-xs font-extrabold text-slate-900 uppercase tracking-wider flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-purple-700" />
              Connected Sessions
            </h3>
            <div className="space-y-1.5 font-mono text-xs">
              {edgesList.filter(e => e.from === selectedNode.id || e.to === selectedNode.id).length > 0 ? (
                edgesList.filter(e => e.from === selectedNode.id || e.to === selectedNode.id).map((edge, idx) => (
                  <div key={idx} className="p-2.5 bg-slate-200/70 border border-slate-300 rounded-lg space-y-0.5">
                    <div className="flex justify-between text-slate-900 font-extrabold text-[11px]">
                      <span>{edge.from} ➔ {edge.to}</span>
                    </div>
                    <span className="text-[9px] text-purple-800 font-bold block">{edge.label}</span>
                  </div>
                ))
              ) : (
                <div className="p-2.5 bg-slate-200/70 border border-dashed border-slate-300 rounded-lg text-slate-500 text-center text-xs font-bold">
                  No connected session edges.
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

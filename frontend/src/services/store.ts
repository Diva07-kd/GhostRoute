import { create } from 'zustand'
import { AttackPath } from '../types'

interface GhostRouteState {
  selectedDataset: 'goad' | 'lanl' | 'mordor' | 'evtx';
  activePathId: string | null;
  activeInvestigation: AttackPath | null;
  activeNodeId: string | null;
  soarContainmentActive: boolean;
  isBackendActive: boolean | null;
  
  setSelectedDataset: (dataset: 'goad' | 'lanl' | 'mordor' | 'evtx') => void;
  setActivePathId: (id: string | null) => void;
  setActiveInvestigation: (path: AttackPath | null) => void;
  setActiveNodeId: (id: string | null) => void;
  setSoarContainmentActive: (active: boolean) => void;
  setIsBackendActive: (active: boolean | null) => void;
  clearSession: () => void;
}

export const useStore = create<GhostRouteState>((set) => ({
  selectedDataset: 'goad',
  activePathId: null,
  activeInvestigation: null,
  activeNodeId: null,
  soarContainmentActive: false,
  isBackendActive: null,

  setSelectedDataset: (dataset) => set({ selectedDataset: dataset }),
  setActivePathId: (id) => set({ activePathId: id }),
  setActiveInvestigation: (path) => set({ activeInvestigation: path }),
  setActiveNodeId: (id) => set({ activeNodeId: id }),
  setSoarContainmentActive: (active) => set({ soarContainmentActive: active }),
  setIsBackendActive: (active) => set({ isBackendActive: active }),
  clearSession: () => set({ activePathId: null, activeInvestigation: null, activeNodeId: null }),
}))

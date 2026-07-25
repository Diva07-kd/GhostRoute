import React from 'react'
import { BrowserRouter as Router, Routes, Route } from 'react-router-dom'
import { AppLayout } from './components/common/AppLayout'
import { ActiveInvestigations } from './pages/ActiveInvestigations'
import { TopologyGraph } from './pages/TopologyGraph'
import { EvidenceExplorer } from './pages/EvidenceExplorer'
import { SecuritySessions } from './pages/SecuritySessions'
import { NarrativeWorkspace } from './pages/NarrativeWorkspace'
import { ConfidenceAnalysis } from './pages/ConfidenceAnalysis'
import { SOARWorkspace } from './pages/SOARWorkspace'
import { EvaluationPanel } from './pages/EvaluationPanel'
import { Settings } from './pages/Settings'

function App() {
  return (
    <Router>
      <AppLayout>
        <Routes>
          <Route path="/" element={<ActiveInvestigations />} />
          <Route path="/topology" element={<TopologyGraph />} />
          <Route path="/evidence" element={<EvidenceExplorer />} />
          <Route path="/sessions" element={<SecuritySessions />} />
          <Route path="/narrative" element={<NarrativeWorkspace />} />
          <Route path="/confidence" element={<ConfidenceAnalysis />} />
          <Route path="/soar" element={<SOARWorkspace />} />
          <Route path="/evaluation" element={<EvaluationPanel />} />
          <Route path="/settings" element={<Settings />} />
        </Routes>
      </AppLayout>
    </Router>
  )
}

export default App

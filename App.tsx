
import React, { useState } from 'react';
import Sidebar from './components/Sidebar';
// import Dashboard from './components/Dashboard';
import LogAnalyzer from './components/LogAnalyzer';
// import CodeAudit from './components/CodeAudit';
// import AttackGraph from './components/AttackGraph';
import { ViewState } from './types';
import { Bell, User, Search, Settings } from 'lucide-react';

const App: React.FC = () => {
  const [currentView, setCurrentView] = useState<ViewState>('LOG_ANALYZER');

  const renderView = () => {
    switch (currentView) {
      // case 'DASHBOARD': return <Dashboard />;
      case 'LOG_ANALYZER': return <LogAnalyzer />;
      // case 'CODE_AUDIT': return <CodeAudit />;
      // case 'NETWORK_GRAPH': return <AttackGraph />;
      // case 'CVE_LOOKUP': 
        // return (
        //   <div className="flex flex-col items-center justify-center h-[70vh] text-slate-500 ml-64">
        //     <Search className="w-16 h-16 mb-4 opacity-20" />
        //     <h2 className="text-xl font-bold">CVE Intelligence Engine</h2>
        //     <p>Real-time vulnerability lookup coming in v2.0</p>
        //   </div>
        // );
      default: return <LogAnalyzer />;
    }
  };

  return (
    <div className="flex h-screen bg-slate-950 text-slate-100 selection:bg-emerald-500/30">
      <Sidebar currentView={currentView} setView={setCurrentView} />
      
      <main className="flex-1 ml-0 lg:ml-0 overflow-y-auto px-4 lg:px-10 pb-20">

        <div className="max-w-7xl mx-auto">
          {renderView()}
        </div>
      </main>
    </div>
  );
};

export default App;

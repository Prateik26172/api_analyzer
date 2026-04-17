
import React from 'react';
import { LayoutDashboard, FileSearch, ShieldAlert, Share2, Search, ShieldCheck } from 'lucide-react';
import { ViewState } from '../types';

interface SidebarProps {
  currentView: ViewState;
  setView: (view: ViewState) => void;
}

const Sidebar: React.FC<SidebarProps> = ({ currentView, setView }) => {
  const menuItems = [
    // { id: 'DASHBOARD', icon: LayoutDashboard, label: 'Dashboard' },
    { id: 'LOG_ANALYZER', icon: FileSearch, label: 'Analyzer' },
    // { id: 'CODE_AUDIT', icon: ShieldAlert, label: 'Code Audit' },
    // { id: 'NETWORK_GRAPH', icon: Share2, label: 'Attack Graph' },
    // { id: 'CVE_LOOKUP', icon: Search, label: 'CVE Intel' },
  ];

  return (
    <div className="w-64 flex-shrink-0 bg-slate-900 h-screen flex flex-col border-r border-slate-800 fixed left-0 top-0
      z-20">
      <div className="p-5 flex items-center justify-center gap-3 border-b border-slate-800">
        <div className="bg-emerald-500/20 p-2 rounded-lg">
          <ShieldCheck className="w-6 h-6 text-emerald-500" />
        </div>
        <div>
          <h1 className="text-xl font-bold text-white tracking-tight">API<span className="text-emerald-500">Analyzer</span></h1>
          {/* <p className="text-[10px] text-slate-500 font-bold uppercase tracking-widest">Master's Intelligence</p> */}
        </div>
      </div>
      
      <nav className="flex-1 p-5 space-y-2 overflow-y-auto">
        {menuItems.map((item) => (
          <button
            key={item.id}
            onClick={() => setView(item.id as ViewState)}
            className={`w-full flex items-center gap-3 px-4 py-3 rounded-xl duration-20 ${
              currentView === item.id 
                ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 shadow-[0_0_15px_rgba(16,185,129,0.05)]' 
                : 'text-slate-400 hover:bg-slate-800 hover:text-white border border-transparent'
            }`}
          >
            <item.icon className="w-5 h-5" />
            <span className="text-sm font-medium">{item.label}</span>
          </button>
        ))}
      </nav>

      
    </div>
  );
};

export default Sidebar;

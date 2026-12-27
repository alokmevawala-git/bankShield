import React, { useState } from 'react';
import { useAuth } from './context/AuthContext';
import { Shield, AlertTriangle, Activity, FileText, Lock, BookOpen, Ban, FlaskConical } from 'lucide-react';
import OverviewView from './views/OverviewView';
import EventsView from './views/EventsView';
import DetectionsView from './views/DetectionsView';
import IncidentsView from './views/IncidentsView';
import AuditView from './views/AuditView';
import GrcView from './views/GrcView';
import IpsView from './views/IpsView';
import LabResultsView from './views/LabResultsView';
import LoginModal from './components/LoginModal';
import AuditAlarm from './components/AuditAlarm';

export default function App() {
  const { user, logout, loading } = useAuth();
  const [activeTab, setActiveTab] = useState('overview');

  const navItems = [
    { id: 'overview', label: 'Overview', icon: Activity },
    { id: 'events', label: 'Telemetry Events', icon: FileText },
    { id: 'detections', label: 'Detections', icon: AlertTriangle },
    { id: 'incidents', label: 'Incidents & Triage', icon: Shield },
    { id: 'ips', label: 'Active IPS Defense', icon: Ban },
    { id: 'audit', label: 'Audit Trail', icon: Lock },
    { id: 'grc', label: 'GRC Compliance', icon: BookOpen },
    { id: 'lab', label: 'Lab Results', icon: FlaskConical },
  ];

  if (loading) {
    return (
      <div className="min-h-screen bg-slate-950 flex items-center justify-center text-slate-400 font-mono text-sm">
        Initializing BankShield SOC Console...
      </div>
    );
  }

  if (!user) {
    return <LoginModal />;
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans">
      {/* Top Header */}
      <header className="h-16 border-b border-slate-800 bg-slate-900 px-6 flex items-center justify-between sticky top-0 z-50">
        <div className="flex items-center space-x-3">
          <div className="p-2 bg-sky-950 border border-sky-800 rounded-lg">
            <Shield className="h-5 w-5 text-sky-400" />
          </div>
          <div>
            <span className="text-base font-bold tracking-wide text-slate-100">BankShield</span>
            <span className="ml-2 text-[10px] text-sky-400 font-bold px-2 py-0.5 rounded bg-sky-950 border border-sky-800 uppercase tracking-wider">
              SOC CONSOLE
            </span>
          </div>
        </div>

        <div className="flex items-center space-x-4">
          <div className="text-right">
            <div className="text-xs font-semibold text-slate-200">{user.username}</div>
            <div className="text-[10px] uppercase tracking-wider text-slate-400 font-mono font-medium">Role: {user.role}</div>
          </div>
          <button
            onClick={logout}
            className="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 rounded-lg border border-slate-700 text-slate-300 hover:text-white transition"
          >
            Sign Out
          </button>
        </div>
      </header>

      {/* Navigation Bar */}
      <nav className="border-b border-slate-800 bg-slate-950 px-6 flex space-x-6 overflow-x-auto">
        {navItems.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => setActiveTab(item.id)}
              className={`flex items-center space-x-2 whitespace-nowrap py-3.5 border-b-2 text-xs font-semibold transition ${
                isActive
                  ? 'border-sky-400 text-sky-400'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="h-4 w-4" />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      <AuditAlarm role={user.role} onOpen={() => setActiveTab('audit')} />

      {/* Main Content View */}
      <main className="flex-1 p-6 overflow-y-auto max-w-7xl w-full mx-auto">
        {activeTab === 'overview' && <OverviewView />}
        {activeTab === 'events' && <EventsView />}
        {activeTab === 'detections' && <DetectionsView />}
        {activeTab === 'incidents' && <IncidentsView />}
        {activeTab === 'ips' && <IpsView />}
        {activeTab === 'audit' && <AuditView />}
        {activeTab === 'grc' && <GrcView />}
        {activeTab === 'lab' && <LabResultsView />}
      </main>
    </div>
  );
}

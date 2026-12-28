import React, { useState } from 'react';
import { useAuth } from './context/AuthContext';
import { Shield, AlertTriangle, LayoutDashboard, FileText, Lock, BookOpen, Ban, FlaskConical, LogOut, Menu, X } from 'lucide-react';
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
import { Brand } from './components/ui';

export default function App() {
  const { user, logout, loading } = useAuth();
  const [activeTab, setActiveTab] = useState('overview');
  const [incident, setIncident] = useState(null); // chosen on the overview
  const [menu, setMenu] = useState(false); // only on small screens

  const open = (tab, chosen = null) => {
    setIncident(chosen);
    setActiveTab(tab);
    setMenu(false);
    window.scrollTo(0, 0);
  };

  const groups = [
    [null, [{ id: 'overview', label: 'Overview', icon: LayoutDashboard }]],
    ['Monitoring', [
      { id: 'incidents', label: 'Incidents', icon: Shield },
      { id: 'detections', label: 'Alerts', icon: AlertTriangle },
      { id: 'events', label: 'Events', icon: FileText },
    ]],
    ['Protection', [{ id: 'ips', label: 'Blocked addresses', icon: Ban }]],
    ['Records', [
      { id: 'audit', label: 'Audit log', icon: Lock },
      { id: 'grc', label: 'Compliance', icon: BookOpen },
      { id: 'lab', label: 'Lab results', icon: FlaskConical },
    ]],
  ];

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center text-muted">
        Loading BankShield...
      </div>
    );
  }

  if (!user) {
    return <LoginModal />;
  }

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[13.5rem_minmax(0,1fr)]">
      <aside className="bg-rail text-rail-text lg:sticky lg:top-0 lg:h-screen lg:overflow-y-auto lg:flex lg:flex-col">
        <div className="flex items-center justify-between px-5 py-3 lg:py-5">
          <Brand />
          <button type="button" onClick={() => setMenu(!menu)} aria-expanded={menu} aria-controls="menu"
            className="lg:hidden flex items-center gap-2 min-h-10 px-3 rounded-lg hover:bg-rail-on text-white focus-visible:outline-white">
            {menu ? <X className="h-5 w-5" aria-hidden="true" /> : <Menu className="h-5 w-5" aria-hidden="true" />}
            Menu
          </button>
        </div>

        <div id="menu" className={`${menu ? 'flex' : 'hidden'} lg:flex flex-1 flex-col px-3 pb-4`}>
          <nav aria-label="Pages" className="flex flex-col gap-0.5">
            {groups.map(([group, items]) => (
              <div key={group ?? 'start'} role="group" aria-label={group ?? undefined} className="flex flex-col gap-0.5">
                {group && <div aria-hidden="true" className="px-2.5 pt-4 pb-1 text-xs text-rail-text/80">{group}</div>}
                {items.map((item) => {
                  const Icon = item.icon;
                  const isActive = activeTab === item.id;
                  return (
                    <button key={item.id} type="button" onClick={() => open(item.id)} aria-current={isActive ? 'page' : undefined}
                      className={`flex items-center gap-2.5 min-h-10 px-2.5 rounded-lg text-left transition-colors focus-visible:outline-white ${isActive ? 'bg-rail-on text-white font-medium' : 'hover:bg-rail-on/60 hover:text-white'}`}>
                      <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                      {item.label}
                    </button>
                  );
                })}
              </div>
            ))}
          </nav>
          <div className="mt-4 lg:mt-auto pt-3 border-t border-rail-on flex items-center justify-between gap-2 pl-2.5">
            <div className="min-w-0">
              <div className="truncate font-medium text-white">{user.username}</div>
              {user.role !== user.username && <div className="text-xs capitalize">{user.role}</div>}
            </div>
            <button type="button" onClick={logout} className="flex shrink-0 items-center gap-1.5 min-h-10 px-2 rounded-lg hover:bg-rail-on hover:text-white focus-visible:outline-white">
              <LogOut className="h-4 w-4" aria-hidden="true" />
              Sign out
            </button>
          </div>
        </div>
      </aside>

      <div className="min-w-0">
        <AuditAlarm role={user.role} onOpen={() => open('audit')} />
        <main className="w-full max-w-7xl mx-auto px-4 py-6 sm:px-8 sm:py-8">
          {activeTab === 'overview' && <OverviewView onOpen={(chosen) => open('incidents', chosen)} />}
          {activeTab === 'events' && <EventsView />}
          {activeTab === 'detections' && <DetectionsView />}
          {activeTab === 'incidents' && <IncidentsView initial={incident} />}
          {activeTab === 'ips' && <IpsView />}
          {activeTab === 'audit' && <AuditView />}
          {activeTab === 'grc' && <GrcView />}
          {activeTab === 'lab' && <LabResultsView />}
        </main>
      </div>
    </div>
  );
}

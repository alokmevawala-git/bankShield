> **Historical document.** This is the original WSL Ubuntu build guide. The project is now developed natively on Windows 11 (PowerShell) with live attacks in an isolated VM (see `improvement/PLAN.md`, phases P0 and P2b). Commands below that use WSL or `/home/alok/Project` are kept for reference only; use the relative repo root instead.

# Phase 08: React + Vite SOC Analyst Dashboard

> **Milestone**: Construct the dark-mode SOC analyst dashboard using React, Vite, and Tailwind CSS in WSL Ubuntu, featuring all 9 core operational views, real-time polling, and interactive incident triage.  
> **Estimated Duration**: 3–4 hours  
> **Prerequisites**: Phases 02–07 backend APIs operational and verified.

---

## 🎯 Objectives & Deliverables

1. **Frontend Project Scaffolding (`frontend/`)**: Initialize React + Vite with Tailwind CSS, Lucide icons, and Axios in WSL Ubuntu.
2. **WSL2 Host Networking & Proxy**: Configure Vite dev server to bind to `0.0.0.0:5173` with proxy forwarding to FastAPI on `localhost:8000`.
3. **Authentication & Session State (`src/context/AuthContext.jsx`)**: Token storage, decoded role state, and quick-switch capabilities between `analyst`, `manager`, and `admin` roles.
4. **The 9 Essential SOC Dashboard Views**:
   - **View 1: Security Overview KPI**: Metric cards (Active Incidents, Critical Alerts, Event Volume, DB Health).
   - **View 2: Recent Security Events**: Filterable real-time stream of normalized telemetry.
   - **View 3: Detection Alerts Feed**: Triggered detection rules with confidence badges and resolution actions.
   - **View 4: Risk Distribution & Decomposer**: Visual score distribution and mathematical weight breakdown.
   - **View 5: Incident Response Queue**: Filterable incident ticket table with status lifecycle indicators.
   - **View 6: Incident Inspector & Triage**: Deep-dive inspector with event telemetry, notes timeline, and state transition actions.
   - **View 7: Immutable Audit Trail**: Manager/Admin view of tamper-proof operational actions.
   - **View 8: Vulnerability Tracker**: Catalog of tracked CVEs and remediation status.
   - **View 9: GRC Compliance Matrix**: NIST CSF and PCI-DSS requirement alignment table.

---

## 🖥️ SOC Dashboard Layout & Architecture

```
+-------------------------------------------------------------------------------+
| 🛡️ BankShield SOC Command Center             [Role: Analyst] [User: analyst]  |
+-------------------------------------------------------------------------------+
| [Navigation: Overview | Events | Detections | Incidents | Audit | GRC Matrix] |
+-------------------------------------------------------------------------------+
|                                                                               |
|  [KPI Cards: Open Incidents: 3 | High Alerts: 8 | Events/hr: 840 | Health: OK]|
|                                                                               |
|  +-----------------------------------+  +----------------------------------+  |
|  | Live Incident Triage Queue        |  | Selected Incident Inspector      |  |
|  | • INC-202610-0001 (CRITICAL, NEW) |  | Rule: BRUTE_FORCE_SUSPECTED      |  |
|  | • INC-202610-0002 (HIGH, TRIAGED) |  | Risk Score: 78.75 / 100          |  |
|  |                                   |  | Decomposed Factors:              |  |
|  | Status Filter: [ALL | ACTIVE]     |  |   W_sev: 30 | W_conf: 23.75      |  |
|  |                                   |  |   W_asset: 20 | W_actor: 5       |  |
|  |                                   |  | Action: [Advance to INVESTIGATING|  |
|  +-----------------------------------+  +----------------------------------+  |
|                                                                               |
|  +-------------------------------------------------------------------------+  |
|  | Telemetry Stream (Live Polling every 5s)                                |  |
|  | 20:25:01 | 192.168.1.15 | demo_user | login_failed | HIGH               |  |
|  +-------------------------------------------------------------------------+  |
+-------------------------------------------------------------------------------+
```

---

## 📋 Step-by-Step Implementation

### Step 8.1: Initialize Vite Project in WSL Ubuntu

Run inside WSL Ubuntu terminal:
```bash
cd /home/alok/Project

# Scaffold Vite React app
npm create vite@latest frontend -- --template react

cd /home/alok/Project/frontend

# Install dependencies
npm install
npm install axios lucide-react clsx tailwind-merge
npm install -D tailwindcss postcss autoprefixer

# Initialize Tailwind configuration
npx tailwindcss init -p
```

---

### Step 8.2: Configure Tailwind CSS & Vite Proxy

Edit `frontend/tailwind.config.js`:
```javascript
/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        cyber: {
          950: '#030712',
          900: '#0f172a',
          800: '#1e293b',
          700: '#334155',
          border: '#1e293b',
          accent: '#38bdf8',
          danger: '#f43f5e',
          warning: '#f59e0b',
          success: '#10b981'
        }
      }
    },
  },
  plugins: [],
}
```

Edit `frontend/src/index.css`:
```css
@tailwind base;
@tailwind components;
@tailwind utilities;

body {
  background-color: #030712;
  color: #f8fafc;
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  margin: 0;
  padding: 0;
}
```

Configure `frontend/vite.config.js` to enable external host binding (allowing Windows browser connection):
```javascript
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    host: '0.0.0.0',
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://localhost:8000',
        changeOrigin: true,
      }
    }
  }
})
```

---

### Step 8.3: API Client & Auth Context

Create `frontend/src/services/api.js`:
```javascript
import axios from 'axios';

const api = axios.create({
  baseURL: 'http://localhost:8000/api/v1',
  headers: {
    'Content-Type': 'application/json',
  },
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('bankshield_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

export default api;
```

Create `frontend/src/context/AuthContext.jsx`:
```javascript
import React, { createContext, useContext, useState, useEffect } from 'react';
import api from '../services/api';

const AuthContext = createContext();

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(null);
  const [token, setToken] = useState(localStorage.getItem('bankshield_token'));
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (token) {
      api.get('/auth/me')
        .then(res => setUser(res.data))
        .catch(() => logout())
        .finally(() => setLoading(false));
    } else {
      setLoading(false);
    }
  }, [token]);

  const login = async (username, password) => {
    const res = await api.post('/auth/login', { username, password });
    localStorage.setItem('bankshield_token', res.data.access_token);
    setToken(res.data.access_token);
    setUser({ username: res.data.username, role: res.data.role });
    return res.data;
  };

  const logout = () => {
    localStorage.removeItem('bankshield_token');
    setToken(null);
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, token, login, logout, loading }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => useContext(AuthContext);
```

---

### Step 8.4: Views Structure & Key Components

Build modular views in `frontend/src/views/`:
1. `OverviewView.jsx`: Top KPI metric cards, active threat summaries, and system status health indicator.
2. `EventsView.jsx`: Table displaying incoming security events with live 5s auto-refresh, severity color chips, and search filters.
3. `DetectionsView.jsx`: List of rule detections with confidence percentages and instant "Resolve" triggers.
4. `IncidentsView.jsx`: Interactive incident triage queue with sidebar inspector showing risk score breakdown, investigation notes, and status advancement controls.
5. `AuditView.jsx`: Manager-restricted audit trail showing chronological administrative actions.
6. `GrcView.jsx`: GRC compliance matrix matching NIST CSF and PCI-DSS requirements to active BankShield defenses.

Create `frontend/src/App.jsx` with tabbed navigation:
```jsx
import React, { useState } from 'react';
import { useAuth } from './context/AuthContext';
import { Shield, AlertTriangle, Activity, FileText, CheckCircle2, Lock, BookOpen } from 'lucide-react';
import OverviewView from './views/OverviewView';
import EventsView from './views/EventsView';
import DetectionsView from './views/DetectionsView';
import IncidentsView from './views/IncidentsView';
import AuditView from './views/AuditView';
import GrcView from './views/GrcView';
import LoginModal from './components/LoginModal';

export default function App() {
  const { user, logout } = useAuth();
  const [activeTab, setActiveTab] = useState('overview');

  const navItems = [
    { id: 'overview', label: 'Overview', icon: Activity },
    { id: 'events', label: 'Telemetry Events', icon: FileText },
    { id: 'detections', label: 'Detections', icon: AlertTriangle },
    { id: 'incidents', label: 'Incidents & Triage', icon: Shield },
    { id: 'audit', label: 'Audit Trail', icon: Lock, managerOnly: true },
    { id: 'grc', label: 'GRC Compliance', icon: BookOpen },
  ];

  if (!user) {
    return <LoginModal />;
  }

  return (
    <div className="min-h-screen bg-cyber-950 text-slate-100 flex flex-col">
      {/* Top Header */}
      <header className="h-16 border-b border-cyber-800 bg-cyber-900 px-6 flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <Shield className="h-7 w-7 text-sky-400" />
          <span className="text-xl font-bold tracking-wide">BankShield <span className="text-xs text-sky-400 font-normal px-2 py-0.5 rounded bg-sky-950 border border-sky-800">SOC CONSOLE</span></span>
        </div>
        <div className="flex items-center space-x-4">
          <div className="text-right">
            <div className="text-sm font-semibold">{user.username}</div>
            <div className="text-xs uppercase tracking-wider text-slate-400 font-mono">Role: {user.role}</div>
          </div>
          <button onClick={logout} className="text-xs px-3 py-1.5 bg-cyber-800 hover:bg-cyber-700 rounded border border-cyber-700 transition">
            Sign Out
          </button>
        </div>
      </header>

      {/* Navigation Bar */}
      <nav className="border-b border-cyber-800 bg-cyber-950/80 px-6 flex space-x-6">
        {navItems.map(item => {
          if (item.managerOnly && user.role === 'analyst') return null;
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => setActiveTab(item.id)}
              className={`flex items-center space-x-2 py-3.5 border-b-2 text-sm font-medium transition ${
                isActive ? 'border-sky-400 text-sky-400' : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="h-4 w-4" />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      {/* View Content Area */}
      <main className="flex-1 p-6 overflow-y-auto">
        {activeTab === 'overview' && <OverviewView />}
        {activeTab === 'events' && <EventsView />}
        {activeTab === 'detections' && <DetectionsView />}
        {activeTab === 'incidents' && <IncidentsView />}
        {activeTab === 'audit' && <AuditView />}
        {activeTab === 'grc' && <GrcView />}
      </main>
    </div>
  );
}
```

---

## ✅ Phase 8 Verification Checklist

- [ ] In WSL Ubuntu, execute `npm run dev` in `frontend/`.
- [ ] Dev server outputs: `VITE v5.x ready in ... ms ➜ Local: http://localhost:5173/`.
- [ ] Open `http://localhost:5173` in Windows Chrome/Edge.
- [ ] Login screen renders properly.
- [ ] Authenticate as `analyst` (`AnalystPass123!`):
  - Shows Overview, Events, Detections, Incidents, and GRC tabs.
  - "Audit Trail" tab is correctly hidden for the `analyst` role.
- [ ] Log in as `manager` (`ManagerPass123!`):
  - "Audit Trail" tab appears and renders system audit events.
- [ ] Navigate to Incidents tab: select an incident, add an analyst note, and verify instant reactive update.
- [ ] Advance incident state from `NEW` to `TRIAGED` directly in the UI.


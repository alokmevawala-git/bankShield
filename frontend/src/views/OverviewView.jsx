import React, { useCallback, useEffect, useState } from 'react';
import api from '../services/api';
import { Shield, AlertTriangle, Activity, Database, RefreshCw } from 'lucide-react';
import LiveCharts from '../components/LiveCharts';

export default function OverviewView() {
  const [stats, setStats] = useState(null);
  const [live, setLive] = useState(null);
  const [span, setSpan] = useState('1h');
  const [reachable, setReachable] = useState(true);

  const fetchOverview = useCallback(async () => {
    try {
      const [statsRes, liveRes] = await Promise.all([
        api.get('/events/stats/summary?window_minutes=60'),
        api.get(`/metrics/live?window=${span}`)
      ]);
      setStats(statsRes.data);
      setLive(liveRes.data);
      setReachable(true);
    } catch (err) {
      console.error('Error loading overview stats', err);
      setReachable(false);
    }
  }, [span]);

  useEffect(() => {
    fetchOverview();
    const interval = setInterval(fetchOverview, 5000);
    return () => clearInterval(interval);
  }, [fetchOverview]);

  return (
    <div className="space-y-6">
      {/* Top Banner */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold text-slate-100">Security Operations Overview</h2>
          <p className="text-xs text-slate-400 mt-0.5">Real-time banking telemetry, detection metrics & health monitoring</p>
        </div>
        <button
          onClick={fetchOverview}
          className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-900 border border-slate-800 rounded-lg text-xs text-slate-300 hover:text-white hover:bg-slate-800 transition"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          <span>Refresh Metrics</span>
        </button>
      </div>

      {/* KPI Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        {/* Open Incidents */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Open incidents</span>
            <Shield className="h-5 w-5 text-rose-400" />
          </div>
          <div className="text-3xl font-extrabold text-slate-100 mt-3">{live?.open_incidents ?? '-'}</div>
          <div className="text-xs text-rose-400 mt-1 font-medium">Not resolved or closed yet</div>
        </div>

        {/* Triggered Detections */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Alerts in the chosen time</span>
            <AlertTriangle className="h-5 w-5 text-amber-400" />
          </div>
          <div className="text-3xl font-extrabold text-slate-100 mt-3">{live ? live.series.reduce((sum, p) => sum + p.alerts, 0).toLocaleString() : '-'}</div>
          <div className="text-xs text-amber-400 mt-1 font-medium">Each alert is one rule match</div>
        </div>

        {/* Telemetry Volume */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Events (Last 1 Hour)</span>
            <Activity className="h-5 w-5 text-sky-400" />
          </div>
          <div className="text-3xl font-extrabold text-slate-100 mt-3">{stats?.total_events || 0}</div>
          <div className="text-xs text-sky-400 mt-1 font-medium">Normalized JSON telemetry</div>
        </div>

        {/* System Health */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Engine Status</span>
            <Database className="h-5 w-5 text-emerald-400" />
          </div>
          <div className="flex items-center space-x-2 mt-3">
            <span className={`h-3 w-3 rounded-full ${reachable ? 'bg-emerald-500 animate-pulse' : 'bg-rose-500'}`}></span>
            <span className={`text-xl font-bold ${reachable ? 'text-emerald-400' : 'text-rose-400'}`}>{reachable ? 'Running' : 'Not reachable'}</span>
          </div>
          <div className="text-xs text-slate-400 mt-1">{reachable ? 'Updated every 5 seconds' : 'The figures below are old'}</div>
        </div>
      </div>

      {live && <LiveCharts data={live} span={span} onSpan={setSpan} />}

      {/* Middle Row: Severity Distribution & Top Event Types */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Severity Breakdown */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-200 mb-4">Telemetry Severity Breakdown (1h)</h3>
          <div className="space-y-3">
            {['critical', 'high', 'medium', 'low', 'info'].map((sev) => {
              const count = stats?.severity_breakdown?.[sev] || 0;
              const total = stats?.total_events || 1;
              const pct = Math.round((count / total) * 100);
              const colorClass =
                sev === 'critical' ? 'bg-rose-500' :
                sev === 'high' ? 'bg-amber-500' :
                sev === 'medium' ? 'bg-yellow-500' :
                sev === 'low' ? 'bg-sky-500' : 'bg-slate-600';

              return (
                <div key={sev}>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="capitalize text-slate-300 font-medium">{sev}</span>
                    <span className="text-slate-400">{count} ({pct}%)</span>
                  </div>
                  <div className="h-2 w-full bg-slate-950 rounded-full overflow-hidden">
                    <div className={`h-full ${colorClass}`} style={{ width: `${Math.min(100, Math.max(pct, count > 0 ? 5 : 0))}%` }}></div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Top Telemetry Sources & Types */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-200 mb-4">Active Telemetry Event Types</h3>
          <div className="space-y-2.5">
            {stats?.top_event_types && Object.entries(stats.top_event_types).length > 0 ? (
              Object.entries(stats.top_event_types).map(([type, cnt]) => (
                <div key={type} className="flex items-center justify-between p-2.5 bg-slate-950 border border-slate-800/80 rounded-lg text-xs">
                  <span className="font-mono text-sky-400 font-medium">{type}</span>
                  <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-semibold">{cnt}</span>
                </div>
              ))
            ) : (
              <div className="text-xs text-slate-500 py-6 text-center">No telemetry recorded in current time window.</div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

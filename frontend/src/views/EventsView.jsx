import React, { useEffect, useState } from 'react';
import api from '../services/api';
import { FileText, Filter, RefreshCw } from 'lucide-react';

export default function EventsView() {
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [severityFilter, setSeverityFilter] = useState('');
  const [autoRefresh, setAutoRefresh] = useState(true);

  const fetchEvents = async () => {
    try {
      let url = '/events?limit=50';
      if (severityFilter) url += `&severity=${severityFilter}`;
      const res = await api.get(url);
      setEvents(res.data);
    } catch (err) {
      console.error('Error fetching events', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchEvents();
    if (!autoRefresh) return;
    const interval = setInterval(fetchEvents, 4000);
    return () => clearInterval(interval);
  }, [severityFilter, autoRefresh]);

  const getSeverityBadge = (sev) => {
    const s = sev?.toLowerCase();
    if (s === 'critical') return 'bg-rose-950 text-rose-300 border-rose-800';
    if (s === 'high') return 'bg-amber-950 text-amber-300 border-amber-800';
    if (s === 'medium') return 'bg-yellow-950 text-yellow-300 border-yellow-800';
    if (s === 'low') return 'bg-sky-950 text-sky-300 border-sky-800';
    return 'bg-slate-800 text-slate-300 border-slate-700';
  };

  return (
    <div className="space-y-4">
      {/* Controls Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-slate-100">Normalized Telemetry Stream</h2>
          <p className="text-xs text-slate-400 mt-0.5">Filterable JSON event feed from web, API, and auth services</p>
        </div>

        <div className="flex items-center space-x-3">
          <div className="flex items-center space-x-1.5 bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-300">
            <Filter className="h-3.5 w-3.5 text-slate-400" />
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="bg-transparent text-slate-200 focus:outline-none"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>
          </div>

          <button
            onClick={() => setAutoRefresh(!autoRefresh)}
            className={`text-xs px-3 py-1.5 rounded-lg border flex items-center space-x-1.5 transition ${
              autoRefresh ? 'bg-sky-950 border-sky-800 text-sky-300' : 'bg-slate-900 border-slate-800 text-slate-400'
            }`}
          >
            <span className={`h-2 w-2 rounded-full ${autoRefresh ? 'bg-sky-400 animate-pulse' : 'bg-slate-500'}`}></span>
            <span>{autoRefresh ? 'Live (4s)' : 'Paused'}</span>
          </button>
        </div>
      </div>

      {/* Events Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-slate-400 uppercase tracking-wider font-semibold border-b border-slate-800">
              <tr>
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4">Event Type</th>
                <th className="py-3 px-4">Actor</th>
                <th className="py-3 px-4">Source IP</th>
                <th className="py-3 px-4">Resource Target</th>
                <th className="py-3 px-4">Severity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {events.length > 0 ? (
                events.map((evt) => (
                  <tr key={evt.id} className="hover:bg-slate-800/40 transition">
                    <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap">
                      {new Date(evt.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-3 px-4 font-mono font-medium text-sky-400">{evt.event_type}</td>
                    <td className="py-3 px-4 text-slate-300 font-medium">{evt.username || <span className="text-slate-500 italic">anonymous</span>}</td>
                    <td className="py-3 px-4 font-mono text-slate-400">{evt.source_ip}</td>
                    <td className="py-3 px-4 font-mono text-slate-300 max-w-xs truncate">{evt.resource}</td>
                    <td className="py-3 px-4">
                      <span className={`px-2 py-0.5 rounded border text-[10px] font-bold uppercase tracking-wider ${getSeverityBadge(evt.severity)}`}>
                        {evt.severity}
                      </span>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan="6" className="py-10 text-center text-slate-500">
                    No telemetry events matched the filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

import React, { useEffect, useState } from 'react';
import api from '../services/api';
import { useAuth } from '../context/AuthContext';
import { Shield, Clock, MessageSquare, ArrowRight, CheckCircle2, AlertOctagon, User } from 'lucide-react';

export default function IncidentsView() {
  const { user } = useAuth();
  const [incidents, setIncidents] = useState([]);
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [incidentDetail, setIncidentDetail] = useState(null);
  const [newNote, setNewNote] = useState('');
  const [actionError, setActionError] = useState('');
  const [loading, setLoading] = useState(true);

  const fetchIncidents = async () => {
    try {
      const res = await api.get('/incidents?limit=50');
      setIncidents(res.data);
      if (res.data.length > 0 && !selectedIncident) {
        setSelectedIncident(res.data[0]);
      }
    } catch (err) {
      console.error('Error fetching incidents', err);
    } finally {
      setLoading(false);
    }
  };

  const fetchIncidentDetail = async (id) => {
    try {
      const res = await api.get(`/incidents/${id}`);
      setIncidentDetail(res.data);
    } catch (err) {
      console.error('Error loading incident details', err);
    }
  };

  useEffect(() => {
    fetchIncidents();
    const interval = setInterval(fetchIncidents, 5000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    if (selectedIncident?.id) {
      fetchIncidentDetail(selectedIncident.id);
    }
  }, [selectedIncident]);

  const handleStatusTransition = async (targetStatus) => {
    setActionError('');
    try {
      await api.patch(`/incidents/${selectedIncident.id}/status`, { status: targetStatus });
      await fetchIncidents();
      await fetchIncidentDetail(selectedIncident.id);
    } catch (err) {
      setActionError(err.response?.data?.detail || 'Failed to update incident status');
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!newNote.trim()) return;
    try {
      await api.post(`/incidents/${selectedIncident.id}/notes`, { note: newNote });
      setNewNote('');
      fetchIncidentDetail(selectedIncident.id);
    } catch (err) {
      console.error('Failed to add note', err);
    }
  };

  const getStatusBadge = (status) => {
    const s = status?.toUpperCase();
    if (s === 'NEW') return 'bg-rose-950 text-rose-300 border-rose-800';
    if (s === 'TRIAGED') return 'bg-amber-950 text-amber-300 border-amber-800';
    if (s === 'INVESTIGATING') return 'bg-sky-950 text-sky-300 border-sky-800';
    if (s === 'CONTAINED') return 'bg-indigo-950 text-indigo-300 border-indigo-800';
    if (s === 'RESOLVED') return 'bg-emerald-950 text-emerald-300 border-emerald-800';
    return 'bg-slate-800 text-slate-300 border-slate-700';
  };

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-xl font-bold text-slate-100">Incident Management & Triage Queue</h2>
        <p className="text-xs text-slate-400 mt-0.5">End-to-end response lifecycle with explainable risk analysis and RBAC governance</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Incident Queue Table */}
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm flex flex-col h-[750px]">
          <div className="p-4 bg-slate-950 border-b border-slate-800 flex justify-between items-center">
            <span className="text-xs font-bold text-slate-300 uppercase tracking-wider">Queue ({incidents.length})</span>
            <span className="text-xs text-slate-400 font-mono">Role: {user?.role}</span>
          </div>

          <div className="flex-1 overflow-y-auto divide-y divide-slate-800/60">
            {incidents.length > 0 ? (
              incidents.map((inc) => (
                <div
                  key={inc.id}
                  onClick={() => setSelectedIncident(inc)}
                  className={`p-4 cursor-pointer transition ${
                    selectedIncident?.id === inc.id
                      ? 'bg-sky-950/40 border-l-4 border-l-sky-400'
                      : 'hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-center justify-between mb-1.5">
                    <span className="font-mono text-xs font-bold text-sky-400">{inc.incident_number}</span>
                    <span className={`px-2 py-0.5 rounded border text-[10px] font-bold uppercase tracking-wider ${getStatusBadge(inc.status)}`}>
                      {inc.status}
                    </span>
                  </div>
                  <div className="text-sm font-semibold text-slate-100 truncate">{inc.title}</div>
                  <div className="flex items-center justify-between mt-2 text-[11px] text-slate-400">
                    <span>Severity: <strong className="text-slate-200">{inc.severity}</strong></span>
                    <span>{new Date(inc.created_at).toLocaleTimeString()}</span>
                  </div>
                </div>
              ))
            ) : (
              <div className="p-8 text-center text-xs text-slate-500">No active incidents in queue.</div>
            )}
          </div>
        </div>

        {/* Right: Selected Incident Inspector */}
        <div className="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-sm flex flex-col h-[750px] overflow-y-auto">
          {selectedIncident && incidentDetail ? (
            <div className="space-y-6">
              {/* Header */}
              <div className="border-b border-slate-800 pb-4">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-sm font-bold text-sky-400">{incidentDetail.incident.incident_number}</span>
                  <span className={`px-2.5 py-1 rounded border text-xs font-bold uppercase tracking-wider ${getStatusBadge(incidentDetail.incident.status)}`}>
                    {incidentDetail.incident.status}
                  </span>
                </div>
                <h3 className="text-lg font-bold text-slate-100 mt-2">{incidentDetail.incident.title}</h3>
                <p className="text-xs text-slate-300 mt-1">{incidentDetail.incident.description}</p>
              </div>

              {/* Action Error Banner */}
              {actionError && (
                <div className="p-3 bg-rose-950/80 border border-rose-800 text-rose-300 text-xs rounded-lg flex items-center space-x-2">
                  <AlertOctagon className="h-4 w-4 shrink-0" />
                  <span>{actionError}</span>
                </div>
              )}

              {/* Explainable Risk Scoring Card */}
              {incidentDetail.risk_score && (
                <div className="bg-slate-950 border border-slate-800 rounded-xl p-4">
                  <div className="flex items-center justify-between mb-3">
                    <span className="text-xs font-bold text-slate-300 uppercase tracking-wider">Explainable Multi-Factor Risk Score</span>
                    <span className="text-lg font-extrabold font-mono text-rose-400">
                      {incidentDetail.risk_score.composite_score} / 100
                    </span>
                  </div>

                  {/* Factor Grid */}
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-2 pt-2 border-t border-slate-800/80 text-xs font-mono">
                    <div className="bg-slate-900 p-2 rounded">
                      <div className="text-[10px] text-slate-400">Severity (W_sev)</div>
                      <div className="text-slate-200 font-bold">{incidentDetail.risk_score.base_severity_weight} pts</div>
                    </div>
                    <div className="bg-slate-900 p-2 rounded">
                      <div className="text-[10px] text-slate-400">Confidence (W_conf)</div>
                      <div className="text-slate-200 font-bold">{incidentDetail.risk_score.confidence_factor} pts</div>
                    </div>
                    <div className="bg-slate-900 p-2 rounded">
                      <div className="text-[10px] text-slate-400">Asset (W_asset)</div>
                      <div className="text-slate-200 font-bold">{incidentDetail.risk_score.asset_criticality} pts</div>
                    </div>
                    <div className="bg-slate-900 p-2 rounded">
                      <div className="text-[10px] text-slate-400">Actor (W_actor)</div>
                      <div className="text-slate-200 font-bold">{incidentDetail.risk_score.actor_privilege} pts</div>
                    </div>
                  </div>
                </div>
              )}

              {/* State Machine Transition Actions */}
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-4">
                <span className="text-xs font-bold text-slate-300 uppercase tracking-wider block mb-3">Lifecycle State Transitions</span>
                <div className="flex flex-wrap gap-2">
                  {incidentDetail.incident.status === 'NEW' && (
                    <button
                      onClick={() => handleStatusTransition('TRIAGED')}
                      className="px-3 py-1.5 bg-amber-600 hover:bg-amber-500 text-white rounded text-xs font-semibold transition"
                    >
                      Acknowledge (Triage)
                    </button>
                  )}
                  {incidentDetail.incident.status === 'TRIAGED' && (
                    <button
                      onClick={() => handleStatusTransition('INVESTIGATING')}
                      className="px-3 py-1.5 bg-sky-600 hover:bg-sky-500 text-white rounded text-xs font-semibold transition"
                    >
                      Begin Investigation
                    </button>
                  )}
                  {incidentDetail.incident.status === 'INVESTIGATING' && (
                    <button
                      onClick={() => handleStatusTransition('CONTAINED')}
                      className="px-3 py-1.5 bg-indigo-600 hover:bg-indigo-500 text-white rounded text-xs font-semibold transition"
                    >
                      Mark Contained
                    </button>
                  )}
                  {incidentDetail.incident.status === 'CONTAINED' && (
                    <button
                      onClick={() => handleStatusTransition('RESOLVED')}
                      className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-xs font-semibold transition"
                    >
                      Approve Resolution (Manager Only)
                    </button>
                  )}
                  {incidentDetail.incident.status === 'RESOLVED' && (
                    <button
                      onClick={() => handleStatusTransition('CLOSED')}
                      className="px-3 py-1.5 bg-slate-700 hover:bg-slate-600 text-white rounded text-xs font-semibold transition"
                    >
                      Close Ticket (Manager Only)
                    </button>
                  )}
                  {incidentDetail.detection?.event?.source_ip && (
                    <button
                      onClick={async () => {
                        try {
                          await api.post('/ips/block', {
                            ip_address: incidentDetail.detection.event.source_ip,
                            reason: `Manual quarantine from incident ${incidentDetail.incident.incident_number}`,
                            expires_in_hours: 2
                          });
                          alert(`Threat IP ${incidentDetail.detection.event.source_ip} quarantined in perimeter firewall.`);
                          await fetchIncidentDetail(selectedIncident.id);
                        } catch (err) {
                          alert(err.response?.data?.detail || 'Failed to quarantine IP');
                        }
                      }}
                      className="px-3 py-1.5 bg-rose-700 hover:bg-rose-600 text-white rounded text-xs font-semibold transition"
                    >
                      Quarantine IP ({incidentDetail.detection.event.source_ip})
                    </button>
                  )}
                </div>
              </div>

              {/* Analyst Investigation Notes Thread */}
              <div className="space-y-3">
                <span className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center space-x-1.5">
                  <MessageSquare className="h-4 w-4" />
                  <span>Investigation Notes ({incidentDetail.notes?.length || 0})</span>
                </span>

                <div className="space-y-2 max-h-48 overflow-y-auto">
                  {incidentDetail.notes && incidentDetail.notes.length > 0 ? (
                    incidentDetail.notes.map((note) => (
                      <div key={note.id} className="p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs space-y-1">
                        <div className="flex justify-between text-[10px] text-slate-400">
                          <span className="font-semibold text-sky-400">{note.author?.username || 'Analyst'}</span>
                          <span>{new Date(note.created_at).toLocaleTimeString()}</span>
                        </div>
                        <p className="text-slate-200">{note.note}</p>
                      </div>
                    ))
                  ) : (
                    <div className="p-4 bg-slate-950/50 rounded text-center text-xs text-slate-500">
                      No analyst remarks logged yet.
                    </div>
                  )}
                </div>

                {/* Add Note Form */}
                <form onSubmit={handleAddNote} className="flex gap-2">
                  <input
                    type="text"
                    value={newNote}
                    onChange={(e) => setNewNote(e.target.value)}
                    placeholder="Add forensic notes or triage observation..."
                    className="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-sky-500"
                  />
                  <button
                    type="submit"
                    className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg transition"
                  >
                    Post Note
                  </button>
                </form>
              </div>
            </div>
          ) : (
            <div className="h-full flex items-center justify-center text-xs text-slate-500">
              Select an incident from the queue to inspect forensic details.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

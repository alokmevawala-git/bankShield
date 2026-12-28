import { useEffect, useRef, useState } from 'react';
import api from '../services/api';
import { Ban } from 'lucide-react';
import AttackGraph from '../components/AttackGraph';
import IncidentTimeline from '../components/IncidentTimeline';
import { reasonText, VERDICT_TEXT } from '../lib/chain';
import Verdict from '../components/Verdict';
import { Badge, PageHead } from '../components/ui';
import { severityTone, statusTone, titleOf, word } from '../lib/display';

// The next step of an incident. The server checks who may take it.
const NEXT = {
  NEW: ['TRIAGED', 'Take over'],
  TRIAGED: ['INVESTIGATING', 'Start the investigation'],
  INVESTIGATING: ['CONTAINED', 'Mark as contained'],
  CONTAINED: ['RESOLVED', 'Approve as resolved (manager only)'],
  RESOLVED: ['CLOSED', 'Close (manager only)'],
};
const FACTORS = [['Severity', 'base_severity_weight'], ['Confidence', 'confidence_factor'], ['Asset', 'asset_criticality'], ['Actor', 'actor_privilege']];

export default function IncidentsView({ initial = null }) {
  const [incidents, setIncidents] = useState([]);
  const [selectedIncident, setSelectedIncident] = useState(initial);
  const [incidentDetail, setIncidentDetail] = useState(null);
  const [chain, setChain] = useState(null);
  const [newNote, setNewNote] = useState('');
  const [noteError, setNoteError] = useState('');
  const [actionError, setActionError] = useState('');
  const [blocked, setBlocked] = useState('');
  const [, setLoading] = useState(true);
  const wanted = useRef(null);

  const fetchIncidents = async () => {
    try {
      const res = await api.get('/incidents?limit=50');
      setIncidents(res.data);
      // The timer below keeps the first version of this function, so it must ask for the choice of now
      setSelectedIncident((chosen) => chosen ?? res.data[0] ?? null);
    } catch (err) {
      console.error('Error fetching incidents', err);
    } finally {
      setLoading(false);
    }
  };

  const fetchIncidentDetail = async (id) => {
    try {
      const [detail, chainRes] = await Promise.all([api.get(`/incidents/${id}`), api.get(`/incidents/${id}/chain?limit=1000`)]);
      if (wanted.current !== id) return; // another incident was chosen meanwhile
      setIncidentDetail(detail.data);
      setChain(chainRes.data);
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
      wanted.current = selectedIncident.id;
      // Nothing of the previous incident stays, so no action or note can go to the wrong one
      setIncidentDetail(null);
      setChain(null);
      setNewNote('');
      setNoteError('');
      setActionError('');
      setBlocked('');
      fetchIncidentDetail(selectedIncident.id);
    }
  }, [selectedIncident?.id]);

  // An attack that is still running raises more alerts. Its graph follows.
  const listed = incidents.find((i) => i.id === chain?.incident_id);
  const alertCount = listed?.detection_count;
  useEffect(() => {
    if (alertCount && alertCount !== chain.alert_count) fetchIncidentDetail(chain.incident_id);
  }, [alertCount]); // only when the number changes, so that a wrong count cannot cause an endless loop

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

  const handleBlock = async () => {
    setActionError('');
    setBlocked('');
    const { id } = selectedIncident;
    const address = incidentDetail.source_ip;
    try {
      await api.post('/ips/block', { ip_address: address, reason: `Manual quarantine from incident ${incidentDetail.incident.incident_number}`, expires_in_hours: 2 });
      if (wanted.current !== id) return; // another incident was chosen meanwhile
      setBlocked(`${address} is blocked for 2 hours.`);
      await fetchIncidentDetail(id);
    } catch (err) {
      if (wanted.current === id) setActionError(typeof err.response?.data?.detail === 'string' ? err.response.data.detail : 'The address could not be blocked');
    }
  };

  const handleVerdict = async (verdict) => {
    setActionError('');
    try {
      await api.post(`/incidents/${selectedIncident.id}/verdict`, { verdict });
      await Promise.all([fetchIncidents(), fetchIncidentDetail(selectedIncident.id)]);
    } catch (err) {
      setActionError(typeof err.response?.data?.detail === 'string' ? err.response.data.detail : 'The verdict could not be saved');
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!newNote.trim()) return;
    setNoteError('');
    try {
      await api.post(`/incidents/${selectedIncident.id}/notes`, { note: newNote });
      setNewNote('');
      fetchIncidentDetail(selectedIncident.id);
    } catch (err) {
      setNoteError(err.response?.data?.detail || 'The note could not be saved');
    }
  };

  const incident = incidentDetail?.incident;
  const next = NEXT[incident?.status];
  const risk = incidentDetail?.risk_score;

  return (
    <div className="space-y-6">
      <PageHead title="Incidents" text="Alerts that belong to one attack, collected in one place." />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <section aria-label="All incidents" className="lg:col-span-4 card overflow-hidden lg:sticky lg:top-8">
          <div className="max-h-80 lg:max-h-[calc(100vh-4rem)] overflow-y-auto divide-y divide-line">
            {incidents.map((inc) => {
              const chosen = selectedIncident?.id === inc.id;
              return (
                <button key={inc.id} type="button" aria-pressed={chosen} onClick={() => setSelectedIncident(inc)}
                  className={`block w-full px-4 py-3 text-left transition-colors focus-visible:-outline-offset-2 ${chosen ? 'bg-brand-tint' : 'hover:bg-well'}`}>
                  <span className="flex items-center justify-between gap-2 mb-1">
                    <span className="text-xs text-muted">{inc.incident_number}</span>
                    <Badge tone={severityTone(inc.severity)}>{word(inc.severity)}</Badge>
                  </span>
                  <span className="block font-medium text-ink line-clamp-2">{titleOf(inc)}</span>
                  <span className="block mt-1 text-xs text-muted">
                    {word(inc.status)}, {inc.detection_count} {inc.detection_count === 1 ? 'alert' : 'alerts'}{inc.verdict && `, ${VERDICT_TEXT[inc.verdict].toLowerCase()}`}
                    <span className="block">{new Date(inc.created_at).toLocaleString()}</span>
                  </span>
                </button>
              );
            })}
            {!incidents.length && <p className="px-4 py-6 text-muted">No incidents yet. They appear here by themselves.</p>}
          </div>
        </section>

        <section aria-label="Chosen incident" className="lg:col-span-8 min-w-0 card p-5 sm:p-6">
          {selectedIncident && incidentDetail ? (
            <div className="divide-y divide-line [&>*]:py-6 [&>*:first-child]:pt-0 [&>*:last-child]:pb-0">
              <div>
                <div className="flex flex-wrap items-center gap-2 mb-2">
                  <span className="text-muted mr-1">{incident.incident_number}</span>
                  <Badge tone={severityTone(incident.severity)}>{word(incident.severity)}</Badge>
                  <Badge tone={statusTone(incident.status)}>{word(incident.status)}</Badge>
                </div>
                <h2 className="text-xl font-semibold tracking-tight text-balance">{titleOf(incident)}</h2>
                <p className="mt-1.5 text-soft break-words max-w-prose">{incident.description}</p>
                <div className="flex flex-wrap gap-2 mt-4">
                  {next && <button type="button" onClick={() => handleStatusTransition(next[0])} className="btn btn-primary">{next[1]}</button>}
                  {incidentDetail.source_ip && (
                    <button type="button" onClick={handleBlock} className="btn btn-danger">
                      <Ban className="h-4 w-4" aria-hidden="true" />
                      Block {incidentDetail.source_ip} for 2 hours
                    </button>
                  )}
                </div>
                {actionError && <p role="alert" className="notice notice-danger mt-4">{actionError}</p>}
                {blocked && <p role="status" className="notice notice-ok mt-4">{blocked}</p>}
              </div>

              <Verdict incident={incident} onChange={handleVerdict} />

              {chain && (
                <div>
                  <h3 className="title mb-3">How the attack went</h3>
                  <AttackGraph key={chain.incident_id} chain={chain} />
                  {chain.alerts.length < chain.alert_count && <p className="mt-3 text-muted">Built from {chain.alerts.length} of {chain.alert_count} alerts.</p>}
                  {chain.related_incidents.length > 0 && (
                    <p className="mt-3 text-muted">
                      Related, but not the same attack:{' '}
                      {chain.related_incidents.map((r) => (
                        <button key={r.id} type="button" onClick={() => setSelectedIncident(r)} className="mr-2 text-brand underline underline-offset-2 hover:text-brand-dark" title={`${titleOf(r)} (${reasonText(r.shared)})`}>{r.incident_number}</button>
                      ))}
                    </p>
                  )}
                </div>
              )}

              {chain && (
                <div>
                  <h3 className="title mb-4">Timeline</h3>
                  <IncidentTimeline key={chain.incident_id} chain={chain} notes={incidentDetail.notes} />
                </div>
              )}

              {risk && (
                <div>
                  <h3 className="title">Risk score: {risk.composite_score} of 100</h3>
                  <dl className="grid grid-cols-2 sm:grid-cols-4 gap-4 mt-3">
                    {FACTORS.map(([label, key]) => <div key={key}><dt className="text-muted">{label}</dt><dd className="font-medium tabular-nums">{risk[key]} points</dd></div>)}
                  </dl>
                </div>
              )}

              <div>
                <h3 className="title mb-3">Notes ({incidentDetail.notes?.length || 0})</h3>
                <ul className="max-h-72 overflow-y-auto divide-y divide-line">
                  {incidentDetail.notes?.map((note) => (
                    <li key={note.id} className="py-2.5 first:pt-0">
                      <p className="text-soft break-words">{note.note}</p>
                      <p className="mt-0.5 text-xs text-muted">{note.author || 'System'}, {new Date(note.created_at).toLocaleString()}</p>
                    </li>
                  ))}
                </ul>
                {noteError && <p role="alert" className="mt-3 text-danger">{noteError}</p>}
                <form onSubmit={handleAddNote} className="flex flex-col sm:flex-row gap-2 mt-3">
                  <input type="text" aria-label="New note" value={newNote} onChange={(e) => setNewNote(e.target.value)} placeholder="What did you find?" className="field flex-1" />
                  <button type="submit" className="btn">Add note</button>
                </form>
              </div>
            </div>
          ) : (
            <p className="text-muted">{selectedIncident ? 'Loading...' : 'Choose an incident from the list.'}</p>
          )}
        </section>
      </div>
    </div>
  );
}

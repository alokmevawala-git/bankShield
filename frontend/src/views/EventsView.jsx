import { useEffect, useState } from 'react';
import api from '../services/api';
import { Pause, Play } from 'lucide-react';
import { Badge, PageHead } from '../components/ui';
import { severityTone, word } from '../lib/display';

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


  return (
    <div className="space-y-6">
      <PageHead title="Events" text="Everything the bank reports: logins, requests and transfers. The newest 50.">
        <select aria-label="Severity" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} className="field w-auto">
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <button type="button" onClick={() => setAutoRefresh(!autoRefresh)} className="btn">
          {autoRefresh ? <Pause className="h-4 w-4" aria-hidden="true" /> : <Play className="h-4 w-4" aria-hidden="true" />}
          {autoRefresh ? 'Pause' : 'Continue'}
        </button>
      </PageHead>

      <div className="card overflow-x-auto">
        <table className="data">
          <thead><tr>{['Time', 'Event', 'User', 'Address', 'Target', 'Severity'].map((h) => <th key={h}>{h}</th>)}</tr></thead>
          <tbody>
            {events.map((evt) => (
              <tr key={evt.id}>
                <td className="whitespace-nowrap">{new Date(evt.timestamp).toLocaleString()}</td>
                <td className="font-medium text-ink!">{evt.event_type}</td>
                <td>{evt.username || <span className="text-muted">not known</span>}</td>
                <td className="font-mono text-[0.8125rem]">{evt.source_ip}</td>
                <td className="max-w-xs truncate" title={evt.resource}>{evt.resource}</td>
                <td><Badge tone={severityTone(evt.severity)}>{word(evt.severity)}</Badge></td>
              </tr>
            ))}
            {!events.length && <tr><td colSpan="6">{loading ? 'Loading...' : 'No events with this severity.'}</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}

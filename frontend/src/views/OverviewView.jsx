import { useCallback, useEffect, useState } from 'react';
import api from '../services/api';
import { ChevronRight } from 'lucide-react';
import LiveCharts from '../components/LiveCharts';
import RiskList from '../components/RiskList';
import { Badge, PageHead } from '../components/ui';
import { mostUrgent, severityTone, titleOf, word } from '../lib/display';
import { ruleName } from '../lib/chain';

const SPAN = { '1h': 'in the last hour', '24h': 'in the last 24 hours', '7d': 'in the last 7 days' };
const LEVEL = { critical: 'bg-danger', high: 'bg-[#c98412]', medium: 'bg-info' };
const sum = (series, key) => series.reduce((total, p) => total + p[key], 0).toLocaleString();

export default function OverviewView({ onOpen }) {
  const [stats, setStats] = useState(null);
  const [live, setLive] = useState(null);
  const [incidents, setIncidents] = useState(null);
  const [span, setSpan] = useState('1h');
  const [reachable, setReachable] = useState(true);

  const fetchOverview = useCallback(async () => {
    try {
      const [statsRes, liveRes, incidentsRes] = await Promise.all([
        api.get('/events/stats/summary?window_minutes=60'),
        api.get(`/metrics/live?window=${span}`),
        api.get('/incidents?limit=50')
      ]);
      setStats(statsRes.data);
      setLive(liveRes.data);
      setIncidents(incidentsRes.data);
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

  const open = live?.open_incidents;
  const urgent = mostUrgent(incidents ?? [], 5);
  const heading = open === undefined ? 'Overview' : open === 0 ? 'No open incidents' : `${open.toLocaleString()} open ${open === 1 ? 'incident' : 'incidents'}`;

  return (
    <div className="space-y-8">
      <PageHead title={heading} text={live && `${sum(live.series, 'alerts')} alerts from ${sum(live.series, 'events')} events ${SPAN[span]}.`}>
        <span className={`flex items-center gap-2 ${reachable ? 'text-muted' : 'text-danger font-medium'}`}>
          <span className={`h-2 w-2 rounded-full ${reachable ? 'bg-ok' : 'bg-danger'}`} />
          {reachable ? 'Running, updated every 5 seconds' : 'The server does not answer. These figures are old.'}
        </span>
      </PageHead>

      <div className="grid grid-cols-1 lg:grid-cols-5 gap-6 items-start">
        <section className="lg:col-span-3 min-w-0">
          <h2 className="title mb-3">Most urgent</h2>
          <div className="card divide-y divide-line overflow-hidden">
            {urgent.map((inc) => (
              <button key={inc.id} type="button" onClick={() => onOpen(inc)} className="w-full flex items-center gap-4 px-4 py-3 text-left hover:bg-well focus-visible:-outline-offset-2 transition-colors">
                <span className="min-w-0 flex-1">
                  <span className="block font-medium text-ink">{titleOf(inc)}</span>
                  <span className="block text-muted">{inc.detection_count} {inc.detection_count === 1 ? 'alert' : 'alerts'}, {new Date(inc.created_at).toLocaleString()}</span>
                </span>
                <Badge tone={severityTone(inc.severity)}>{word(inc.severity)}</Badge>
                <ChevronRight className="h-4 w-4 shrink-0 text-muted" aria-hidden="true" />
              </button>
            ))}
            {incidents && !urgent.length && <p className="px-4 py-6 text-muted">Nothing needs your attention. New incidents appear here by themselves.</p>}
            {!incidents && <p className="px-4 py-6 text-muted">Loading...</p>}
          </div>
        </section>

        <section className="lg:col-span-2 min-w-0">
          <h2 className="title mb-3">Highest risk now</h2>
          <div className="card p-4">{live ? <RiskList rows={live.riskiest} limit={live.ticket_limit} /> : <p className="text-muted">Loading...</p>}</div>
        </section>
      </div>

      {live && <LiveCharts data={live} span={span} onSpan={setSpan} />}

      <section>
        <h2 className="title mb-3">Events in the last hour</h2>
        <div className="card p-5 grid grid-cols-1 md:grid-cols-2 gap-x-10 gap-y-8">
          <div>
            <h3 className="font-medium mb-3">By severity</h3>
            <ul className="space-y-2.5">
              {['critical', 'high', 'medium', 'low', 'info'].map((sev) => {
                const count = stats?.severity_breakdown?.[sev] || 0;
                const pct = Math.round((count / (stats?.total_events || 1)) * 100);
                return (
                  <li key={sev} className="grid grid-cols-[4.5rem_1fr_5.5rem] items-center gap-3">
                    <span className="text-soft">{word(sev)}</span>
                    <span className="h-2 rounded-full bg-well overflow-hidden">
                      <span className={`block h-full rounded-full ${LEVEL[sev] ?? 'bg-[#8d9bb2]'}`} style={{ width: `${Math.min(100, Math.max(pct, count > 0 ? 3 : 0))}%` }} />
                    </span>
                    <span className="text-right text-muted tabular-nums">{count.toLocaleString()} ({pct}%)</span>
                  </li>
                );
              })}
            </ul>
          </div>
          <div>
            <h3 className="font-medium mb-3">By type</h3>
            {stats?.top_event_types && Object.entries(stats.top_event_types).length > 0 ? (
              <ul className="divide-y divide-line">
                {Object.entries(stats.top_event_types).map(([type, cnt]) => (
                  <li key={type} className="flex justify-between gap-4 py-1.5"><span className="text-soft break-words min-w-0">{ruleName(type)}</span><span className="tabular-nums text-muted">{cnt.toLocaleString()}</span></li>
                ))}
              </ul>
            ) : (
              <p className="text-muted">No events in the last hour.</p>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}

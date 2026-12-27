import TimeChart from './TimeChart';

const BLUE = '#338ced';
const ORANGE = '#e76624';
const WINDOWS = [['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days']];
const KINDS = { user: 'User', ip: 'Address', account: 'Account', host: 'Machine' };
const percent = (v) => `${Math.round(v * 100)}%`;
const Card = ({ children }) => <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5 min-w-0">{children}</div>;

function RiskBars({ rows, limit }) {
  const max = Math.max(limit * 1.4, ...rows.map((r) => r.score));
  if (!rows.length) return <p className="text-xs text-slate-400 py-6 text-center">No user, address or account has any risk yet.</p>;
  return (
    <div>
      <div className="grid grid-cols-[minmax(0,11rem)_1fr] gap-x-3 text-xs">
        <div />
        <div className="relative h-5"><span className="absolute -translate-x-1/2 text-[11px] text-slate-400 whitespace-nowrap" style={{ left: `${(limit / max) * 85}%` }}>Ticket limit {limit}</span></div>
        <div className="space-y-2">
          {rows.map((r) => <div key={`${r.kind}${r.value}`} className="h-5 truncate text-slate-300" title={`${KINDS[r.kind]} ${r.value}`}><span className="text-slate-400">{KINDS[r.kind]}</span> <span className="font-mono">{r.value}</span></div>)}
        </div>
        <div className="relative space-y-2">
          <div className="absolute inset-y-0 border-l-[1.5px] border-dashed border-slate-200 z-10" style={{ left: `${(limit / max) * 85}%` }} />
          {rows.map((r) => (
            <div key={`${r.kind}${r.value}`} className="h-5 flex items-center gap-2" title={`${r.value}: ${Math.round(r.score)}, ticket limit ${limit}`}>
              <div className="h-4 rounded-r" style={{ width: `${(r.score / max) * 85}%`, minWidth: 2, background: BLUE }} />
              <span className="text-slate-200 tabular-nums">{Math.round(r.score)}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export default function LiveCharts({ data, span, onSpan }) {
  const judged = data.verdicts.true_positives + data.verdicts.false_positives;
  const busy = data.series.filter((p) => p.events || p.alerts || p.true_positives || p.false_positives);
  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="text-sm font-semibold text-slate-200">Live charts</h3>
        <div className="flex rounded-lg border border-slate-800 overflow-hidden" role="group" aria-label="Time range">
          {WINDOWS.map(([id, text]) => (
            <button key={id} type="button" aria-pressed={span === id} onClick={() => onSpan(id)}
              className={`px-3 py-1.5 text-xs transition ${span === id ? 'bg-slate-700 text-slate-100' : 'bg-slate-900 text-slate-400 hover:text-slate-200'}`}>{text}</button>
          ))}
        </div>
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card>
          <TimeChart title="Events" series={data.series} step={data.step_seconds} keys={[{ key: 'events', label: 'Events', color: BLUE }]} />
          <TimeChart title="Alerts" series={data.series} step={data.step_seconds} keys={[{ key: 'alerts', label: 'Alerts', color: BLUE }]} />
        </Card>
        <Card>
          <div>
            <h4 className="text-xs font-semibold text-slate-200">Highest risk now</h4>
            <p className="text-[11px] text-slate-400">Risk builds up from alerts and weak signals, and fades with time.</p>
          </div>
          <RiskBars rows={data.riskiest} limit={data.ticket_limit} />
        </Card>
        <Card>
          <TimeChart title="Verdicts of analysts" kind="stack" series={data.series} step={data.step_seconds}
            keys={[{ key: 'true_positives', label: 'Real attack', color: BLUE }, { key: 'false_positives', label: 'False alarm', color: ORANGE }]} />
          <p className="text-[11px] text-slate-400">{data.unjudged_incidents} {data.unjudged_incidents === 1 ? 'incident has' : 'incidents have'} no verdict yet.</p>
        </Card>
        <Card>
          <TimeChart title="Precision: share of real attacks among all verdicts so far" series={data.series} step={data.step_seconds} max={1} format={percent}
            keys={[{ key: 'precision', label: 'Precision', color: BLUE }]} />
          <p className="text-[11px] text-slate-400">
            {judged ? `${data.verdicts.true_positives} of ${judged} judged incidents were real attacks (${percent(data.verdicts.true_positives / judged)}).` : 'Starts with the first verdict on the Incidents page.'}
          </p>
        </Card>
      </div>
      <details className="text-xs">
        <summary className="cursor-pointer text-slate-400 hover:text-slate-200">Show the numbers as a table</summary>
        <div className="mt-3 max-h-72 overflow-auto border border-slate-800 rounded-lg">
          <table className="min-w-full text-right tabular-nums">
            <thead className="bg-slate-950 text-slate-400 sticky top-0"><tr>{['Time', 'Events', 'Alerts', 'Real attack', 'False alarm', 'Precision'].map((h, i) => <th key={h} className={`px-3 py-2 font-semibold ${i ? '' : 'text-left'}`}>{h}</th>)}</tr></thead>
            <tbody className="divide-y divide-slate-800 text-slate-300">
              {busy.map((p) => (
                <tr key={p.time}><td className="px-3 py-1.5 text-left">{new Date(p.time).toLocaleString()}</td>
                  {[p.events, p.alerts, p.true_positives, p.false_positives, p.precision === null ? '' : percent(p.precision)].map((v, i) => <td key={i} className="px-3 py-1.5">{v}</td>)}</tr>
              ))}
              {!busy.length && <tr><td colSpan={6} className="px-3 py-4 text-center text-slate-400">Nothing happened in this time.</td></tr>}
            </tbody>
          </table>
        </div>
      </details>
    </section>
  );
}

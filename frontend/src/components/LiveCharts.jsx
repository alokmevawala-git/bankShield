import TimeChart from './TimeChart';

const LINE = '#1b4f9c';
const ATTACK = '#b3261e';
const FALSE_ALARM = '#7a88a0';
const WINDOWS = [['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days']];
const percent = (v) => `${Math.round(v * 100)}%`;

export default function LiveCharts({ data, span, onSpan }) {
  const judged = data.verdicts.true_positives + data.verdicts.false_positives;
  const busy = data.series.filter((p) => p.events || p.alerts || p.true_positives || p.false_positives);
  return (
    <section>
      <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
        <h2 className="title">Activity</h2>
        <div className="flex gap-1" role="group" aria-label="Time range">
          {WINDOWS.map(([id, text]) => (
            <button key={id} type="button" aria-pressed={span === id} onClick={() => onSpan(id)} className={`btn ${span === id ? 'btn-on' : ''}`}>{text}</button>
          ))}
        </div>
      </div>
      <div className="card p-5 grid grid-cols-1 lg:grid-cols-2 gap-x-10 gap-y-8 [&>*]:min-w-0">
        <TimeChart title="Events" series={data.series} step={data.step_seconds} keys={[{ key: 'events', label: 'Events', color: LINE }]} />
        <TimeChart title="Alerts" series={data.series} step={data.step_seconds} keys={[{ key: 'alerts', label: 'Alerts', color: LINE }]} />
        <div>
          <TimeChart title="Verdicts of analysts" kind="stack" series={data.series} step={data.step_seconds}
            keys={[{ key: 'true_positives', label: 'Real attack', color: ATTACK }, { key: 'false_positives', label: 'False alarm', color: FALSE_ALARM }]} />
          <p className="mt-2 text-muted">{data.unjudged_incidents} {data.unjudged_incidents === 1 ? 'incident has' : 'incidents have'} no verdict yet.</p>
        </div>
        <div>
          <TimeChart title="Precision: share of real attacks among all verdicts so far" series={data.series} step={data.step_seconds} max={1} format={percent}
            keys={[{ key: 'precision', label: 'Precision', color: LINE }]} />
          <p className="mt-2 text-muted">
            {judged ? `${data.verdicts.true_positives} of ${judged} judged incidents were real attacks (${percent(data.verdicts.true_positives / judged)}).` : 'Starts with the first verdict on the Incidents page.'}
          </p>
        </div>
      </div>
      <details className="mt-3">
        <summary className="w-fit text-muted hover:text-ink">Show the numbers as a table</summary>
        <div className="card mt-3 max-h-72 overflow-auto">
          <table className="data">
            <thead className="bg-panel sticky top-0"><tr>{['Time', 'Events', 'Alerts', 'Real attack', 'False alarm', 'Precision'].map((h, i) => <th key={h} className={i ? 'text-right!' : ''}>{h}</th>)}</tr></thead>
            <tbody>
              {busy.map((p) => (
                <tr key={p.time}><td>{new Date(p.time).toLocaleString()}</td>
                  {[p.events, p.alerts, p.true_positives, p.false_positives, p.precision === null ? '' : percent(p.precision)].map((v, i) => <td key={i} className="text-right">{v}</td>)}</tr>
              ))}
              {!busy.length && <tr><td colSpan={6}>Nothing happened in this time.</td></tr>}
            </tbody>
          </table>
        </div>
      </details>
    </section>
  );
}

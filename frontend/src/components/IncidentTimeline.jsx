import { useMemo, useState } from 'react';
import { buildTimeline, distinct, duration, ruleName } from '../lib/chain';
import TacticTag from './TacticTag';

const FIRST = 12;
const some = (values) => (values.length > 2 ? `${values[0]} and ${values.length - 1} more` : values.join(' and '));

export default function IncidentTimeline({ chain, notes }) {
  const [all, setAll] = useState(false);
  const entries = useMemo(() => buildTimeline(chain, notes), [chain, notes]);
  const shown = all ? entries : entries.slice(0, FIRST);
  return (
    <div>
      <ol className="border-l border-line ml-1.5 space-y-4">
        {shown.map((e, i) => {
          const gap = i > 0 ? e.start - shown[i - 1].end : 0;
          return (
            <li key={e.key} className="relative pl-5">
              <span className={`absolute -left-[5px] top-1 h-2.5 w-2.5 rounded-full ring-2 ring-panel ${e.type === 'note' ? 'bg-[#8593ab]' : 'bg-brand'}`} />
              <div className="text-xs text-muted">
                {new Date(e.start).toLocaleString()}{gap >= 1000 && `, ${duration(gap)} later`}
              </div>
              {e.type === 'note' ? (
                <p className="text-soft break-words"><span className="font-medium">{e.system ? 'System note' : 'Note'}:</span> {e.text}</p>
              ) : (
                <>
                  <div className="flex flex-wrap items-center gap-2 mt-0.5">
                    <span className="font-medium text-ink">{ruleName(e.rule)}</span>
                    {e.alerts.length > 1 && <span className="text-muted">{e.alerts.length} alerts in {duration(e.end - e.start)}</span>}
                    <TacticTag tactic={e.tactic} technique={e.alerts[0].technique} />
                  </div>
                  <div className="text-muted mt-0.5 break-words">
                    {distinct(e.alerts, 'username').length > 0 && <>User <span className="text-soft">{some(distinct(e.alerts, 'username'))}</span>, </>}
                    from <span className="font-mono text-soft">{some(distinct(e.alerts, 'source_ip')) || 'an unknown address'}</span>
                  </div>
                </>
              )}
            </li>
          );
        })}
      </ol>
      {entries.length > FIRST && (
        <button type="button" onClick={() => setAll(!all)} className="btn mt-4">
          {all ? 'Show fewer' : `Show all ${entries.length} entries`}
        </button>
      )}
    </div>
  );
}

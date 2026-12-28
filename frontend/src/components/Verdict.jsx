import { Check, X } from 'lucide-react';
import { VERDICT_TEXT } from '../lib/chain';

const CHOICES = [['TRUE_POSITIVE', Check], ['FALSE_POSITIVE', X]];

// The chosen button is filled. Choosing it again takes the verdict back.
export default function Verdict({ incident, onChange }) {
  return (
    <div>
      <h3 className="title mb-3">Was this a real attack?</h3>
      <div className="flex flex-wrap items-center gap-2">
        {CHOICES.map(([value, Icon]) => {
          const chosen = incident.verdict === value;
          return (
            <button key={value} type="button" aria-pressed={chosen} onClick={() => onChange(chosen ? null : value)} className={`btn ${chosen ? 'btn-on' : ''}`}>
              <Icon className="h-4 w-4" aria-hidden="true" />{VERDICT_TEXT[value]}
            </button>
          );
        })}
        <span className="text-muted">
          {incident.verdict ? `Judged by ${incident.verdict_by}, ${new Date(incident.verdict_at).toLocaleString()}. Select again to undo.` : 'Your answer feeds the precision chart on the Overview page.'}
        </span>
      </div>
    </div>
  );
}

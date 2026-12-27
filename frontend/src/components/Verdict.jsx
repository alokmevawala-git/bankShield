import { Check, X } from 'lucide-react';
import { VERDICT_TEXT } from '../lib/chain';

const CHOICES = [['TRUE_POSITIVE', Check], ['FALSE_POSITIVE', X]];

// The chosen button is filled. Choosing it again takes the verdict back.
export default function Verdict({ incident, onChange }) {
  return (
    <div className="bg-slate-950 border border-slate-800 rounded-xl p-4">
      <span className="text-xs font-bold text-slate-300 block mb-3">Was this a real attack?</span>
      <div className="flex flex-wrap items-center gap-2">
        {CHOICES.map(([value, Icon]) => {
          const chosen = incident.verdict === value;
          return (
            <button key={value} type="button" aria-pressed={chosen} onClick={() => onChange(chosen ? null : value)}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded border text-xs font-semibold transition ${chosen ? 'bg-slate-200 border-slate-200 text-slate-900' : 'bg-slate-900 border-slate-700 text-slate-200 hover:border-slate-500'}`}>
              <Icon className="h-3.5 w-3.5" />{VERDICT_TEXT[value]}
            </button>
          );
        })}
        <span className="text-[11px] text-slate-400">
          {incident.verdict ? `Judged by ${incident.verdict_by}, ${new Date(incident.verdict_at).toLocaleString()}. Select again to undo.` : 'Your answer feeds the precision chart on the Overview page.'}
        </span>
      </div>
    </div>
  );
}

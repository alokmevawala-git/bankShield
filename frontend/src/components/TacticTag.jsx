import { tacticName } from '../lib/chain';

// ATT&CK tactic and technique of an alert. Rules without a tag show nothing.
export default function TacticTag({ tactic, technique }) {
  if (!tactic) return null;
  return (
    <span className="px-2 py-0.5 rounded border border-slate-700 bg-slate-800 text-slate-300 text-[10px] font-semibold whitespace-nowrap" title="MITRE ATT&CK tactic and technique">
      <span className="capitalize">{tacticName(tactic)}</span>
      {technique && <span className="ml-1.5 font-mono text-slate-400">{technique}</span>}
    </span>
  );
}

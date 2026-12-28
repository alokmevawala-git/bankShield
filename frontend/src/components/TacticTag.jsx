import { tacticName } from '../lib/chain';

// ATT&CK tactic and technique of an alert. Rules without a tag show nothing.
export default function TacticTag({ tactic, technique }) {
  if (!tactic) return null;
  return (
    <span className="badge" title="MITRE ATT&CK tactic and technique">
      <span className="capitalize">{tacticName(tactic)}</span>
      {technique && <span className="ml-1.5 text-muted">{technique}</span>}
    </span>
  );
}

const KINDS = { user: 'User', ip: 'Address', account: 'Account', host: 'Machine' };

// Red from the ticket limit on: from there BankShield opens a ticket by itself.
export default function RiskList({ rows, limit }) {
  const max = Math.max(limit * 1.4, ...rows.map((r) => r.score));
  if (!rows.length) return <p className="text-muted">No user, address or account has any risk yet.</p>;
  return (
    <div>
      <ul className="space-y-2.5">
        {rows.map((r) => (
          <li key={`${r.kind}${r.value}`}>
            <div className="flex items-baseline justify-between gap-3">
              <span className="min-w-0 truncate" title={`${KINDS[r.kind]} ${r.value}`}><span className="text-muted">{KINDS[r.kind]}</span> <span className="font-medium">{r.value}</span></span>
              <span className={`tabular-nums ${r.score >= limit ? 'text-danger font-semibold' : 'text-soft'}`}>{Math.round(r.score).toLocaleString()}</span>
            </div>
            <div className="h-1.5 mt-1 rounded-full bg-well overflow-hidden">
              <div className={`h-full rounded-full ${r.score >= limit ? 'bg-danger' : 'bg-brand'}`} style={{ width: `${(r.score / max) * 100}%`, minWidth: 3 }} />
            </div>
          </li>
        ))}
      </ul>
      <p className="mt-4 text-muted">Red: at or above the ticket limit of {limit}. Risk builds up from alerts and weak signals, and fades with time.</p>
    </div>
  );
}

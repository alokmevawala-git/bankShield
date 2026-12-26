import React, { useEffect, useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import api from '../services/api';

const TITLES = {
  broken: 'The audit trail was changed',
  failed: 'The audit trail could not be checked',
  unsigned: 'The audit trail is not fully protected',
  off: 'Nobody is told if the audit trail is changed',
};

// Shown on every page. Only for people who may read the audit log: the server refuses analysts, and records it.
export default function AuditAlarm({ role, onOpen }) {
  const [state, setState] = useState(null);
  const allowed = role === 'manager' || role === 'administrator';

  useEffect(() => {
    if (!allowed) return undefined;
    // Without an answer the last known state stays on the screen
    const load = () => api.get('/audit/status').then((res) => setState(res.data)).catch(() => {});
    load();
    const timer = setInterval(load, 60000);
    return () => clearInterval(timer);
  }, [allowed]);

  if (!allowed || !state) return null;
  const wasBroken = state.broken_at && state.status !== 'broken';
  if (!TITLES[state.status] && !wasBroken) return null;
  const red = state.broken_at || state.status === 'failed';

  return (
    <div role="alert" className={`px-6 py-3 border-b flex items-center justify-between gap-4 text-xs ${red ? 'bg-rose-950 border-rose-800 text-rose-200' : 'bg-amber-950 border-amber-800 text-amber-200'}`}>
      <div className="flex items-start gap-3">
        <ShieldAlert className="h-5 w-5 shrink-0" />
        <div>
          <div className="text-sm font-bold">{wasBroken ? 'The audit trail was changed earlier' : TITLES[state.status]}</div>
          {wasBroken && <p>A change was found at {new Date(state.broken_at).toLocaleString()}. The last check gave another result, so someone may have changed the log back.</p>}
          {!(wasBroken && state.status === 'intact') && <p>{state.message}</p>}
        </div>
      </div>
      <button onClick={onOpen} className="shrink-0 px-3 py-1.5 rounded-lg border border-current hover:bg-slate-900/40 transition">
        Open Audit Trail
      </button>
    </div>
  );
}

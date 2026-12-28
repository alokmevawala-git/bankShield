import { useEffect, useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import api from '../services/api';

const TITLES = {
  broken: 'The audit log was changed',
  failed: 'The audit log could not be checked',
  unsigned: 'The audit log is not fully protected',
  off: 'Nobody is told if the audit log is changed',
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
    <div role="alert" className={`px-4 sm:px-8 py-3 border-b flex flex-wrap items-center justify-between gap-4 ${red ? 'bg-danger-tint border-danger-line text-danger' : 'bg-warn-tint border-warn-line text-warn'}`}>
      <div className="flex items-start gap-3">
        <ShieldAlert className="h-5 w-5 shrink-0" />
        <div>
          <div className="font-semibold">{wasBroken ? 'The audit log was changed earlier' : TITLES[state.status]}</div>
          {wasBroken && <p>A change was found at {new Date(state.broken_at).toLocaleString()}. The last check gave another result, so someone may have changed the log back.</p>}
          {!(wasBroken && state.status === 'intact') && <p>{state.message}</p>}
        </div>
      </div>
      <button onClick={onOpen} className="btn shrink-0">
        Open the audit log
      </button>
    </div>
  );
}

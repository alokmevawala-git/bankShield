import React, { useEffect, useState } from 'react';
import api from '../services/api';
import { useAuth } from '../context/AuthContext';
import { ShieldAlert, ShieldCheck, ShieldQuestion, RefreshCw } from 'lucide-react';

const CHECK_STYLES = {
  intact: { icon: ShieldCheck, title: 'Tamper-evident audit trail: intact', box: 'border-emerald-800 bg-emerald-950/50', text: 'text-emerald-300' },
  broken: { icon: ShieldAlert, title: 'The audit trail was changed', box: 'border-rose-800 bg-rose-950/60', text: 'text-rose-300' },
  unsigned: { icon: ShieldQuestion, title: 'The audit trail is not fully protected', box: 'border-amber-800 bg-amber-950/50', text: 'text-amber-300' },
  failed: { icon: ShieldQuestion, title: 'The audit trail could not be checked', box: 'border-amber-800 bg-amber-950/50', text: 'text-amber-300' },
};

function IntegrityPanel({ check, checking, onCheck }) {
  const style = CHECK_STYLES[check?.status] || CHECK_STYLES.failed;
  const Icon = style.icon;
  return (
    <div role="status" className={`border rounded-xl p-4 flex items-start justify-between gap-4 ${check ? style.box : 'border-slate-800 bg-slate-900'}`}>
      {check ? (
        <div className="flex items-start gap-3">
          <Icon className={`h-5 w-5 mt-0.5 shrink-0 ${style.text}`} />
          <div className="text-xs space-y-1">
            <div className={`text-sm font-bold ${style.text}`}>{style.title}</div>
            <p className="text-slate-300">{check.message}</p>
            {check.status === 'intact' && (
              <p className="text-slate-400">
                {check.protected_since && `Protected since ${new Date(check.protected_since).toLocaleString()}. `}
                {check.older_rows > 0 && `${check.older_rows} older rows are protected only from that moment on. `}
                {check.accepted_rows > 0 && `${check.accepted_rows} rows were signed later, by hand. `}
                Checked at {new Date(check.checked_at).toLocaleTimeString()}. Someone who controls both this server and its signing key could still change the log.
              </p>
            )}
          </div>
        </div>
      ) : (
        <div className="text-xs text-slate-400">Checking the audit trail...</div>
      )}
      <button
        onClick={onCheck}
        disabled={checking}
        className="shrink-0 flex items-center gap-1.5 text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-50 rounded-lg border border-slate-700 text-slate-300 transition"
      >
        <RefreshCw className={`h-3.5 w-3.5 ${checking ? 'animate-spin' : ''}`} />
        Check again
      </button>
    </div>
  );
}

export default function AuditView() {
  const { user } = useAuth();
  const [auditLogs, setAuditLogs] = useState([]);
  const [error, setError] = useState('');
  const [check, setCheck] = useState(null);
  const [checking, setChecking] = useState(true);

  const fetchAuditLogs = async () => {
    try {
      const res = await api.get('/audit?limit=100');
      setAuditLogs(res.data);
    } catch (err) {
      setError(err.response?.data?.detail || 'Access to the audit log is restricted to Managers and Administrators.');
    }
  };

  const runCheck = async () => {
    setChecking(true);
    try {
      const res = await api.get('/audit/verify');
      setCheck(res.data);
    } catch (err) {
      setCheck({ status: 'failed', message: err.response?.data?.detail || 'The server did not answer.' });
    } finally {
      setChecking(false);
    }
  };

  useEffect(() => {
    fetchAuditLogs();
    // An analyst is refused, and the server records it. One request is enough for that.
    if (user?.role !== 'analyst') runCheck();
  }, []);

  if (error || (user && user.role === 'analyst')) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-12 text-center max-w-xl mx-auto mt-12 shadow-xl">
        <div className="p-3 bg-rose-950/80 border border-rose-800 rounded-full inline-flex mb-4">
          <ShieldAlert className="h-8 w-8 text-rose-400" />
        </div>
        <h3 className="text-lg font-bold text-slate-100">RBAC Security Boundary Enforced</h3>
        <p className="text-xs text-slate-400 mt-2 leading-relaxed">
          Only people who need the audit log for their work may read it (PCI DSS 10.3.1, NIST CSF 2.0 PR.AA-05).
          Analysts do not have clearance to view audit trail records.
        </p>
        <div className="mt-4 inline-block px-3 py-1 bg-slate-950 border border-slate-800 rounded text-xs font-mono text-slate-300">
          Current Role: <span className="text-amber-400 font-bold uppercase">{user?.role}</span> (Requires: Manager / Administrator)
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-xl font-bold text-slate-100">Audit Trail</h2>
        <p className="text-xs text-slate-400 mt-0.5">Log of system actions, role access and logins. Opening this page is recorded too. The API offers no way to edit or delete entries.</p>
      </div>

      <IntegrityPanel check={check} checking={checking} onCheck={() => { fetchAuditLogs(); runCheck(); }} />

      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-slate-400 uppercase tracking-wider font-semibold border-b border-slate-800">
              <tr>
                <th className="py-3 px-4">Row</th>
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4">Actor</th>
                <th className="py-3 px-4">Action</th>
                <th className="py-3 px-4">Target Resource</th>
                <th className="py-3 px-4">Source IP</th>
                <th className="py-3 px-4">Result</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {auditLogs.length > 0 ? (
                auditLogs.map((log) => (
                  <tr key={log.id} className={`transition ${check?.break_row === log.id ? 'bg-rose-950/60' : 'hover:bg-slate-800/40'}`}>
                    <td className="py-3 px-4 text-slate-500" title={`SHA-256: ${log.hash}`}>{log.id}</td>
                    <td className="py-3 px-4 text-slate-400 whitespace-nowrap">
                      {new Date(log.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-3 px-4 text-sky-400 font-medium">{log.actor_username}</td>
                    <td className="py-3 px-4 text-slate-200">{log.action}</td>
                    <td className="py-3 px-4 text-slate-400 max-w-xs truncate">{log.resource}</td>
                    <td className="py-3 px-4 text-slate-400">{log.ip_address}</td>
                    <td className="py-3 px-4">
                      {log.result === 'SUCCESS' ? (
                        <span className="px-2 py-0.5 rounded border border-emerald-800 bg-emerald-950 text-emerald-300 text-[10px] font-bold">
                          SUCCESS
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded border border-rose-800 bg-rose-950 text-rose-300 text-[10px] font-bold">
                          {log.result}
                        </span>
                      )}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan="7" className="py-10 text-center text-slate-500 font-sans">
                    No audit records retrieved.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

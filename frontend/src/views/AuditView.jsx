import { useEffect, useState } from 'react';
import api from '../services/api';
import { useAuth } from '../context/AuthContext';
import { ShieldAlert, ShieldCheck, ShieldQuestion, RefreshCw } from 'lucide-react';
import { Badge, PageHead } from '../components/ui';
import { word } from '../lib/display';

const CHECK_STYLES = {
  intact: { icon: ShieldCheck, title: 'The audit log is intact', box: 'notice-ok' },
  broken: { icon: ShieldAlert, title: 'The audit log was changed', box: 'notice-danger' },
  unsigned: { icon: ShieldQuestion, title: 'The audit log is not fully protected', box: 'notice-warn' },
  failed: { icon: ShieldQuestion, title: 'The audit log could not be checked', box: 'notice-warn' },
};

function IntegrityPanel({ check, checking, onCheck }) {
  const style = CHECK_STYLES[check?.status] || CHECK_STYLES.failed;
  const Icon = style.icon;
  return (
    <div role="status" className={`notice flex flex-col sm:flex-row items-start justify-between gap-4 ${check ? style.box : ''}`}>
      {check ? (
        <div className="flex items-start gap-3">
          <Icon className="h-5 w-5 mt-0.5 shrink-0" aria-hidden="true" />
          <div className="space-y-1">
            <div className="font-semibold">{style.title}</div>
            <p className="text-soft">{check.message}</p>
            {check.status === 'intact' && (
              <p className="text-soft">
                {check.protected_since && `Protected since ${new Date(check.protected_since).toLocaleString()}. `}
                {check.older_rows > 0 && `${check.older_rows} older rows are protected only from that moment on. `}
                {check.accepted_rows > 0 && `${check.accepted_rows} rows were signed later, by hand. `}
                Checked at {new Date(check.checked_at).toLocaleString()}. Someone who controls both this server and its signing key could still change the log.
              </p>
            )}
          </div>
        </div>
      ) : (
        <div className="text-muted">Checking the audit log...</div>
      )}
      <button
        onClick={onCheck}
        disabled={checking}
        className="btn shrink-0"
      >
        <RefreshCw className={`h-4 w-4 ${checking ? 'animate-spin' : ''}`} />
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
      <div className="max-w-2xl space-y-6">
        <PageHead title="Audit log" />
        <div className="notice notice-warn">
          <p className="font-semibold">Your role cannot open the audit log</p>
          <p className="mt-1 text-soft">
          Only people who need the audit log for their work may read it (PCI DSS 10.3.1, NIST CSF 2.0 PR.AA-05).
          You are signed in as {user?.role}. Managers and administrators can open it.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHead title="Audit log" text="Who did what in BankShield. Opening this page is recorded too, and the API offers no way to edit or delete entries." />

      <IntegrityPanel check={check} checking={checking} onCheck={() => { fetchAuditLogs(); runCheck(); }} />

      <div className="card overflow-x-auto">
        <table className="data">
          <thead><tr>{['Row', 'Time', 'Who', 'Action', 'Result', 'Target', 'Address'].map((h) => <th key={h}>{h}</th>)}</tr></thead>
          <tbody>
            {auditLogs.map((log) => (
              <tr key={log.id} className={check?.break_row === log.id ? 'bg-danger-tint' : ''}>
                <td title={`SHA-256: ${log.hash}`}>{log.id}</td>
                <td className="whitespace-nowrap">{new Date(log.timestamp).toLocaleString()}</td>
                <td className="font-medium text-ink!">{log.actor_username}</td>
                <td>{log.action}</td>
                <td>{log.result === 'SUCCESS' ? 'Success' : <Badge tone="danger">{word(log.result)}</Badge>}</td>
                <td className="max-w-60 truncate" title={log.resource}>{log.resource}</td>
                <td className="font-mono text-[0.8125rem]">{log.ip_address}</td>
              </tr>
            ))}
            {!auditLogs.length && <tr><td colSpan="7">No entries.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}

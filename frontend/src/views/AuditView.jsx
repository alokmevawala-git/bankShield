import React, { useEffect, useState } from 'react';
import api from '../services/api';
import { useAuth } from '../context/AuthContext';
import { Lock, ShieldAlert, CheckCircle2, XCircle } from 'lucide-react';

export default function AuditView() {
  const { user } = useAuth();
  const [auditLogs, setAuditLogs] = useState([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  const fetchAuditLogs = async () => {
    try {
      const res = await api.get('/audit?limit=100');
      setAuditLogs(res.data);
    } catch (err) {
      setError(err.response?.data?.detail || 'Access to immutable audit logs is restricted to Managers and Administrators.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAuditLogs();
  }, []);

  if (error || (user && user.role === 'analyst')) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-12 text-center max-w-xl mx-auto mt-12 shadow-xl">
        <div className="p-3 bg-rose-950/80 border border-rose-800 rounded-full inline-flex mb-4">
          <ShieldAlert className="h-8 w-8 text-rose-400" />
        </div>
        <h3 className="text-lg font-bold text-slate-100">RBAC Security Boundary Enforced</h3>
        <p className="text-xs text-slate-400 mt-2 leading-relaxed">
          The immutable audit log repository is classified and restricted under PCI-DSS Requirement 10 and NIST CSF PR.AC-4.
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
        <p className="text-xs text-slate-400 mt-0.5">Log of system actions, role access and logins. The API offers no way to edit or delete entries.</p>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-slate-400 uppercase tracking-wider font-semibold border-b border-slate-800">
              <tr>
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
                  <tr key={log.id} className="hover:bg-slate-800/40 transition">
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
                  <td colSpan="6" className="py-10 text-center text-slate-500 font-sans">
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

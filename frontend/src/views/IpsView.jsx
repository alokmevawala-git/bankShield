import React, { useEffect, useState } from 'react';
import api from '../services/api';
import { useAuth } from '../context/AuthContext';
import { Ban, ShieldCheck, ShieldAlert, PlusCircle, Trash2, Search, CheckCircle, RefreshCw } from 'lucide-react';

export default function IpsView() {
  const { user } = useAuth();
  const [blockedIPs, setBlockedIPs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [searchTerm, setSearchTerm] = useState('');
  const [showAddModal, setShowAddModal] = useState(false);
  const [probeIP, setProbeIP] = useState('');
  const [probeResult, setProbeResult] = useState(null);
  const [probeLoading, setProbeLoading] = useState(false);
  const [actionMessage, setActionMessage] = useState(null);

  // New Block Form State
  const [newIP, setNewIP] = useState('');
  const [newReason, setNewReason] = useState('');
  const [newHours, setNewHours] = useState('2');
  const [submitting, setSubmitting] = useState(false);

  const fetchBlockedIPs = async () => {
    try {
      const res = await api.get('/ips/blocked?active_only=false');
      setBlockedIPs(res.data);
    } catch (err) {
      console.error('Error fetching blocked IPs', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchBlockedIPs();
    const interval = setInterval(fetchBlockedIPs, 5000);
    return () => clearInterval(interval);
  }, []);

  const handleManualBlock = async (e) => {
    e.preventDefault();
    if (!newIP || !newReason) return;
    setSubmitting(true);
    setActionMessage(null);
    try {
      await api.post('/ips/block', {
        ip_address: newIP.trim(),
        reason: newReason.trim(),
        expires_in_hours: parseInt(newHours, 10) || 2
      });
      setActionMessage({ type: 'success', text: `IP ${newIP} quarantined in perimeter firewall.` });
      setNewIP('');
      setNewReason('');
      setShowAddModal(false);
      await fetchBlockedIPs();
    } catch (err) {
      setActionMessage({ type: 'error', text: err.response?.data?.detail || 'Failed to quarantine IP' });
    } finally {
      setSubmitting(false);
    }
  };

  const handleUnblock = async (ipAddress) => {
    setActionMessage(null);
    try {
      await api.delete(`/ips/unblock/${ipAddress}`);
      setActionMessage({ type: 'success', text: `IP ${ipAddress} released from perimeter firewall.` });
      await fetchBlockedIPs();
    } catch (err) {
      setActionMessage({ type: 'error', text: err.response?.data?.detail || 'Failed to unblock IP' });
    }
  };

  const handleProbe = async (e) => {
    e.preventDefault();
    if (!probeIP.trim()) return;
    setProbeLoading(true);
    setProbeResult(null);
    try {
      const res = await api.get(`/ips/status/${encodeURIComponent(probeIP.trim())}`);
      setProbeResult(res.data);
    } catch (err) {
      setProbeResult({ error: err.response?.data?.detail || 'Failed to inspect firewall status' });
    } finally {
      setProbeLoading(false);
    }
  };

  const filteredIPs = blockedIPs.filter(b =>
    b.ip_address.toLowerCase().includes(searchTerm.toLowerCase()) ||
    b.reason.toLowerCase().includes(searchTerm.toLowerCase()) ||
    b.quarantined_by.toLowerCase().includes(searchTerm.toLowerCase())
  );

  const activeCount = blockedIPs.filter(b => b.is_active).length;
  const soarCount = blockedIPs.filter(b => b.quarantined_by.toLowerCase().includes('soar')).length;
  const manualCount = blockedIPs.filter(b => !b.quarantined_by.toLowerCase().includes('soar')).length;

  return (
    <div className="space-y-6">
      {/* Title & Actions Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2">
            <h1 className="text-xl font-bold tracking-tight text-slate-100">Active IPS Defense Engine</h1>
            <span className="text-[10px] px-2 py-0.5 rounded bg-emerald-950 text-emerald-400 border border-emerald-800 font-mono font-bold tracking-wider">
              POLICY: ENFORCING
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Real-time perimeter HTTP packet drops & automated SOAR containment for critical threats.
          </p>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={() => { setActionMessage(null); setShowAddModal(true); }}
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-rose-600 hover:bg-rose-500 text-white rounded-lg text-xs font-semibold shadow-sm transition"
          >
            <PlusCircle className="h-4 w-4" />
            <span>Quarantine Threat IP</span>
          </button>
          <button
            onClick={fetchBlockedIPs}
            className="p-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg border border-slate-700 transition"
            title="Refresh Firewall Rules"
          >
            <RefreshCw className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Action Notification */}
      {actionMessage && !showAddModal && (
        <div className={`p-3 rounded-lg text-xs border flex items-center justify-between ${
          actionMessage.type === 'success'
            ? 'bg-emerald-950/50 border-emerald-800 text-emerald-300'
            : 'bg-rose-950/50 border-rose-800 text-rose-300'
        }`}>
          <span>{actionMessage.text}</span>
          <button onClick={() => setActionMessage(null)} className="font-bold ml-4">✕</button>
        </div>
      )}

      {/* Metrics Row */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Active Quarantined IPs</span>
            <Ban className="h-4 w-4 text-rose-400" />
          </div>
          <div className="text-2xl font-bold text-slate-100 font-mono mt-2">{activeCount}</div>
          <div className="text-[10px] text-rose-400 mt-1 font-mono">Instant 403 Forbidden drops</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>SOAR Auto-Banned</span>
            <ShieldAlert className="h-4 w-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold text-slate-100 font-mono mt-2">{soarCount}</div>
          <div className="text-[10px] text-amber-400 mt-1 font-mono">Entity risk &gt;= 140, 2+ alert events</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Analyst Manual Bans</span>
            <ShieldCheck className="h-4 w-4 text-sky-400" />
          </div>
          <div className="text-2xl font-bold text-slate-100 font-mono mt-2">{manualCount}</div>
          <div className="text-[10px] text-sky-400 mt-1 font-mono">SOC operator mitigations</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Block Check per Request</span>
            <CheckCircle className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold text-slate-100 font-mono mt-2">about 0.7 ms</div>
          <div className="text-[10px] text-emerald-400 mt-1 font-mono">Measured in the lab, list in memory</div>
        </div>
      </div>

      {/* Live Firewall IP Inspector Tool */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
        <h2 className="text-xs font-semibold text-slate-200 uppercase tracking-wider mb-2">
          Firewall Real-Time Probe
        </h2>
        <form onSubmit={handleProbe} className="flex flex-col sm:flex-row items-center gap-3">
          <input
            type="text"
            placeholder="Enter IPv4 or IPv6 (e.g. 198.51.100.77)..."
            value={probeIP}
            onChange={(e) => setProbeIP(e.target.value)}
            className="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:outline-none focus:border-sky-500 w-full"
          />
          <button
            type="submit"
            disabled={probeLoading}
            className="w-full sm:w-auto px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-semibold transition"
          >
            {probeLoading ? 'Checking...' : 'Probe Firewall Cache'}
          </button>
        </form>

        {probeResult && (
          <div className="mt-3 p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono">
            {probeResult.error ? (
              <span className="text-rose-400">{probeResult.error}</span>
            ) : probeResult.is_blocked ? (
              <div className="text-rose-400 flex items-center space-x-2">
                <Ban className="h-4 w-4" />
                <span>QUARANTINED: Traffic from {probeResult.ip_address} is dropped with HTTP 403.</span>
              </div>
            ) : (
              <div className="text-emerald-400 flex items-center space-x-2">
                <CheckCircle className="h-4 w-4" />
                <span>CLEAN: Traffic from {probeResult.ip_address} is permitted through the perimeter.</span>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Filter and Search */}
      <div className="flex items-center space-x-3">
        <div className="relative flex-1">
          <Search className="h-4 w-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            type="text"
            placeholder="Filter firewall rules by IP address, reason, or quarantine actor..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-9 pr-4 py-2 text-xs text-slate-200 focus:outline-none focus:border-sky-500"
          />
        </div>
      </div>

      {/* Blocked IP Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 border-b border-slate-800 text-slate-400 uppercase font-mono tracking-wider">
              <tr>
                <th className="py-3 px-4">Threat IP Address</th>
                <th className="py-3 px-4">State</th>
                <th className="py-3 px-4">Quarantine Reason</th>
                <th className="py-3 px-4">Enforcer</th>
                <th className="py-3 px-4">Quarantined At</th>
                <th className="py-3 px-4">Expires At</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {loading ? (
                <tr>
                  <td colSpan="7" className="py-8 text-center text-slate-500 font-mono">
                    Loading IPS active defense table...
                  </td>
                </tr>
              ) : filteredIPs.length === 0 ? (
                <tr>
                  <td colSpan="7" className="py-8 text-center text-slate-500 font-mono">
                    No active threat quarantines in firewall table.
                  </td>
                </tr>
              ) : (
                filteredIPs.map((record) => (
                  <tr key={record.id} className="hover:bg-slate-800/40 transition">
                    <td className="py-3 px-4 font-mono font-semibold text-rose-300">
                      {record.ip_address}
                    </td>
                    <td className="py-3 px-4">
                      {record.is_active ? (
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-rose-950 text-rose-400 border border-rose-800">
                          Active Block
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase bg-slate-800 text-slate-400 border border-slate-700">
                          Released / Expired
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-slate-300 max-w-xs truncate" title={record.reason}>
                      {record.reason}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-400">
                      {record.quarantined_by}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-400">
                      {new Date(record.created_at).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-400">
                      {record.expires_at ? new Date(record.expires_at).toLocaleString() : 'Permanent'}
                    </td>
                    <td className="py-3 px-4 text-right">
                      {record.is_active ? (
                        <button
                          onClick={() => handleUnblock(record.ip_address)}
                          className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 hover:text-white rounded text-[11px] font-semibold transition"
                        >
                          Unblock IP
                        </button>
                      ) : (
                        <span className="text-slate-600 font-mono text-[11px]">Unblocked</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Manual Quarantine Modal */}
      {showAddModal && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl max-w-md w-full p-6 space-y-4 shadow-xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h2 className="text-sm font-bold text-slate-100 flex items-center space-x-2">
                <Ban className="h-4 w-4 text-rose-500" />
                <span>Quarantine Threat IP</span>
              </h2>
              <button
                onClick={() => { setActionMessage(null); setShowAddModal(false); }}
                className="text-slate-400 hover:text-slate-200 text-sm"
              >
                ✕
              </button>
            </div>

            <form onSubmit={handleManualBlock} className="space-y-4 text-xs">
              <div>
                <label className="block text-slate-400 mb-1 font-semibold">IP Address to Block</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. 198.51.100.55"
                  value={newIP}
                  onChange={(e) => setNewIP(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-rose-500"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1 font-semibold">Quarantine Reason</label>
                <textarea
                  required
                  rows="3"
                  placeholder="e.g. Detected repeated SQL injection and directory traversal probing."
                  value={newReason}
                  onChange={(e) => setNewReason(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-rose-500"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1 font-semibold">Ban Duration (Hours)</label>
                <select
                  value={newHours}
                  onChange={(e) => setNewHours(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-rose-500"
                >
                  <option value="1">1 Hour</option>
                  <option value="2">2 Hours (Default)</option>
                  <option value="6">6 Hours</option>
                  <option value="24">24 Hours</option>
                </select>
              </div>

              {actionMessage?.type === 'error' && <p role="alert" className="text-rose-300">{actionMessage.text}</p>}

              <div className="flex justify-end space-x-3 pt-2">
                <button
                  type="button"
                  onClick={() => { setActionMessage(null); setShowAddModal(false); }}
                  className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="px-4 py-1.5 bg-rose-600 hover:bg-rose-500 text-white font-semibold rounded-lg shadow-sm"
                >
                  {submitting ? 'Applying Quarantine...' : 'Enforce Quarantine'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}


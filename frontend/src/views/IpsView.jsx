import { useEffect, useState } from 'react';
import api from '../services/api';
import { Ban, CheckCircle, X } from 'lucide-react';
import { Badge, PageHead } from '../components/ui';

export default function IpsView() {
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
      setActionMessage({ type: 'success', text: `${newIP.trim()} is blocked.` });
      setNewIP('');
      setNewReason('');
      setShowAddModal(false);
      await fetchBlockedIPs();
    } catch (err) {
      setActionMessage({ type: 'error', text: err.response?.data?.detail || 'The address could not be blocked' });
    } finally {
      setSubmitting(false);
    }
  };

  const handleUnblock = async (ipAddress) => {
    setActionMessage(null);
    try {
      await api.delete(`/ips/unblock/${ipAddress}`);
      setActionMessage({ type: 'success', text: `${ipAddress} is not blocked any more.` });
      await fetchBlockedIPs();
    } catch (err) {
      setActionMessage({ type: 'error', text: err.response?.data?.detail || 'The address could not be unblocked' });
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
      setProbeResult({ error: err.response?.data?.detail || 'The address could not be checked' });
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
      <PageHead title="Blocked addresses" text="BankShield refuses every request from these addresses. Blocks are set by an analyst, or automatically when the risk of an address reaches 140 with at least 2 alert events.">
        {!showAddModal && <button type="button" onClick={() => { setActionMessage(null); setShowAddModal(true); }} className="btn btn-primary"><Ban className="h-4 w-4" aria-hidden="true" />Block an address</button>}
      </PageHead>

      {actionMessage && !showAddModal && (
        <div role="status" className={`notice flex items-center justify-between gap-4 ${actionMessage.type === 'success' ? 'notice-ok' : 'notice-danger'}`}>
          <span>{actionMessage.text}</span>
          <button type="button" onClick={() => setActionMessage(null)} aria-label="Close this message"><X className="h-4 w-4" aria-hidden="true" /></button>
        </div>
      )}

      {showAddModal && (
        <form onSubmit={handleManualBlock} className="card p-5 space-y-4">
          <h2 className="title">Block an address</h2>
          <div className="grid grid-cols-1 sm:grid-cols-[1fr_2fr_9rem] gap-4">
            <div>
              <label htmlFor="block-ip" className="block font-medium mb-1.5">Address</label>
              <input id="block-ip" type="text" required autoFocus placeholder="198.51.100.55" value={newIP} onChange={(e) => setNewIP(e.target.value)} className="field" />
            </div>
            <div>
              <label htmlFor="block-reason" className="block font-medium mb-1.5">Reason</label>
              <input id="block-reason" type="text" required placeholder="Repeated SQL injection attempts" value={newReason} onChange={(e) => setNewReason(e.target.value)} className="field" />
            </div>
            <div>
              <label htmlFor="block-hours" className="block font-medium mb-1.5">For</label>
              <select id="block-hours" value={newHours} onChange={(e) => setNewHours(e.target.value)} className="field">
                <option value="1">1 hour</option>
                <option value="2">2 hours</option>
                <option value="6">6 hours</option>
                <option value="24">24 hours</option>
              </select>
            </div>
          </div>
          {actionMessage?.type === 'error' && <p role="alert" className="text-danger">{actionMessage.text}</p>}
          <div className="flex gap-2">
            <button type="submit" disabled={submitting} className="btn btn-primary">{submitting ? 'Blocking...' : 'Block'}</button>
            <button type="button" onClick={() => { setActionMessage(null); setShowAddModal(false); }} className="btn">Cancel</button>
          </div>
        </form>
      )}

      <section>
        <div className="flex flex-wrap items-end justify-between gap-3 mb-3">
          <p className="text-soft"><span className="font-semibold text-ink">{activeCount} blocked now.</span> In this list: {soarCount} set automatically, {manualCount} by a person.</p>
          <input type="search" aria-label="Search the list" placeholder="Search address, reason or person" value={searchTerm} onChange={(e) => setSearchTerm(e.target.value)} className="field sm:w-72" />
        </div>
        <div className="card overflow-x-auto">
          <table className="data">
            <thead><tr>{['Address', 'State', 'Reason', 'Blocked by', 'From and until', ''].map((h) => <th key={h}>{h}</th>)}</tr></thead>
            <tbody>
              {filteredIPs.map((record) => (
                <tr key={record.id}>
                  <td className="font-mono text-[0.8125rem] font-medium text-ink!">{record.ip_address}</td>
                  <td>{record.is_active ? <Badge tone="danger">Blocked</Badge> : <Badge>Ended</Badge>}</td>
                  <td className="max-w-xs truncate" title={record.reason}>{record.reason}</td>
                  <td className="whitespace-nowrap">{record.quarantined_by}</td>
                  <td className="whitespace-nowrap">
                    <div>{new Date(record.created_at).toLocaleString()}</div>
                    <div>{record.expires_at ? new Date(record.expires_at).toLocaleString() : 'No end'}</div>
                  </td>
                  <td className="text-right">{record.is_active && <button type="button" onClick={() => handleUnblock(record.ip_address)} className="btn">Unblock</button>}</td>
                </tr>
              ))}
              {!filteredIPs.length && <tr><td colSpan="6">{loading ? 'Loading...' : blockedIPs.length ? 'Nothing in the list matches your search.' : 'No address was blocked so far.'}</td></tr>}
            </tbody>
          </table>
        </div>
      </section>

      <section>
        <h2 className="title mb-3">Is an address blocked?</h2>
        <form onSubmit={handleProbe} className="flex flex-col sm:flex-row gap-2 max-w-xl">
          <input type="text" aria-label="Address to check" placeholder="IPv4 or IPv6, for example 198.51.100.77" value={probeIP} onChange={(e) => setProbeIP(e.target.value)} className="field flex-1" />
          <button type="submit" disabled={probeLoading} className="btn">{probeLoading ? 'Checking...' : 'Check'}</button>
        </form>
        {probeResult && (
          <p role="status" className={`mt-3 flex items-center gap-2 ${probeResult.error || probeResult.is_blocked ? 'text-danger' : 'text-ok'}`}>
            {!probeResult.error && (probeResult.is_blocked ? <Ban className="h-4 w-4 shrink-0" aria-hidden="true" /> : <CheckCircle className="h-4 w-4 shrink-0" aria-hidden="true" />)}
            {probeResult.error || (probeResult.is_blocked ? `Yes. Requests from ${probeResult.ip_address} are refused (HTTP 403).` : `No. Requests from ${probeResult.ip_address} are allowed.`)}
          </p>
        )}
        <p className="mt-3 text-muted">The check of each request takes about 0.7 ms (measured in the lab, list in memory).</p>
      </section>
    </div>
  );
}

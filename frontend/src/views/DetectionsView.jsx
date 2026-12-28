import React, { useEffect, useState } from 'react';
import api from '../services/api';
import { ShieldAlert } from 'lucide-react';
import TacticTag from '../components/TacticTag';

export default function DetectionsView() {
  const [detections, setDetections] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchDetections = async () => {
    try {
      const res = await api.get('/detections?limit=100');
      setDetections(res.data);
    } catch (err) {
      console.error('Error fetching detections', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDetections();
    const interval = setInterval(fetchDetections, 5000);
    return () => clearInterval(interval);
  }, []);

  const handleResolve = async (id) => {
    setError('');
    try {
      await api.patch(`/detections/${id}/resolve`);
      fetchDetections();
    } catch (err) {
      setError(err.response?.data?.detail || 'The alert could not be acknowledged');
    }
  };

  const getSeverityBadge = (sev) => {
    const s = sev?.toLowerCase();
    if (s === 'critical') return 'bg-rose-950 text-rose-300 border-rose-800';
    if (s === 'high') return 'bg-amber-950 text-amber-300 border-amber-800';
    if (s === 'medium') return 'bg-yellow-950 text-yellow-300 border-yellow-800';
    return 'bg-sky-950 text-sky-300 border-sky-800';
  };

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-xl font-bold text-slate-100">Triggered Detection Alerts</h2>
        <p className="text-xs text-slate-400 mt-0.5">Alerts evaluated by deterministic heuristic engines with confidence scoring</p>
      </div>

      {error && <div role="alert" className="p-3 bg-rose-950/80 border border-rose-800 text-rose-300 text-xs rounded-lg">{error}</div>}

      <div className="grid grid-cols-1 gap-3">
        {detections.length > 0 ? (
          detections.map((det) => (
            <div
              key={det.id}
              className={`p-4 rounded-xl border transition ${
                det.is_resolved
                  ? 'bg-slate-900/60 border-slate-800/60 opacity-60'
                  : 'bg-slate-900 border-slate-800 hover:border-slate-700 shadow-sm'
              }`}
            >
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
                <div className="flex items-center space-x-3">
                  <div className={`p-2 rounded-lg border ${getSeverityBadge(det.severity)}`}>
                    <ShieldAlert className="h-5 w-5" />
                  </div>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-bold text-sm text-slate-100">{det.rule_name}</span>
                      <span className={`px-2 py-0.5 rounded border text-[10px] font-bold uppercase tracking-wider ${getSeverityBadge(det.severity)}`}>
                        {det.severity}
                      </span>
                      <TacticTag tactic={det.tactic} technique={det.technique} />
                      {det.is_resolved && (
                        <span className="px-2 py-0.5 rounded border border-emerald-800 bg-emerald-950 text-emerald-300 text-[10px] font-semibold">
                          RESOLVED
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-300 mt-1">{det.description}</p>
                  </div>
                </div>

                <div className="flex items-center space-x-4 self-end md:self-center">
                  <div className="text-right">
                    <div className="text-[10px] uppercase tracking-wider text-slate-400 font-semibold">Confidence</div>
                    <div className="text-sm font-mono font-bold text-sky-400">{Math.round(det.confidence_score * 100)}%</div>
                  </div>

                  {!det.is_resolved && (
                    <button
                      onClick={() => handleResolve(det.id)}
                      className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-medium transition"
                    >
                      Acknowledge
                    </button>
                  )}
                </div>
              </div>
            </div>
          ))
        ) : (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-10 text-center text-slate-500 text-xs">
            No active detection alerts currently flagged.
          </div>
        )}
      </div>
    </div>
  );
}

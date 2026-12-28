import { useEffect, useState } from 'react';
import api from '../services/api';
import TacticTag from '../components/TacticTag';
import { Badge, PageHead } from '../components/ui';
import { ruleName } from '../lib/chain';
import { severityTone, word } from '../lib/display';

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


  return (
    <div className="space-y-6">
      <PageHead title="Alerts" text="Each alert is one match of a detection rule. The newest 100." />

      {error && <p role="alert" className="notice notice-danger">{error}</p>}

      <ul className="card divide-y divide-line">
        {detections.map((det) => (
          <li key={det.id} className="flex flex-col sm:flex-row sm:items-center justify-between gap-x-6 gap-y-3 px-4 py-3.5">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`font-medium ${det.is_resolved ? 'text-muted' : 'text-ink'}`} title={det.rule_name}>{ruleName(det.rule_name)}</span>
                <Badge tone={severityTone(det.severity)}>{word(det.severity)}</Badge>
                <TacticTag tactic={det.tactic} technique={det.technique} />
              </div>
              <p className="mt-1 text-muted break-words">{det.description}</p>
            </div>
            <div className="flex shrink-0 items-center gap-4">
              <span className="text-muted tabular-nums" title="How sure the rule is">{Math.round(det.confidence_score * 100)}% sure</span>
              {det.is_resolved
                ? <span className="w-32 text-center text-muted">Acknowledged</span>
                : <button type="button" onClick={() => handleResolve(det.id)} className="btn w-32">Acknowledge</button>}
            </div>
          </li>
        ))}
        {!detections.length && <li className="px-4 py-6 text-muted">{loading ? 'Loading...' : 'No alerts yet. They appear here by themselves.'}</li>}
      </ul>
    </div>
  );
}

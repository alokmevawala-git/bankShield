import { useEffect, useState } from 'react';
import api from '../services/api';
import Markdown from '../components/Markdown';
import { PageHead } from '../components/ui';

export default function LabResultsView() {
  const [reports, setReports] = useState(null);
  const [selected, setSelected] = useState(null);
  const [report, setReport] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    api.get('/lab-results').then(({ data }) => {
      setReports(data);
      setSelected(data[0]?.id ?? null);
    }).catch(() => setError('The lab results could not be loaded.'));
  }, []);

  useEffect(() => {
    if (!selected) return undefined;
    let current = true; // a slow answer must not replace a newer choice
    api.get(`/lab-results/${selected}`).then(({ data }) => { if (current) { setReport(data); setError(''); } })
      .catch(() => { if (current) setError('This report could not be loaded.'); });
    return () => { current = false; };
  }, [selected]);

  return (
    <div className="space-y-6">
      <PageHead title="Lab results" text="Saved results of the simulated lab, not of this running system. The author wrote both the attacks and the rules." />
      {error && <p role="alert" className="notice notice-danger">{error}</p>}
      {reports?.length === 0 && <p className="text-muted">No lab results on this server. They are in the folder lab/results of the project.</p>}
      {reports?.length > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-4 xl:col-span-3 card overflow-hidden divide-y divide-line lg:sticky lg:top-8">
            {reports.map((r) => (
              <button key={r.id} type="button" onClick={() => setSelected(r.id)} aria-pressed={selected === r.id}
                className={`block w-full text-left px-4 py-3 transition-colors focus-visible:-outline-offset-2 ${selected === r.id ? 'bg-brand-tint' : 'hover:bg-well'}`}>
                <span className="block font-medium text-ink">{r.title}</span>
                <span className="block text-muted">{r.question}</span>
              </button>
            ))}
          </div>
          <div className="lg:col-span-8 xl:col-span-9 min-w-0 card p-5 sm:p-6 space-y-6">
            {/* As an image, a chart cannot run scripts */}
            {report?.charts.map((svg, i) => <img key={i} src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`} alt={`Chart ${i + 1} of the report ${report.title}. Its numbers are in the tables.`} className="max-w-full" />)}
            {report ? <Markdown source={report.markdown} /> : <p className="text-muted">Loading...</p>}
          </div>
        </div>
      )}
    </div>
  );
}

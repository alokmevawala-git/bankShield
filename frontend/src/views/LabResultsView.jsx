import { useEffect, useState } from 'react';
import api from '../services/api';
import Markdown from '../components/Markdown';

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
    <div className="space-y-4">
      <div>
        <h2 className="text-xl font-bold text-slate-100">Lab Results</h2>
        <p className="text-xs text-slate-400 mt-0.5">Saved results of the simulated lab, not of this running system. The author wrote both the attacks and the rules.</p>
      </div>
      {error && <div className="p-3 bg-rose-950/80 border border-rose-800 text-rose-300 text-xs rounded-lg">{error}</div>}
      {reports?.length === 0 && <div className="bg-slate-900 border border-slate-800 rounded-xl p-10 text-center text-slate-400 text-xs">No lab results on this server. They are in the folder lab/results of the project.</div>}
      {reports?.length > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-3 space-y-2">
            {reports.map((r) => (
              <button key={r.id} type="button" onClick={() => setSelected(r.id)} aria-pressed={selected === r.id}
                className={`w-full text-left p-3 rounded-lg border transition ${selected === r.id ? 'bg-sky-950/40 border-sky-700' : 'bg-slate-900 border-slate-800 hover:border-slate-600'}`}>
                <div className="text-xs font-semibold text-slate-100">{r.title}</div>
                <div className="text-[11px] text-slate-400 mt-0.5">{r.question}</div>
              </button>
            ))}
          </div>
          <div className="lg:col-span-9 min-w-0 bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5">
            {/* As an image, a chart cannot run scripts */}
            {report?.charts.map((svg, i) => <img key={i} src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`} alt={`Chart ${i + 1} of the report ${report.title}. Its numbers are in the tables.`} className="max-w-full bg-white rounded-lg" />)}
            {report ? <Markdown source={report.markdown} /> : <div className="text-xs text-slate-400">Loading...</div>}
          </div>
        </div>
      )}
    </div>
  );
}

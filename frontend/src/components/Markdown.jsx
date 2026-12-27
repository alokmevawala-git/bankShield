import { useMemo } from 'react';
import { parseInline, parseMarkdown } from '../lib/markdown';

function Inline({ text }) {
  return parseInline(text).map((p, i) => {
    if (p.type === 'strong') return <strong key={i} className="text-slate-100">{p.text}</strong>;
    if (p.type === 'em') return <em key={i}>{p.text}</em>;
    if (p.type === 'code') return <code key={i} className="px-1 rounded bg-slate-800 font-mono text-[11px] break-words">{p.text}</code>;
    return p.text;
  });
}

const HEADING = { 1: 'text-lg font-bold text-slate-100', 2: 'text-sm font-bold text-slate-100 pt-3', 3: 'text-xs font-bold text-slate-200 pt-2', 4: 'text-xs font-bold text-slate-300 pt-1' };

export default function Markdown({ source }) {
  const blocks = useMemo(() => parseMarkdown(source), [source]);
  return (
    <div className="space-y-3 text-xs leading-relaxed text-slate-300">
      {blocks.map((b, i) => {
        if (b.type === 'heading') {
          const Tag = `h${Math.min(b.level + 2, 6)}`;
          return <Tag key={i} className={HEADING[b.level]}><Inline text={b.text} /></Tag>;
        }
        if (b.type === 'list') return <ul key={i} className="list-disc pl-5 space-y-1">{b.items.map((t, j) => <li key={j}><Inline text={t} /></li>)}</ul>;
        if (b.type === 'text') return <p key={i}><Inline text={b.text} /></p>;
        return (
          <div key={i} className="overflow-x-auto border border-slate-800 rounded-lg">
            <table className="min-w-full text-left">
              <thead className="bg-slate-950 text-slate-400"><tr>{b.head.map((c, j) => <th key={j} className={`px-3 py-2 font-semibold align-bottom ${b.right[j] ? 'text-right' : ''}`}><Inline text={c} /></th>)}</tr></thead>
              <tbody className="divide-y divide-slate-800">
                {b.rows.map((r, j) => <tr key={j}>{r.map((c, k) => <td key={k} className={`px-3 py-1.5 align-top tabular-nums ${b.right[k] ? 'text-right' : ''}`}><Inline text={c} /></td>)}</tr>)}
              </tbody>
            </table>
          </div>
        );
      })}
    </div>
  );
}

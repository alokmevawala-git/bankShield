import { useMemo } from 'react';
import { parseInline, parseMarkdown } from '../lib/markdown';

function Inline({ text }) {
  return parseInline(text).map((p, i) => {
    if (p.type === 'strong') return <strong key={i} className="text-ink">{p.text}</strong>;
    if (p.type === 'em') return <em key={i}>{p.text}</em>;
    if (p.type === 'code') return <code key={i} className="px-1 rounded bg-well font-mono text-[0.8125rem] break-words">{p.text}</code>;
    return p.text;
  });
}

const HEADING = { 1: 'text-xl font-semibold text-ink', 2: 'text-base font-semibold text-ink pt-4', 3: 'font-semibold text-ink pt-2', 4: 'font-semibold text-soft pt-1' };

export default function Markdown({ source }) {
  const blocks = useMemo(() => parseMarkdown(source), [source]);
  return (
    <div className="space-y-3 leading-relaxed text-soft">
      {blocks.map((b, i) => {
        if (b.type === 'heading') {
          const Tag = `h${Math.min(b.level + 2, 6)}`;
          return <Tag key={i} className={HEADING[b.level]}><Inline text={b.text} /></Tag>;
        }
        if (b.type === 'list') return <ul key={i} className="list-disc pl-5 space-y-1 max-w-[75ch]">{b.items.map((t, j) => <li key={j}><Inline text={t} /></li>)}</ul>;
        if (b.type === 'text') return <p key={i} className="max-w-[75ch]"><Inline text={b.text} /></p>;
        return (
          <div key={i} className="overflow-x-auto border border-line rounded-lg">
            <table className="min-w-full text-left">
              <thead className="bg-well text-muted"><tr>{b.head.map((c, j) => <th key={j} className={`px-3 py-2 font-medium align-bottom ${b.right[j] ? 'text-right' : ''}`}><Inline text={c} /></th>)}</tr></thead>
              <tbody className="divide-y divide-line">
                {b.rows.map((r, j) => <tr key={j}>{r.map((c, k) => <td key={k} className={`px-3 py-1.5 align-top tabular-nums ${b.right[k] ? 'text-right' : ''}`}><Inline text={c} /></td>)}</tr>)}
              </tbody>
            </table>
          </div>
        );
      })}
    </div>
  );
}

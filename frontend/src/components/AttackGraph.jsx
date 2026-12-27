import { useMemo, useState } from 'react';
import { buildGraph, distinct, duration, reasonText, ruleName, tacticName } from '../lib/chain';

const NODE = { width: 168, height: 58 };
const COLUMN = 224;
const ROW = 84;
const TOP = 34;
const EDGE = '#64748b';
const PATH = '#338ced';

function curve(a, b) {
  const middle = (n) => n.y + NODE.height / 2;
  if (a.x === b.x) {
    // Same tactic: neighbours are joined directly, others by an arc on the right.
    const [upper, lower] = a.y < b.y ? [a, b] : [b, a];
    if (lower.y - upper.y === ROW) {
      const x = a.x + NODE.width / 2;
      return a.y < b.y ? `M${x},${a.y + NODE.height} L${x},${b.y - 5}` : `M${x},${a.y} L${x},${b.y + NODE.height + 5}`;
    }
    const right = a.x + NODE.width;
    return `M${right},${middle(a)} C${right + 40},${middle(a)} ${right + 40},${middle(b)} ${right + 5},${middle(b)}`;
  }
  const forward = a.x < b.x;
  const x1 = forward ? a.x + NODE.width : a.x;
  const x2 = forward ? b.x - 5 : b.x + NODE.width + 5;
  const bend = forward ? 32 : -32;
  // A line over several columns leaves through the gap above the boxes, not through them.
  if (Math.abs(a.x - b.x) > COLUMN) {
    const y = Math.min(a.y, b.y) - 12;
    return `M${x1},${middle(a)} C${x1 + bend},${middle(a)} ${x1 + bend / 2},${y} ${x1 + bend * 1.6},${y} L${x2 - bend * 1.6},${y} C${x2 - bend / 2},${y} ${x2 - bend},${middle(b)} ${x2},${middle(b)}`;
  }
  return `M${x1},${middle(a)} C${x1 + bend},${middle(a)} ${x2 - bend},${middle(b)} ${x2},${middle(b)}`;
}

export default function AttackGraph({ chain }) {
  const [selected, setSelected] = useState(null);
  const graph = useMemo(() => {
    const { columns, edges } = buildGraph(chain);
    const at = new Map();
    columns.forEach((c, i) => c.nodes.forEach((n, j) => at.set(n.key, { ...n, x: i * COLUMN + 2, y: TOP + j * ROW })));
    return { columns, at, edges, width: columns.length * COLUMN - (COLUMN - NODE.width) + 44, height: TOP + Math.max(1, ...columns.map((c) => c.nodes.length)) * ROW - 20 };
  }, [chain]);
  const node = graph.at.get(selected);
  const touches = (e) => !node || e.from.key === node.key || e.to.key === node.key;
  const listed = graph.edges.filter(touches);

  return (
    <div className="space-y-3">
      <div className="overflow-x-auto pb-1">
        <svg width={graph.width} height={graph.height} role="group" aria-label="Attack graph: steps of this incident from left to right">
          <defs>
            {[['edge', EDGE], ['path', PATH]].map(([id, color]) => (
              <marker key={id} id={`arrow-${id}`} viewBox="0 0 8 8" refX="6" refY="4" markerWidth="7" markerHeight="7" markerUnits="userSpaceOnUse" orient="auto">
                <path d="M0,0 L8,4 L0,8 z" fill={color} />
              </marker>
            ))}
          </defs>
          {graph.columns.map((c, i) => (
            <text key={c.tactic ?? 'none'} x={i * COLUMN + 2} y={14} className="fill-slate-400 text-[11px] font-semibold capitalize">{i + 1}. {tacticName(c.tactic)}</text>
          ))}
          {[...graph.edges].sort((a, b) => a.onPath - b.onPath).map((e) => (
            <path key={e.key} d={curve(graph.at.get(e.from.key), graph.at.get(e.to.key))} fill="none" stroke={e.onPath ? PATH : EDGE} strokeWidth={e.onPath ? 2.5 : 1.5}
              strokeDasharray={e.strong ? undefined : '4 4'} opacity={touches(e) ? 1 : 0.2} markerEnd={`url(#arrow-${e.onPath ? 'path' : 'edge'})`}>
              <title>{`${ruleName(e.from.rule)} to ${ruleName(e.to.rule)}: ${reasonText(e.kinds)}`}</title>
            </path>
          ))}
          {[...graph.at.values()].map((n) => (
            <foreignObject key={n.key} x={n.x} y={n.y} width={NODE.width} height={NODE.height}>
              <button type="button" onClick={() => setSelected(selected === n.key ? null : n.key)} aria-pressed={selected === n.key}
                className={`w-full h-full text-left px-2.5 py-1.5 rounded-lg border bg-slate-950 transition ${selected === n.key ? 'border-sky-400' : 'border-slate-700 hover:border-slate-500'}`}>
                <div className="text-[11px] leading-tight font-semibold text-slate-100 line-clamp-2">{ruleName(n.rule)}</div>
                <div className="text-[10px] text-slate-400">{n.alerts.length} {n.alerts.length === 1 ? 'alert' : 'alerts'}</div>
              </button>
            </foreignObject>
          ))}
        </svg>
      </div>

      <div className="flex flex-wrap gap-x-5 gap-y-1 text-[11px] text-slate-400">
        <span className="flex items-center gap-1.5"><svg width="22" height="4"><path d="M0,2 H22" stroke={PATH} strokeWidth="2.5" /></svg>Main path</span>
        <span className="flex items-center gap-1.5"><svg width="22" height="4"><path d="M0,2 H22" stroke={EDGE} strokeWidth="1.5" /></svg>Joined</span>
        <span className="flex items-center gap-1.5"><svg width="22" height="4"><path d="M0,2 H22" stroke={EDGE} strokeWidth="1.5" strokeDasharray="4 4" /></svg>Weak hint only</span>
        <span>Select a box for its alerts.</span>
      </div>

      {node && (
        <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs space-y-1.5">
          <div className="font-semibold text-slate-100">{ruleName(node.rule)}</div>
          <div className="text-slate-400">
            {new Date(node.first).toLocaleString()}{node.last > node.first && `, for ${duration(node.last - node.first)}`}
          </div>
          <div className="text-slate-300 break-words">Addresses: <span className="font-mono">{distinct(node.alerts, 'source_ip').slice(0, 12).join(', ') || 'none'}</span></div>
          <div className="text-slate-300 break-words">Users: <span className="font-mono">{distinct(node.alerts, 'username').slice(0, 12).join(', ') || 'none'}</span></div>
          <div className="text-slate-300 break-words">Latest alert: {node.alerts.at(-1).description}</div>
        </div>
      )}

      {listed.length > 0 && (
        <details className="text-xs" open={Boolean(node)}>
          <summary className="cursor-pointer text-slate-300 font-semibold">Why these alerts belong together ({listed.length})</summary>
          <ul className="mt-2 space-y-1 text-slate-400">
            {listed.map((e) => (
              <li key={e.key}><span className="text-slate-200">{ruleName(e.from.rule)}</span> to <span className="text-slate-200">{ruleName(e.to.rule)}</span>: {reasonText(e.kinds)}{!e.strong && ' (weak hint)'}</li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

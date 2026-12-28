import { useMemo, useState } from 'react';
import { buildGraph, distinct, duration, reasonText, ruleName, tacticName } from '../lib/chain';

const NODE = { width: 176, height: 64 };
const COLUMN = 232;
const ROW = 90;
const TOP = 34;
const EDGE = '#8593ab';
const PATH = '#1b4f9c';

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
            <text key={c.tactic ?? 'none'} x={i * COLUMN + 2} y={14} className="fill-muted text-[13px] font-medium capitalize">{i + 1}. {tacticName(c.tactic)}</text>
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
                className={`w-full h-full text-left px-2.5 py-1.5 rounded-lg border transition-colors focus-visible:-outline-offset-2 ${selected === n.key ? 'border-brand bg-brand-tint' : 'border-[#c0cadb] bg-panel hover:bg-well'}`}>
                <div className="text-[13px] leading-tight font-medium text-ink line-clamp-2">{ruleName(n.rule)}</div>
                <div className="text-xs text-muted">{n.alerts.length} {n.alerts.length === 1 ? 'alert' : 'alerts'}</div>
              </button>
            </foreignObject>
          ))}
        </svg>
      </div>

      <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-muted">
        <span className="flex items-center gap-1.5"><svg width="22" height="4"><path d="M0,2 H22" stroke={PATH} strokeWidth="2.5" /></svg>Main path</span>
        <span className="flex items-center gap-1.5"><svg width="22" height="4"><path d="M0,2 H22" stroke={EDGE} strokeWidth="1.5" /></svg>Joined</span>
        <span className="flex items-center gap-1.5"><svg width="22" height="4"><path d="M0,2 H22" stroke={EDGE} strokeWidth="1.5" strokeDasharray="4 4" /></svg>Weak hint only</span>
        <span>Select a box for its alerts.</span>
      </div>

      {node && (
        <div className="p-4 bg-well rounded-lg space-y-1 text-soft">
          <div className="font-medium text-ink">{ruleName(node.rule)}</div>
          <div className="text-muted">
            {new Date(node.first).toLocaleString()}{node.last > node.first && `, for ${duration(node.last - node.first)}`}
          </div>
          <div className="break-words">Addresses: <span>{distinct(node.alerts, 'source_ip').slice(0, 12).join(', ') || 'none'}</span></div>
          <div className="break-words">Users: <span>{distinct(node.alerts, 'username').slice(0, 12).join(', ') || 'none'}</span></div>
          <div className="break-words">Latest alert: {node.alerts.at(-1).description}</div>
        </div>
      )}

      {listed.length > 0 && (
        <details open={Boolean(node)}>
          <summary className="w-fit font-medium text-soft hover:text-ink">Why these alerts belong together ({listed.length})</summary>
          <ul className="mt-2 space-y-1 text-muted">
            {listed.map((e) => (
              <li key={e.key}><span className="text-ink">{ruleName(e.from.rule)}</span> to <span className="text-ink">{ruleName(e.to.rule)}</span>: {reasonText(e.kinds)}{!e.strong && ' (weak hint)'}</li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

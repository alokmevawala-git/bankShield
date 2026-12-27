import { useEffect, useRef, useState } from 'react';
import { ticks } from '../lib/scale';

const HEIGHT = 132;
const LEFT = 44;
const RIGHT = 10;
const TOP = 8;
const BOTTOM = 20;
const GRID = '#1e293b';
const AXIS = '#475569';
const SURFACE = '#0f172a';

const clock = (iso, step) => new Date(iso).toLocaleString([], step >= 10800 ? { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' } : { hour: '2-digit', minute: '2-digit' });

// Values over time. kind: 'area' for one series, 'stack' for columns. A value of null leaves a gap.
export default function TimeChart({ title, series, keys, step, kind = 'area', max, format = (v) => v.toLocaleString() }) {
  const box = useRef(null);
  const [width, setWidth] = useState(480);
  const [hover, setHover] = useState(null);
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) => setWidth(Math.max(240, entry.contentRect.width)));
    observer.observe(box.current);
    return () => observer.disconnect();
  }, []);

  const total = (p) => keys.reduce((sum, k) => sum + (p[k.key] ?? 0), 0);
  const marks = max ? [0, max / 2, max] : ticks(Math.max(...series.map(total)), 3);
  const slot = (width - LEFT - RIGHT) / series.length;
  const x = (i) => LEFT + (i + 0.5) * slot;
  const y = (v) => HEIGHT - BOTTOM - (v / marks.at(-1)) * (HEIGHT - TOP - BOTTOM);
  const labels = [0, Math.floor(series.length / 2), series.length - 1];
  const shown = hover === null ? null : series[hover];

  const area = () => {
    const { key, color } = keys[0];
    const runs = [];
    series.forEach((p, i) => {
      if (p[key] === null) return;
      if (i === 0 || series[i - 1][key] === null) runs.push([]);
      runs.at(-1).push(i);
    });
    return runs.map((run) => {
      const line = run.map((i) => `${x(i)},${y(series[i][key])}`).join(' L');
      return (
        <g key={run[0]}>
          <path d={`M${x(run[0])},${y(0)} L${line} L${x(run.at(-1))},${y(0)} Z`} fill={color} opacity="0.1" />
          <path d={`M${line}`} fill="none" stroke={color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
          {run.length === 1 && <circle cx={x(run[0])} cy={y(series[run[0]][key])} r="4" fill={color} />}
        </g>
      );
    });
  };

  const stack = () => series.map((p, i) => {
    const w = Math.min(24, Math.max(2, slot - 2));
    let base = 0;
    return keys.filter((k) => p[k.key] > 0).map((k) => {
      const top = y(base + p[k.key]);
      const height = y(base) - top - (base > 0 ? 2 : 0); // a gap of 2 between the parts
      base += p[k.key];
      return <rect key={`${i}${k.key}`} x={x(i) - w / 2} y={top} width={w} height={Math.max(1, height)} rx={Math.min(2, w / 2)} fill={k.color} />;
    });
  });

  return (
    <figure className="m-0">
      <figcaption className="flex flex-wrap items-center justify-between gap-x-4 text-xs font-semibold text-slate-200 mb-1">
        <span>{title}</span>
        {keys.length > 1 && (
          <span className="flex gap-3 font-normal text-[11px] text-slate-400">
            {keys.map((k) => <span key={k.key} className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: k.color }} />{k.label}</span>)}
          </span>
        )}
      </figcaption>
      <div ref={box} className="relative" onPointerLeave={() => setHover(null)}
        onPointerMove={(e) => setHover(Math.min(series.length - 1, Math.max(0, Math.floor((e.clientX - box.current.getBoundingClientRect().left - LEFT) / slot))))}>
        <svg width={width} height={HEIGHT} role="img" aria-label={`${title}. The numbers are in the table below the charts.`} className="block">
          {marks.map((m) => (
            <g key={m}>
              <line x1={LEFT} x2={width - RIGHT} y1={y(m)} y2={y(m)} stroke={m === 0 ? AXIS : GRID} />
              <text x={LEFT - 6} y={y(m) + 3.5} textAnchor="end" className="fill-slate-400 text-[10px] tabular-nums">{format(m)}</text>
            </g>
          ))}
          {labels.map((i, n) => <text key={i} x={x(i)} y={HEIGHT - 5} textAnchor={['start', 'middle', 'end'][n]} className="fill-slate-400 text-[10px]">{clock(series[i].time, step)}</text>)}
          {kind === 'stack' ? stack() : area()}
          {shown && (
            <>
              <line x1={x(hover)} x2={x(hover)} y1={TOP} y2={HEIGHT - BOTTOM} stroke={AXIS} />
              {kind === 'area' && shown[keys[0].key] !== null && <circle cx={x(hover)} cy={y(shown[keys[0].key])} r="4" fill={keys[0].color} stroke={SURFACE} strokeWidth="2" />}
            </>
          )}
        </svg>
        {shown && (
          <div className="absolute top-0 z-10 pointer-events-none px-2.5 py-1.5 rounded border border-slate-700 bg-slate-950 text-[11px] text-slate-200 whitespace-nowrap"
            style={hover < series.length / 2 ? { left: x(hover) + 10 } : { right: width - x(hover) + 10 }}>
            <div className="text-slate-400">{clock(shown.time, step)}</div>
            {keys.map((k) => <div key={k.key}>{k.label}: <span className="font-semibold tabular-nums">{shown[k.key] === null ? 'no verdicts yet' : format(shown[k.key])}</span></div>)}
          </div>
        )}
      </div>
    </figure>
  );
}

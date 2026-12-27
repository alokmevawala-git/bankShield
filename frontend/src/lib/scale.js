// Clean numbers for an axis: 0, 5, 10 or 0, 200, 400. Counts never get steps below 1.
export function ticks(max, wanted = 4) {
  if (max <= 0) return [0, 1];
  const rough = max / wanted;
  const power = 10 ** Math.floor(Math.log10(rough));
  const step = Math.max(1, [1, 2, 5, 10].map((f) => f * power).find((s) => s >= rough));
  const out = [];
  for (let v = 0; v < max + step; v += step) out.push(v);
  return out;
}

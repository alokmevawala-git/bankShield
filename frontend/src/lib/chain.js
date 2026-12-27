// Turns the answer of GET /incidents/{id}/chain into a graph and a timeline. No React here, so `npm test` can check it.

export const REASONS = {
  event: 'same event',
  session: 'same session',
  identity: 'same person, by account and address',
  user: 'same user name',
  ip: 'same address',
  account: 'same bank account',
  victims: 'same users attacked',
  money: 'the money was sent on',
};

export const VERDICT_TEXT = { TRUE_POSITIVE: 'Real attack', FALSE_POSITIVE: 'False alarm' };

export const reasonText = (kinds) => kinds.map((k) => REASONS[k] ?? k).join(', ');
export const tacticName = (tactic) => (tactic ? tactic.replaceAll('-', ' ') : 'no tactic');
export const ruleName = (rule) => rule.replaceAll('_', ' ').toLowerCase().replace(/^./, (c) => c.toUpperCase()).replace(/\bsql\b/i, 'SQL');

const time = (alert) => Date.parse(alert.time);

// One node per rule, because an attack can raise hundreds of alerts. Columns are the tactics in the order they were first seen.
export function buildGraph(chain) {
  const nodes = new Map();
  const nodeOf = new Map();
  for (const alert of chain.alerts) {
    const key = `${alert.tactic ?? ''}|${alert.rule_name}`;
    if (!nodes.has(key)) nodes.set(key, { key, rule: alert.rule_name, tactic: alert.tactic, technique: alert.technique, alerts: [], first: Infinity, last: -Infinity });
    const node = nodes.get(key);
    node.alerts.push(alert);
    node.first = Math.min(node.first, time(alert));
    node.last = Math.max(node.last, time(alert));
    nodeOf.set(alert.id, node);
  }
  const ordered = [...nodes.values()].sort((a, b) => a.first - b.first);
  const columns = [];
  for (const node of ordered) {
    let column = columns.find((c) => c.tactic === node.tactic);
    if (!column) columns.push(column = { tactic: node.tactic, nodes: [] });
    column.nodes.push(node);
  }

  const path = new Set();
  for (let i = 1; i < chain.main_path.length; i += 1) path.add(`${chain.main_path[i - 1]}>${chain.main_path[i]}`);
  const edges = new Map();
  for (const link of chain.links) {
    const ends = [nodeOf.get(link.from), nodeOf.get(link.to)];
    if (!ends[0] || !ends[1] || ends[0] === ends[1]) continue;
    // Loops go both ways. One line is enough: it points to the step that began later.
    const [from, to] = ends.sort((a, b) => ordered.indexOf(a) - ordered.indexOf(b));
    const key = `${from.key}>${to.key}`;
    if (!edges.has(key)) edges.set(key, { key, from, to, kinds: new Set(), count: 0, strong: false, onPath: false });
    const edge = edges.get(key);
    edge.count += 1;
    // The reasons that joined the alerts matter most. Weak ones are listed only where there is nothing better.
    if (link.strong && !edge.strong) edge.kinds.clear();
    if (link.strong || !edge.strong) link.shared.forEach((k) => edge.kinds.add(k));
    edge.strong ||= link.strong;
    edge.onPath ||= path.has(`${link.from}>${link.to}`);
  }
  return { columns, edges: [...edges.values()].map((e) => ({ ...e, kinds: [...e.kinds].sort() })) };
}

// Alerts of one rule that follow each other directly become one entry. Notes stand between them at their own time.
export function buildTimeline(chain, notes = []) {
  const entries = [];
  for (const alert of [...chain.alerts].sort((a, b) => time(a) - time(b) || a.id - b.id)) {
    const last = entries.at(-1);
    if (last && last.rule === alert.rule_name) {
      last.alerts.push(alert);
      last.end = time(alert);
    } else {
      entries.push({ type: 'alerts', key: `a${alert.id}`, rule: alert.rule_name, tactic: alert.tactic, start: time(alert), end: time(alert), alerts: [alert] });
    }
  }
  const written = notes.map((n) => ({ type: 'note', key: `n${n.id}`, start: Date.parse(n.created_at), end: Date.parse(n.created_at), text: n.note, system: !n.author_id }));
  return [...entries, ...written].sort((a, b) => a.start - b.start);
}

export const distinct = (alerts, field) => [...new Set(alerts.map((a) => a[field]).filter(Boolean))];

export function duration(ms) {
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  if (s < 129600) return `${Math.round(s / 360) / 10} h`;
  return `${Math.round(s / 8640) / 10} days`;
}

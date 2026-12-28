import { ruleName } from './chain.js';

// How states are shown. One place, so that the same word has the same colour on every page.
const SEVERITY = { critical: 'danger', high: 'warn', medium: 'info' };
const STATUS = { resolved: 'ok', closed: 'ok' }; // the others stay grey, so that only the severity stands out
const RANK = ['critical', 'high', 'medium', 'low', 'info'];

export const severityTone = (value) => SEVERITY[value?.toLowerCase()] ?? 'neutral';
export const statusTone = (value) => STATUS[value?.toLowerCase()] ?? 'neutral';

// "CRITICAL" and "critical" both become "Critical"
export const word = (value) => (value ? value[0].toUpperCase() + value.slice(1).toLowerCase() : '');

// The server names an incident of a single rule "RULE_NAME: HIGH Threat Flagged". The severity has its own label.
export const titleOf = (incident) => incident.title.replace(/^([A-Z][A-Z0-9_]+): \w+ Threat Flagged$/, (_, rule) => ruleName(rule));

export const isOpen = (incident) => !['RESOLVED', 'CLOSED'].includes(incident.status?.toUpperCase());

// Open incidents, the most severe first and the newest first within the same severity
export function mostUrgent(incidents, count) {
  const rank = (i) => { const r = RANK.indexOf(i.severity?.toLowerCase()); return r < 0 ? RANK.length : r; };
  return incidents.filter(isOpen).sort((a, b) => rank(a) - rank(b) || new Date(b.created_at) - new Date(a.created_at)).slice(0, count);
}

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isOpen, mostUrgent, severityTone, statusTone, titleOf, word } from '../src/lib/display.js';

test('a state has the same colour in any spelling, and an unknown one is neutral', () => {
  assert.equal(severityTone('CRITICAL'), severityTone('critical'));
  assert.equal(statusTone('RESOLVED'), 'ok');
  assert.equal(severityTone('info'), 'neutral');
  assert.equal(severityTone(undefined), 'neutral');
  assert.equal(statusTone('SOMETHING'), 'neutral');
});

test('words are shown with one capital letter', () => {
  assert.equal(word('INVESTIGATING'), 'Investigating');
  assert.equal(word(undefined), '');
});

test('an incident of one rule is named in plain words, other titles stay as they are', () => {
  assert.equal(titleOf({ title: 'IMPOSSIBLE_TRAVEL: HIGH Threat Flagged' }), 'Impossible travel');
  assert.equal(titleOf({ title: 'Attack chain: credential access > impact' }), 'Attack chain: credential access > impact');
});

test('the most urgent incidents are open, the most severe first, then the newest', () => {
  const incident = (id, severity, status, day) => ({ id, severity, status, created_at: `2026-03-0${day}T00:00:00Z` });
  const all = [incident(1, 'high', 'NEW', 5), incident(2, 'critical', 'CLOSED', 5), incident(3, 'critical', 'TRIAGED', 1), incident(4, 'HIGH', 'NEW', 6),
    incident(5, 'odd', 'NEW', 7), incident(6, 'critical', 'RESOLVED', 8)];
  assert.deepEqual(mostUrgent(all, 9).map((i) => i.id), [3, 4, 1, 5]);
  assert.deepEqual(mostUrgent(all, 1).map((i) => i.id), [3]);
  assert.equal(all[0].id, 1); // the list itself is not reordered
  assert.ok(!isOpen({ status: 'closed' }));
});

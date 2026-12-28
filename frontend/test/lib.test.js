import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildGraph, buildTimeline, duration, reasonText, ruleName } from '../src/lib/chain.js';
import { readableDetail } from '../src/lib/errors.js';
import { parseInline, parseMarkdown } from '../src/lib/markdown.js';
import { ticks } from '../src/lib/scale.js';

const alert = (id, minute, rule, tactic, more = {}) => ({ id, time: new Date(Date.UTC(2026, 2, 2, 9, minute)).toISOString(), rule_name: rule, tactic, technique: 'T1', ...more });
const link = (from, to, shared, strong = true) => ({ from, to, shared, strong, plausible: true, gap_seconds: 1 });
const chain = {
  alerts: [alert(1, 0, 'SCAN', 'reconnaissance'), alert(2, 1, 'BRUTE', 'credential-access'), alert(3, 2, 'BRUTE', 'credential-access'), alert(4, 3, 'SPRAY', 'credential-access'),
    alert(5, 4, 'ACCUMULATED_RISK', null), alert(6, 5, 'BRUTE', 'credential-access')],
  links: [link(1, 2, ['ip']), link(2, 3, ['ip', 'user']), link(3, 4, ['user'], false), link(4, 6, ['ip']), link(1, 99, ['ip'])],
  main_path: [1, 2],
};

test('one node per rule, columns in the order the tactics were seen', () => {
  const { columns } = buildGraph(chain);
  assert.deepEqual(columns.map((c) => [c.tactic, c.nodes.map((n) => [n.rule, n.alerts.length])]),
    [['reconnaissance', [['SCAN', 1]]], ['credential-access', [['BRUTE', 3], ['SPRAY', 1]]], [null, [['ACCUMULATED_RISK', 1]]]]);
});

test('links in both directions become one line, with the reasons that joined the alerts', () => {
  const { edges } = buildGraph(chain);
  assert.deepEqual(edges.map((e) => [e.from.rule, e.to.rule, e.kinds, e.count, e.strong, e.onPath]),
    [['SCAN', 'BRUTE', ['ip'], 1, true, true], ['BRUTE', 'SPRAY', ['ip'], 2, true, false]]);
});

test('an incident without links or alerts is no problem', () => {
  assert.deepEqual(buildGraph({ alerts: [], links: [], main_path: [] }), { columns: [], edges: [] });
  assert.deepEqual(buildTimeline({ alerts: [] }), []);
});

test('timeline joins neighbours of one rule and puts notes in between', () => {
  const notes = [{ id: 7, created_at: new Date(Date.UTC(2026, 2, 2, 9, 2, 30)).toISOString(), note: 'called', author_id: 3 }];
  assert.deepEqual(buildTimeline(chain, notes).map((e) => (e.type === 'note' ? e.text : [e.rule, e.alerts.length])),
    [['SCAN', 1], ['BRUTE', 2], 'called', ['SPRAY', 1], ['ACCUMULATED_RISK', 1], ['BRUTE', 1]]);
});

test('names and durations', () => {
  assert.equal(ruleName('SQL_INJECTION_INDICATOR'), 'SQL injection indicator');
  assert.equal(reasonText(['ip', 'new-kind']), 'same address, new-kind');
  assert.deepEqual([5e3, 6e5, 7.2e6, 3e8].map(duration), ['5 s', '10 min', '2 h', '3.5 days']);
});

test('markdown: headings, tables, lists and emphasis', () => {
  const blocks = parseMarkdown('# T\n\n- a\n- b\n\ntext one\ntext two\n\n| x | y |\n|---|---:|\n| 1 | **2** |\n| 3 | 4 |\n\nend');
  assert.deepEqual(blocks, [{ type: 'heading', level: 1, text: 'T' }, { type: 'list', items: ['a', 'b'] }, { type: 'text', text: 'text one text two' },
    { type: 'table', head: ['x', 'y'], right: [false, true], rows: [['1', '**2**'], ['3', '4']] }, { type: 'text', text: 'end' }]);
  assert.deepEqual(parseInline('a **b** `c*d` *e* 2 * 3 [f](http://x)').map((p) => [p.type, p.text]),
    [['text', 'a '], ['strong', 'b'], ['text', ' '], ['code', 'c*d'], ['text', ' '], ['em', 'e'], ['text', ' 2 * 3 '], ['text', 'f']]);
  assert.deepEqual(parseInline('<img src=x onerror=alert(1)>'), [{ type: 'text', text: '<img src=x onerror=alert(1)>' }]);
});

test('axis steps', () => {
  assert.deepEqual(ticks(0), [0, 1]);
  assert.deepEqual(ticks(3), [0, 1, 2, 3]);
  assert.deepEqual(ticks(437), [0, 200, 400, 600]);
});

test('an explanation of the server is always text', () => {
  assert.equal(readableDetail('No such incident'), 'No such incident');
  assert.equal(readableDetail([{ type: 'x', loc: ['body', 'reason'], msg: 'too long' }, { msg: 'wrong' }]), 'reason: too long; input: wrong');
  assert.equal(readableDetail(undefined), undefined);
});

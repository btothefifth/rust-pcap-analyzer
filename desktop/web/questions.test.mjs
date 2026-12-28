import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {mountPanel} from './dom-harness.test.mjs';
import {questionPanel} from './questions.mjs';

const sample = JSON.parse(readFileSync(new URL(
  '../../tools/tests/fixtures/schema_samples/investigation-answer.v2.json', import.meta.url)));

function asking(reply) {
  const ui = mountPanel(questionPanel, sample.snapshot, reply);
  ui.fill('ws-question-device', 'pump');
  ui.fill('ws-question-time', '2023-11-14 22:13:35');
  ui.fill('ws-question-unit', '1');
  return ui;
}

const request = {snapshot: sample.snapshot, provider: 'builtin', question: 'Writes to pump before the shutdown',
  shutdown_ns: '1700000015000000000', unit_id: 1};

test('an answer shows each write with its label beside it, and what is left out', async () => {
  const data = structuredClone(sample);
  data.claims.push({kind: 'prose', text: '<img> fabricated', outcome: 'unchecked', label: 'citation-resolved only', statements: []});
  data.omitted = [{row: data.evidence[1].row, text: 'An unreported write.'}];
  const ui = asking(() => data);
  await ui.press('Show writes');
  assert.deepEqual(ui.sent, [['question', request]]);
  const labels = ui.all().filter(n => n.className === 'question-label');
  const words = {verified: 'read again from the packets', candidate: 'not certain', unknown: 'not known'};
  const [counted, writes] = [true, false].map(kind => data.claims.filter(c => (c.kind === 'count') === kind && c.kind !== 'prose')
    .flatMap(c => c.statements));
  // What was asked and what became of it are two statements, and so are the count and the rest of the search.
  assert.deepEqual([counted.map(s => s.about), writes.slice(0, 2).map(s => s.about)], [['count', 'search'], ['request', 'reply']]);
  assert.deepEqual(labels.map(n => [n.parent.textContent, n.textContent]), [
    ...[...counted, ...writes].map(({text, outcome}) => [text + ' ' + words[outcome], words[outcome]]),
    ['<img> fabricated citation-resolved only', 'citation-resolved only'],
    ['An unreported write. not reported', 'not reported']]);
  for (const label of labels) {
    for (let n = label; n; n = n.parent) {
      assert.ok(!('hidden' in n.attrs) && !n.hidden, 'the label is hidden');
      if (n.tag === 'details') assert.equal(n.attrs.id, 'ws-questions');
    }
  }
  assert.doesNotMatch(ui.text(), /it is not certain whether/);
  assert.ok(!ui.all().some(n => n.tag === 'img'));
  for (const note of [/4 writes before 2023-11-14 22:13:35 UTC\. This answer is incomplete/,
    /you asked about one unit: requests to unit 5 \(2\)/, /Writes at an unknown time: 2/,
    /2 sessions with lost or undecoded packets/, /provider left out this evidence/]) assert.match(ui.text(), note);
  await ui.press('Show evidence', 1);
  assert.equal(ui.opened[0].row, data.claims.filter(c => c.kind === 'write')[1].citation.row);
  assert.deepEqual(ui.searches[0], {operation: 'search-transactions', ...data.query});
  ui.fill('ws-question-unit', '2');
  assert.doesNotMatch(ui.text(), /incomplete|fabricated/);
});

test('a write is a fact even if its reply could belong to another request', async () => {
  const data = structuredClone(sample);
  const {asserted, statements} = data.claims[1];
  asserted.outcome = 'candidate';
  Object.assign(statements[1], {text: 'A matching reply accepts it.', outcome: 'candidate'});
  const ui = asking(() => data);
  await ui.press('Show writes');
  assert.match(ui.text(), /Writes of which it is not certain whether the device accepted them: 1\./);
  assert.match(ui.text(), /\(function 23\)\. read again from the packetsA matching reply accepts it\. not certainShow evidence/);
  // A word for how sure it is that this page does not know.
  Object.assign(statements[1], {outcome: 'later', label: 'later (stored_bundle)'});
  const other = asking(() => data);
  await other.press('Show writes');
  assert.match(other.text(), /A matching reply accepts it\. later \(stored_bundle\)Show evidence/);
});

test('a claim that the evidence contradicts is not split into what the evidence says', async () => {
  const data = structuredClone(sample);
  Object.assign(data.claims[1], {outcome: 'contradicted', label: 'contradicted', text: 'The provider stated something else. Evidence: this.'});
  const ui = asking(() => data);
  await ui.press('Show writes');
  assert.match(ui.text(), /The provider stated something else\. Evidence: this\. contradictedShow evidence/);
});

test('writes that are counted but not listed are described', async () => {
  const data = structuredClone(sample);
  data.reasons.push('earlier_writes_not_listed', 'capture_quality_unavailable');
  data.coverage.counts.matched = data.evidence.length + 7;
  data.excluded = {units: {}, functions: {90: 2}, reply_without_request: 3, request_time_unknown: 0, outside_label_validity: 4};
  const ui = asking(() => data);
  await ui.press('Show writes');
  for (const note of [/7 earlier writes are counted but not listed/, /might have changed data: function 90 \(2\)/,
    /whose request was not captured: 3/, /did not have this name: 4/,
    /too large to check for lost packets/]) assert.match(ui.text(), note);
  assert.doesNotMatch(ui.text(), /one unit|unknown time/);
});

test('a previewed context is the only one the answer may use', async () => {
  const unchecked_inputs = [{input: 'e'.repeat(64), capture_point: 'line-5', unchecked: 1}];
  const ui = asking(op => op === 'question-preview' ? {...sample, context: 'exact bytes', unchecked_inputs}
    : {...sample, claims: [], reasons: ['context_changed']});
  await ui.press('Preview the data');
  assert.match(ui.text(), /line-5: 1 file not checked yet.*not anonymization.*exact bytes/);
  await ui.press('Show writes');
  assert.deepEqual(ui.sent.at(-1), ['question', {...request, approved_sha256: sample.context_sha256}]);
  assert.match(ui.text(), /No answer.*evidence changed after your preview/);
  ui.fill('ws-question-unit', '');
  await ui.press('Show writes');
  assert.ok(!('approved_sha256' in ui.sent.at(-1)[1]) && !('unit_id' in ui.sent.at(-1)[1]));
});

test('sessions not decoded yet can be decoded and the question asked again', async () => {
  const pending = structuredClone(sample);
  Object.assign(pending.coverage, {counts: {...pending.coverage.counts, stale_excluded: 3}, reasons: []});
  let answers = 0;
  const ui = asking(op => op.startsWith('question') ? (answers++ > 1 ? sample : {...pending, context: ''})
    : {snapshot: sample.snapshot, counts: {pending: 0, stale_excluded: 0}, exhausted: []});
  await ui.press('Preview the data');
  await ui.press('Show writes');
  assert.match(ui.text(), /3 of 9 sessions not decoded yet/);
  await ui.press('Decode and ask again');
  const [, , [, search], [, again]] = ui.sent;
  assert.deepEqual(ui.sent.map(([op]) => op), ['question-preview', 'question', 'search-transactions', 'question']);
  assert.deepEqual([search.selector, search.mode], [sample.query.selector, 'complete']);
  // Decoding changes the evidence, so the approved preview no longer applies.
  assert.deepEqual(again, request);
  assert.doesNotMatch(ui.text(), /not decoded yet/);
});

test('a question without a device or a readable time is not sent', async () => {
  const ui = asking(() => assert.fail('sent'));
  ui.fill('ws-question-time', '1700000015000000000');
  await ui.press('Show writes');
  assert.match(ui.text(), /YYYY-MM-DD/);
  ui.fill('ws-question-device', '');
  await ui.press('Show writes');
  assert.match(ui.text(), /Enter a device name or address/);
});

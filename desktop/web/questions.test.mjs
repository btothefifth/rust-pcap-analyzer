import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {Element, page, walk} from './dom-harness.test.mjs';
import {questionPanel} from './questions.mjs';

const sample = JSON.parse(readFileSync(new URL(
  '../../tools/tests/fixtures/schema_samples/investigation-answer.v1.json', import.meta.url)));

function setup(reply) {
  const {document, roots} = page();
  Object.assign(globalThis, {Node: Element, document});
  const requests = [];
  const panel = questionPanel({
    current() {},
    request(op, args, guard) {
      guard();
      requests.push([op, args]);
      return reply(op, args);
    }
  });
  const {root, adopt} = panel;
  roots.get('main').append(root);
  adopt(sample.snapshot);
  const press = name => walk(root).find(n => n.tag === 'button' && n.textContent === name).events.get('click')[0]();
  const fill = (key, value) => {
    const field = document.querySelector('#ws-question-' + key);
    field.value = value;
    field.events.get('input')[0]();
  };
  fill('text', sample.question);
  fill('time', sample.shutdown_ns);
  fill('unit', '1');
  return {requests, root, press, fill, adopt};
}

test('question preview is opt-in and shows the response labels and coverage next to the claims', async () => {
  const data = structuredClone(sample);
  data.claims.push({kind: 'prose', text: '<img> fabricated', label: 'citation-resolved only'});
  const ui = setup(op => op === 'question-preview' ? {...data, context: 'full context'} : data);
  await ui.press('Run fake provider');
  assert.equal(ui.requests.length, 0);
  await ui.press('Preview offline context');
  assert.match(ui.root.textContent, /not anonymization.*full context/);
  await ui.press('Run fake provider');
  assert.deepEqual(ui.requests.map(([op]) => op), ['question-preview', 'question']);
  assert.deepEqual(ui.requests[0][1], ui.requests[1][1]);
  assert.match(ui.root.textContent, /Partial answer.*candidates9.*evaluated9.*matched5/);
  assert.deepEqual(walk(ui.root).filter(n => n.className === 'question-label').map(n => n.textContent),
    data.claims.map(c => c.label));
  assert.ok(!walk(ui.root).some(n => n.tag === 'img'));
  ui.fill('unit', '2');
  assert.doesNotMatch(ui.root.textContent, /Partial answer|fabricated/);
});

test('question preview and answer cannot be mixed across snapshots or replay availability', async () => {
  const ui = setup(op => op === 'question-preview' ? {...sample, context: 'exact bytes'} :
    {...sample, context_sha256: 'different'});
  await ui.press('Preview offline context');
  await ui.press('Run fake provider');
  assert.match(ui.root.textContent, /Context changed/);
  assert.doesNotMatch(ui.root.textContent, /Transaction 2/);
  const late = ui.press('Preview offline context');
  ui.adopt('a'.repeat(64));
  await late;
  assert.doesNotMatch(ui.root.textContent, /exact bytes|Context changed/);
});

// The recorder panel says how far the files are imported and never changes the page by itself.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {harness, walk} from './dom-harness.test.mjs';

const PIN = 'a'.repeat(64);
const NEXT = 'b'.repeat(64);

function report(changed = {}) {
  return {condition: 'current', more: false, error: null, stopped_by: null, recording: 'run-1',
    capture_point: 'line-4', searchable_through: 12, sealed_through: 12, decoded_through: null,
    decode_pending: null, pending: {files: 0, bytes: 0, oldest_seconds: null}, files: 12,
    seconds_to_searchable: {files: 12, median: 0.4, p95: 1.2, longest: 200},
    packets_dropped_by_recorder: null, missing: {count: 0, first: []}, refused: {count: 0, first: []},
    changed_after_import: {count: 0, first: []}, too_late: {count: 0, first: []},
    snapshot: PIN, ...changed};
}

async function opened(recorders, following = true) {
  const asked = [];
  let snapshot = PIN;
  const ui = harness(async (path, args) => {
    asked.push([path, args.snapshot]);
    if (path === 'workspace/recorders') return {recorders: await recorders()};
    if (path === 'workspace/status') return {snapshot, inputs: []};
    if (path === 'workspace/search-sessions') {
      return {snapshot: args.snapshot, rows: [], next_cursor: null, group_by: null,
        coverage: {sessions: 0, gaps: [], untimed: 0}};
    }
    if (path === 'workspace/unassigned') return {snapshot: args.snapshot, rows: []};
    throw Error('unexpected ' + path);
  });
  await ui.run(`S.recorders=${following}; S.view='Investigator'; render()`);
  const root = () => walk(ui.roots.get('main')).find(node => node.attrs?.id === 'ws-recorders');
  return {ui, asked, root, text: () => root().textContent, move: pin => { snapshot = pin; }};
}

test('a page without a recorder asks for none', async () => {
  const {asked, text} = await opened(() => [], false);
  assert.equal(text(), '');
  assert.ok(!asked.some(([path]) => path === 'workspace/recorders'));
});

test('the panel shows progress and delays', async () => {
  const {text} = await opened(() => [
    {path: 'line4/recorder.json', report: report({decode_pending: 3, decoded_through: 9,
      condition: 'decoding', pending: {files: 2, bytes: 10, oldest_seconds: 130}})},
    {path: 'other.json', report: null}
  ]);
  for (const part of ['line-4 · run-1', 'Up to date · decoding Modbus', '2 · oldest 2 min',
    'median 0.4 s · longest 3 min', 'Lost by the recorder itselfNot reported', 'other.json · starting']) {
    assert.ok(text().includes(part), part + ' in ' + text());
  }
  for (const part of ['started again', 'without counts', 'trouble so far']) assert.ok(!text().includes(part), part);
});

test('what the recorder lost is shown for each interface and never added up', async () => {
  const fell = {interface: 'eth1', counter: 'ifdrop', before: 30, after: 8};
  const {text} = await opened(() => [{path: 'a', report: report({files_without_counts: 2,
    packets_dropped_by_recorder: {packets: 1234, restarts: {count: 2, latest: [{place: 7, fell: [fell]}]},
      interfaces: [{interface: 'eth1', ifdrop: 1204, osdrop: 0}, {interface: null, ifdrop: null, osdrop: null}]}})}]);
  for (const part of ['At least 1,234 packets', 'eth1: 1,204 at the interface, 0 in the system',
    'unnamed: not reported', 'Recorder started again2 × · last in file 7, where its count fell: eth1 30 to 8',
    'Files without counts2']) {
    assert.ok(text().includes(part), part + ' in ' + text());
  }
});

test('trouble stays on the page after its file has gone', async () => {
  const none = {count: 0, latest: []};
  const history = {since: 1, refused: {count: 3, latest: [{file: 't5', error: 'truncated'}]},
    changed: {count: 1, latest: [{file: 't1'}]}, crashed: none};
  const {text} = await opened(() => [{path: 'a', report: report({history})},
    {path: 'b', report: report({history: {since: 1, refused: none, changed: none, crashed: none}})}]);
  assert.equal(text().split('Files with trouble so far').length, 2);
  assert.ok(text().includes('3 refused (last t5) · 1 written again after the import (last t1)'), text());
});

test('an old report is not shown as if it were new', async () => {
  const at = async (age, busy) => (await opened(() => [{path: 'a', report: report(),
    seconds_since_report: age, seconds_in_step: busy}])).text();
  assert.ok((await at(1.5, null)).includes('1.5 s ago'));
  assert.ok(!(await at(1.5, 0.1)).includes('the step began'));
  const working = await at(41, 40);
  assert.ok(working.includes('41 s ago · the step began 40 s ago'));
  assert.ok(!working.includes('No report'));
  assert.ok((await at(600, 599)).includes('No report for 10 min. A step takes that long'));
  const first = await opened(() => [{path: 'a', report: null, seconds_in_step: 300}]);
  assert.ok(first.text().includes('a · starting · the step began 5 min ago'));
});

test('everything that holds up a recorder is named', async () => {
  const {text} = await opened(() => [
    {path: 'a', report: report({condition: 'waiting', decode_storage_full: true, decoded_dropped: true,
      decode_error: {error: 'invalid_projection', artifact: 'search.v1', action: 'rebuild'},
      not_decoded: {count: 1500, first: []},
      stopped_by: {reason: 'missing_file', place: 7, later_files: 2, goes_on_after: 3},
      missing: {count: 1, first: [4]}, too_late: {count: 1, first: ['t2']},
      refused: {count: 1, first: [{file: 't5', error: 'truncated', action: 'replace_member'}]},
      changed_after_import: {count: 1, first: ['t1']}})},
    {path: 'b', report: report({condition: 'waiting',
      stopped_by: {reason: 'numbers_jump', place: 7, next: 900000}})},
    {path: 'c', report: {condition: 'failing', more: false,
      error: {error: 'recorder_missing', artifact: 'folder', action: 'supply_folder'}}}
  ]);
  for (const part of ['Stopped at 7: a file is missing. It goes on after 3 later files. 2 came.',
    'Given up: 1 (4)', 'Refused: t5 · truncated · replace_member', 'Written again after the import: t1',
    'Came too late for a place: t2', 'There is no space for more decoded results.',
    'Decoded results were dropped to make room for newer ones.',
    'Decoding fails: invalid_projection · search.v1 · rebuild',
    'Connections that could not be decoded: 1,500',
    'the numbers jump too far. It needs a decision.', 'recorder_missing · folder · supply_folder']) {
    assert.ok(text().includes(part), part + ' in ' + text());
  }
});

test('newer files are shown only when asked for', async () => {
  let pin = PIN;
  const page = await opened(() => [{path: 'a', report: report({snapshot: pin})}]);
  assert.ok(!page.text().includes('Show the newest files'));
  pin = NEXT;
  const again = await opened(() => [{path: 'a', report: report({snapshot: pin})}]);
  assert.ok(again.asked.every(([, used]) => used !== NEXT));
  again.move(NEXT);
  await again.ui.click(again.ui.button('main', 'Show the newest files'));
  assert.ok(again.asked.some(([path, used]) => path === 'workspace/search-sessions' && used === NEXT));
});

test('the newest files that are decoded can be shown instead', async () => {
  const DECODED = 'c'.repeat(64);
  const label = 'Show the newest decoded files';
  for (const [decoded, offered] of [[null, false], [PIN, false], [NEXT, false], [DECODED, true]]) {
    const page = await opened(() => [
      {path: 'a', report: report({snapshot: NEXT, decoded_snapshot: decoded})}]);
    assert.equal(page.text().includes(label), offered, String(decoded));
    if (!offered) continue;
    page.move(DECODED);
    await page.ui.click(page.ui.button('main', label));
    assert.ok(page.asked.some(([path, used]) =>
      path === 'workspace/search-sessions' && used === DECODED));
  }
});

test('a failed look is shown and a page that was left stays quiet', async () => {
  const {text} = await opened(() => { throw Error('gone'); });
  assert.ok(text().includes('gone'));
});

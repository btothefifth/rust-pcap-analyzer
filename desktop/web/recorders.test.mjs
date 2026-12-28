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

// `recorders` returns the reports. `current` is the snapshot that the workspace points to, which
// is the one on screen unless a test says otherwise.
async function opened(recorders, {following = true, current = () => PIN, error = null} = {}) {
  const asked = [];
  let snapshot = PIN;
  const ui = harness(async (path, args) => {
    asked.push([path, args.snapshot]);
    if (path === 'workspace/recorders') {
      return {recorders: await recorders(), snapshot: current(), error};
    }
    if (path === 'workspace/status') return {snapshot, inputs: []};
    if (path === 'workspace/search-sessions') {
      return {snapshot: args.snapshot, rows: [], next_cursor: null, group_by: null,
        coverage: {sessions: 0, gaps: [], untimed: 0}};
    }
    if (path === 'workspace/unassigned') return {snapshot: args.snapshot, rows: []};
    throw Error('unexpected ' + path);
  });
  await ui.run(`var later = []; globalThis.setTimeout = look => later.push(look);
    S.recorders=${following}; S.view='Investigator'; render()`);
  const root = () => walk(ui.roots.get('main')).find(node => node.attrs?.id === 'ws-recorders');
  const buttons = () => walk(root()).filter(node => node.tag === 'button');
  return {ui, asked, root, buttons, text: () => root().textContent, move: pin => { snapshot = pin; },
    labels: () => buttons().map(node => node.textContent),
    lookAgain: () => ui.run('later.splice(0).reduce((done, look) => done.then(look), Promise.resolve())'),
    shown: () => asked.filter(([path]) => path === 'workspace/search-sessions').map(([, pin]) => pin)};
}

test('a page without a recorder asks for none', async () => {
  const {asked, text} = await opened(() => [], {following: false});
  assert.equal(text(), '');
  assert.ok(!asked.some(([path]) => path === 'workspace/recorders'));
});

test('the panel shows progress and delays', async () => {
  const {text} = await opened(() => [
    {path: 'line4/recorder.json', report: report({decode_pending: 3, decoded_through: 9,
      condition: 'decoding', pending: {files: 2, bytes: 10, oldest_seconds: 130}})},
    {path: 'other.json', report: null}
  ]);
  for (const part of ['line-4 · run-1', 'Up to date · decoding', '2 · oldest 2 min',
    'median 0.4 s · longest 3 min', 'Lost by the recorder itselfNot reported', 'other.json · starting']) {
    assert.ok(text().includes(part), part + ' in ' + text());
  }
  // The devices can speak DNP3 or IEC 104 too.
  for (const part of ['Modbus', 'started again', 'without counts', 'trouble so far', 'No new file',
    'Newest file', 'Still being written']) assert.ok(!text().includes(part), part);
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

test('a time without a recording says how much is known of it', async () => {
  const last = {place: 11, from_ns: '1700000000000000000', until_ns: '1700003600000000000'};
  for (const [because, stopped, why] of [['recorder_times', true, 'it had stopped, as its files say'],
    ['recorder_times', false, 'it had stopped, or somebody set its clock'], ['counts_fell', true, 'it was started again'],
    ['longer_than_usual', false, 'it probably stood still, or the network was quiet']]) {
    const {text} = await opened(() => [{path: 'a', report: report({pauses: {count: 2, latest: [{...last, because, stopped}]}})}]);
    assert.ok(text().includes('Nothing recorded2 × · last from 2023-11-14 22:13:20 UTC until 2023-11-14 23:13:20 UTC, before file 11'), text());
    assert.ok(text().includes(why), text());
  }
  const unknown = {place: 11, from_ns: null, until_ns: null, because: 'counts_fell', stopped: true};
  const {text} = await opened(() => [{path: 'a', report: report({pauses: {count: 1, latest: [unknown]}})}]);
  assert.ok(text().includes('1 × · last before file 11: it was started again'), text());
});

test('what a person has to decide comes with its command', async () => {
  const command = 'python3 -B -m tools.desktop.recording go-on --capture-root captures --after N -- line4/recorder.json';
  const again = {first_file: 'trace_00001_20300102010000.pcap', since: '20300102010000', files: 2, command: 'new-run command'};
  const {text} = await opened(() => [{path: 'line4/recorder.json', report: report({condition: 'waiting', new_run: again,
    stopped_by: {reason: 'missing_file', place: 7, later_files: 2, goes_on_after: null, command},
    too_late: {count: 1, first: [again.first_file]}})}]);
  for (const part of ['Stopped at 7: a file is missing. It waits for a good one, and 2 later files wait with it. To go on ' +
      'without such a file, set missing_after in line4/recorder.json.', 'run: ' + command + ' with your number in the place of N.',
    'The recorder was probably started again: trace_00001_20300102010000.pcap has a lower number than an earlier file. ' +
      '2 files since then are not imported. Nothing is joined by itself.', 'run: new-run command to make them']) {
    assert.ok(text().includes(part), part + ' in ' + text());
  }
  assert.ok(!text().includes('Not imported:'));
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
      damaged_inputs: [{input: 'c'.repeat(64), capture_point: 'line-4'}],
      missing: {count: 1, first: [4]}, too_late: {count: 1, first: ['t2']},
      refused: {count: 1, first: [{file: 't5', error: 'truncated', action: 'replace_member'}]},
      changed_after_import: {count: 1, first: ['t1']}})},
    {path: 'b', report: report({condition: 'waiting',
      stopped_by: {reason: 'numbers_jump', place: 7, next: 900000}})},
    {path: 'c', report: {condition: 'failing', more: false,
      error: {error: 'recorder_missing', artifact: 'folder', action: 'supply_folder'}}}
  ]);
  for (const part of ['Stopped at 7: a file is missing. It goes on after 3 later files. 2 came.',
    'line-4 is damaged. New files go on in another input.', 'Given up: 1 (4)', 'Refused: t5 · truncated · replace_member', 'Written again after the import: t1',
    'Not imported: t2. They come before files that are in the workspace already, or before the first one of the ' +
      'description. If the recorder was started again',
    'describe the new run as a new recording', 'There is no space for more decoded results.',
    'Decoded results were dropped to make room for newer ones.',
    'Decoding fails: invalid_projection · search.v1 · rebuild',
    'Connections that could not be decoded: 1,500',
    'the numbers jump too far. It needs a decision.', 'recorder_missing · folder · supply_folder']) {
    assert.ok(text().includes(part), part + ' in ' + text());
  }
});

test('a recorder that wrote nothing for long is not simply up to date', async () => {
  const at = async (silent, newest = 1500, age = 0) => (await opened(() => [{path: 'a', seconds_since_report: age,
    report: report({silent, newest_file_seconds: newest, being_written: '3.pcap'})}])).text();
  const quiet = await at({seconds: 1500, usual_seconds: 60.02});
  for (const part of ['Up to date', 'Newest file25 min ago', 'Still being written3.pcap',
    'No new file for 25 min. Files usually come every 60 s. Is the recorder still running?']) {
    assert.ok(quiet.includes(part), part + ' in ' + quiet);
  }
  // Files that were copied together have nearly the same time.
  assert.ok((await at({seconds: 90, usual_seconds: 0.02})).includes('No new file for 2 min. Is the recorder'));
  // While a step takes long nobody looks at the folder, so files can have come.
  const old = await at({seconds: 1500, usual_seconds: 60}, 1500, 3000);
  assert.ok(old.includes('At the last report no file had come for 25 min. Files usually come every 60 s.'), old);
  assert.ok(old.includes('Newest file25 min old at the last report') && !old.includes('No new file'), old);
  const steady = await at(null, 12);
  assert.ok(steady.includes('Newest file12 s ago'), steady);
  assert.ok(!steady.includes('No new file'));
});

test('a limit that more disk space does not help is named in plain words', async () => {
  const at = async error => (await opened(() => [{path: 'a',
    report: report({condition: 'failing', error})}])).text();
  const full = {error: 'workspace_disk_budget', artifact: 'workspace'};
  const entries = await at({...full, action: 'remove_inputs_and_snapshots', limit: 'entries'});
  assert.ok(entries.includes('The workspace holds too many files and folders. More disk space does not help. ' +
    'Remove old inputs and the snapshots that still have them.'), entries);
  const inputs = await at({error: 'input_limit', artifact: 'workspace', action: 'remove_inputs', limit: 64});
  assert.ok(inputs.includes('The workspace has 64 inputs and cannot take another one. Remove the oldest inputs.'), inputs);
  assert.ok((await at({...full, action: 'free_space_or_raise_budget'}))
    .includes('workspace_disk_budget · workspace · free_space_or_raise_budget'));
});

test('files that were given up on purpose are named, and what still needs them', async () => {
  const expired = {keep_files: 1000, files: 2048, through: 2048, error: null, still_there: [
    {first: 1, last: 1024, held_by: [{kind: 'pin', pin: PIN}]}, {first: 1025, last: 2048, held_by: []},
    {first: 2049, last: 2050, held_by: [{kind: 'only_here', input: 'e'.repeat(64)}]}]};
  const {text} = await opened(() => [
    {path: 'a', report: report({expired})},
    {path: 'b', report: report({expired: {...expired, files: 0, through: null, still_there: [],
      error: {error: 'invalid_projection', artifact: 'x', action: 'rebuild'}}})},
    {path: 'c', report: report({expired: null})}
  ]);
  assert.equal(text().split('Older than').length, 3);
  for (const part of ['Older than the newest 1,000 files and removed2,048 up to 2048 · still needed by a case, ' +
    'a pin or a saved result: 1 to 1024 · kept because the last snapshot of another capture has them too: 2049 to 2050', 'removedNone yet',
  'Old files cannot be removed: invalid_projection · x · rebuild']) {
    assert.ok(text().includes(part), part + ' in ' + text());
  }
});

const NEWEST = 'Show the newest files';
const DECODED = 'Show the newest decoded files';
const [OLD, OTHER] = ['c'.repeat(64), 'd'.repeat(64)];

test('newer files are shown only when asked for', async () => {
  let current = PIN;
  const page = await opened(() => [{path: 'a', report: report({snapshot: current})}],
    {current: () => current});
  assert.deepEqual(page.labels(), []);
  current = NEXT;
  for (let i = 0; i < 3; i++) await page.lookAgain();
  assert.deepEqual(page.labels(), [NEWEST]);
  assert.deepEqual(page.shown(), [PIN]);
  page.move(NEXT);
  await page.ui.click(page.ui.button('main', NEWEST));
  assert.deepEqual(page.shown(), [PIN, NEXT]);
  assert.deepEqual(page.labels(), []);
});

test('a recorder that rests does not hide the files of another one', async () => {
  // The first report is from before the second recorder went on, and names what is on screen.
  const page = await opened(() => [
    {path: 'rests', report: report({recording: 'old', snapshot: PIN}), seconds_since_report: 90},
    {path: 'works', report: report({recording: 'new', snapshot: NEXT}), seconds_since_report: 1}
  ], {current: () => NEXT});
  assert.deepEqual(page.labels(), [NEWEST]);
  page.move(NEXT);
  await page.ui.click(page.ui.button('main', NEWEST));
  assert.deepEqual(page.shown(), [PIN, NEXT]);
  // The report of the first one is still the old one. Nothing newer is there.
  await page.lookAgain();
  assert.deepEqual(page.labels(), []);
});

test('of two snapshots at once the one that the server points to is offered', async () => {
  for (const pair of [[OLD, NEXT], [NEXT, OLD], [OLD, OTHER]]) {
    const page = await opened(() => pair.map((snapshot, i) => ({path: 'r' + i, report: report({snapshot})})),
      {current: () => NEXT});
    page.move(NEXT);
    await page.ui.click(page.ui.button('main', NEWEST));
    assert.deepEqual(page.shown(), [PIN, NEXT]);
  }
  // Older reports are no reason to leave the current one.
  const page = await opened(() => [{path: 'a', report: report({snapshot: OLD})}]);
  assert.deepEqual(page.labels(), []);
});

test('the newest decoded files of each recorder can be shown instead', async () => {
  const at = (...decoded) => opened(() => decoded.map((pin, i) => ({path: 'r' + i,
    report: report({recording: 'run-' + i, snapshot: NEXT, decoded_snapshot: pin})})), {current: () => NEXT});
  // Not decoded at all, decoded as far as the page or as the newest files.
  for (const pin of [null, PIN, NEXT]) assert.deepEqual((await at(pin)).labels(), [NEWEST], String(pin));
  const page = await at(NEXT, OLD, OTHER);
  assert.deepEqual(page.labels(), [DECODED, DECODED, NEWEST]);
  for (const [name, pin] of [['run-1', OLD], ['run-2', OTHER]]) {
    const section = page.buttons().find(node => node.parent.textContent.includes(name));
    page.move(pin);
    await page.ui.click(section);
    assert.equal(page.shown().at(-1), pin);
    // It is on screen now, and still not the newest.
    assert.deepEqual(page.labels(), [DECODED, NEWEST]);
  }
});

test('a workspace that cannot name its snapshot says so', async () => {
  const page = await opened(() => [{path: 'a', report: report({snapshot: NEXT})}], {current: () => null,
    error: {error: 'identity_mismatch', artifact: 'current', action: 'restore_dependency'}});
  assert.ok(page.text().includes('identity_mismatch · current · restore_dependency'));
  assert.ok(page.text().includes('line-4 · run-1'));
  assert.deepEqual(page.labels(), []);
});

test('a failed look is shown and a page that was left stays quiet', async () => {
  const {text} = await opened(() => { throw Error('gone'); });
  assert.ok(text().includes('gone'));
});

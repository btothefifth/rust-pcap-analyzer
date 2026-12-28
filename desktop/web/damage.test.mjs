// A damaged capture is named with its files, its time and what to do, wherever an answer lacks it.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {harness, walk} from './dom-harness.test.mjs';

const PIN = 'a'.repeat(64);
const [BROKEN, SOUND] = ['c'.repeat(64), 'd'.repeat(64)];

function damaged(changed = {}) {
  return {input: BROKEN, capture_point: 'line-4', state: 'corrupt', reason: 'content_changed', action: 'repair_input',
    files: [{file: 'sources/2.pcap', state: 'corrupt', reason: 'content_changed', member: 2}], file_count: 1,
    first_timestamp_ns: '1700000000000000000', last_timestamp_ns: '1700000060000000000', checked: null, ...changed};
}
const intact = input => ({input, capture_point: input === SOUND ? 'line-5' : 'line-4', state: 'intact', files: []});

// `state` has the damaged captures and what was made again. `repair` answers a repair.
async function opened(state, repair = () => ({})) {
  const asked = [];
  const ui = harness(async (path, args) => {
    asked.push([path, {...args}]);
    const rows = {...state.damaged.length && {damaged_inputs: state.damaged}, ...state.unread && {unchecked_inputs: state.unread}};
    if (path === 'workspace/status') {
      const names = new Set(state.damaged.map(row => row.input));
      const unread = new Map((state.unread ?? []).map(row => [row.input, row.unchecked]));
      return {snapshot: PIN, made_again: state.again ?? [], damaged_earlier: state.earlier ?? [],
        settings_left_out: state.leftOut ?? [], inputs: [...state.damaged, ...[BROKEN, SOUND].filter(input => !names.has(input))
          .map(input => ({...intact(input), unchecked: unread.get(input) ?? 0}))]};
    }
    if (path === 'workspace/search-sessions') {
      return {snapshot: PIN, rows: [], next_cursor: null, group_by: null, ...rows,
        coverage: {sessions: 0, gaps: [], untimed: 0}};
    }
    if (path === 'workspace/unassigned') return {snapshot: PIN, rows: [], ...rows};
    if (path === 'workspace/repair-input') return repair(args);
    throw Error('unexpected ' + path);
  });
  await ui.run("S.view='Investigator'; render()");
  const main = () => walk(ui.roots.get('main'));
  const root = () => main().find(node => node.attrs?.id === 'ws-damage');
  return {ui, asked, main, root, text: () => root().textContent,
    notes: () => main().filter(node => node.className === 'tx-note tx-caution').map(node => node.textContent)};
}

test('a sound workspace says nothing about damage', async () => {
  const {text, notes} = await opened({damaged: []});
  assert.equal(text(), '');
  assert.deepEqual(notes(), []);
});

test('a damaged capture is shown with its files, its time, the reason and what to do', async () => {
  const {text, notes} = await opened({damaged: [damaged({file_count: 30})]});
  for (const part of ['Damaged captures1', 'line-4', 'Files are damaged',
    'Affected time2023-11-14 22:13:20', 'to 2023-11-14 22:14:20',
    'sources/2.pcap · has other bytes than at its import', 'and 29 more', 'Repair it.',
    'Nothing can be removed until this is repaired.']) {
    assert.ok(text().includes(part), part + ' in ' + text());
  }
  assert.ok(!text().includes('line-5'));
  // The lists of sessions and of unassigned frames both say what they lack.
  assert.deepEqual(notes(), Array(2).fill('line-4 is damaged, so its traffic is not here. See Damaged captures.'));
});

test('a repair is asked for once, and the page then shows the capture again', async () => {
  const state = {damaged: [damaged()]};
  const {ui, asked, text, notes} = await opened(state, () => {
    state.damaged = [];
    return {input: BROKEN, state: 'intact', restored: ['sources/2.pcap'], restored_count: 1, left: [], left_count: 0};
  });
  const searches = () => asked.filter(([path]) => path === 'workspace/search-sessions').length;
  const before = searches();
  await ui.click(ui.button('main', 'Repair'));
  assert.deepEqual(asked.filter(([path]) => path === 'workspace/repair-input'), [['workspace/repair-input', {input: BROKEN}]]);
  assert.ok(text().includes('line-4 is intact again.1 file restored.'), text());
  assert.equal(searches(), before + 1);
  assert.deepEqual(notes(), []);
});

test('what a repair could not restore says why, and the original can be named', async () => {
  const left = [{file: 'sources/2.pcap', state: 'missing', reason: 'file_missing', why: 'original_missing'}];
  const {ui, asked, root, text} = await opened({damaged: [damaged()]},
    () => ({input: BROKEN, state: 'missing', restored: [], restored_count: 0, left, left_count: 1}));
  const field = walk(root()).find(node => node.tag === 'input');
  field.value = ' moved/2.pcap ';
  await ui.click(ui.button('main', 'Repair'));
  assert.deepEqual(asked.find(([path]) => path === 'workspace/repair-input')[1], {input: BROKEN, path: 'moved/2.pcap'});
  assert.ok(text().includes('0 files restored. Not restored:sources/2.pcap · its original is not in the capture directory.'), text());
});

test('damage that nothing here can repair has no button', async () => {
  const {text, root} = await opened({damaged: [damaged({capture_point: null, action: 'restore_backup',
    first_timestamp_ns: null, last_timestamp_ns: null})]});
  assert.ok(text().includes('Capture cccccccc'));
  assert.ok(text().includes('Affected timeUnknown'));
  assert.ok(text().includes('Restore the workspace from a backup.'));
  assert.ok(!walk(root()).some(node => node.tag === 'button'));
});

test('a refusal names the damaged capture instead of a digest', async () => {
  const {ui, text} = await opened({damaged: [damaged()]}, () => {
    throw Object.assign(Error('input_damaged'), {artifact: BROKEN, action: 'repair_input', damagedInputs: [damaged()]});
  });
  await ui.click(ui.button('main', 'Repair'));
  assert.ok(text().includes('line-4 is damaged: sources/2.pcap has other bytes than at its import. Repair it.'), text());
});

test('index files that were made again are listed, and one that fails again stands out', async () => {
  const row = {what: 'rows', input: null, count: 2, state: 'intact', reason: 'file_damaged', error: null};
  const quiet = await opened({damaged: [], again: [row]});
  assert.ok(quiet.text().includes('Index files that were damaged and made againRows of searches · 2 ×'), quiet.text());
  const error = {error: 'workspace_disk_budget', artifact: 'workspace', action: 'free_space'};
  const failing = await opened({damaged: [], again: [{...row, what: 'search_documents', state: 'rebuildable', error}]});
  assert.ok(failing.text().includes('damaged again and again · check the disk'), failing.text());
  assert.ok(failing.text().includes('workspace_disk_budget · workspace · free_space'));
});

test('a capture that nobody read since it changed is named, in the status and in every answer', async () => {
  const {text, notes} = await opened({damaged: [], unread: [{input: SOUND, capture_point: 'line-5', unchecked: 2}]});
  assert.ok(text().includes('Captures not checked yet'), text());
  assert.ok(text().includes('line-5 · 2 files not checked yet'), text());
  assert.ok(!text().includes('Damaged captures'));
  assert.deepEqual(notes(), Array(2).fill('line-5: 2 files not checked yet, so this may rest on damaged data.'));
});

test('names, maps and ports that the workspace goes on without are named', async () => {
  const {notes} = await opened({damaged: [], leftOut: [{setting: 'annotation_revision', value: '4', why: 'damaged'},
    {setting: 'ports', value: {modbus: [1502]}, why: 'superseded'}]});
  assert.deepEqual(notes(), [
    'Names of devices, set 4: not used now, because the file is damaged. Choose a set with select-annotations.',
    'Ports of the devices: not used now, because an earlier version of the program did not take it over. Choose it again in the next refresh.']);
});

test('damage that only an earlier snapshot has is shown and can be repaired', async () => {
  const {ui, text, asked} = await opened({damaged: [], earlier: [damaged({input: 'e'.repeat(64), capture_point: 'old'})]},
    () => ({restored: [], restored_count: 0, left: [], left_count: 0}));
  for (const part of ['Damaged captures1', 'old', 'Only earlier snapshots have it.', 'Nothing can be removed']) {
    assert.ok(text().includes(part), part + ' in ' + text());
  }
  await ui.click(ui.button('main', 'Repair'));
  assert.ok(asked.some(([path, args]) => path === 'workspace/repair-input' && args.input === 'e'.repeat(64)));
});

test('a folder that somebody moved is named with where it is', async () => {
  const left = [{file: 'sources/2.pcap', state: 'corrupt', reason: 'link', why: 'folder_moved', led_to: '/mnt/more'}];
  const {ui, text} = await opened({damaged: [damaged()]},
    () => ({restored: [], restored_count: 0, left, left_count: 1}));
  await ui.click(ui.button('main', 'Repair'));
  assert.ok(text().includes('Put the folder back in its place. It leads to /mnt/more'), text());
});

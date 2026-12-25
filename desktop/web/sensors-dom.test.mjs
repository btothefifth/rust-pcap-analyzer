// The sensor comparison panel. The pinned schema sample drives it here, and the HTTP test
// passes the replies of a real workspace.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {harness, walk} from './dom-harness.test.mjs';

const SAMPLE = '../../tools/tests/fixtures/schema_samples/sensor-correlation.v1.json';

async function sensorsUI(snapshot, inputs, reply) {
  const sent = [];
  const ui = harness(async (path, args) => {
    const op = path.replace('workspace/', '');
    if (op === 'status') return {snapshot, inputs};
    if (op === 'search-sessions') return {snapshot, rows: [], coverage: {sessions: 0, gaps: [], untimed: 0}};
    sent.push([op, args]);
    return reply(op, args);
  });
  await ui.run("S.view='Investigator'; render()");
  const panel = () => walk(ui.roots.get('main')).find(n => n.attrs.id === 'ws-sensors');
  const find = (tag, text) => walk(panel()).find(n => n.tag === tag && n.textContent.startsWith(text));
  return {
    sent,
    text: () => panel().textContent,
    has: name => Boolean(find('button', name)),
    field: name => walk(find('label', name)).find(n => ['input', 'select', 'textarea'].includes(n.tag)),
    click: async name => {
      const found = find('button', name);
      assert.ok(found, 'missing button ' + name);
      await found.events.get('click')[0]();
    }
  };
}
// Values made inside the harness have the prototypes of its own context.
const plain = value => JSON.parse(JSON.stringify(value));
const sampleInputs = data => Object.entries(data.inputs)
  .map(([capture_point, {input}]) => ({input, capture_point}));

test('a group names the sensor without a match and what limits its silence', async () => {
  const data = JSON.parse(readFileSync(new URL(SAMPLE, import.meta.url)));
  const [group] = data.groups;
  const ui = await sensorsUI(data.snapshot, sampleInputs(data), () => data);
  await ui.click('Compare points');
  assert.match(ui.text(), /contradictory · A 1 · B 1 · from 192\.0\.2\.2 port 502/);
  assert.match(ui.text(), /Reference time 1700000000005999998 to 1700000000006000002 ns/);
  assert.doesNotMatch(ui.text(), /No match at/);

  Object.assign(group, {status: 'partial_visibility', missing_at: 'B', members: group.members.slice(0, 1),
    counts: {A: 1, B: 0}, visibility: 'not_observed_in_covered_interval'});
  await ui.click('Compare points');
  assert.match(ui.text(), /No match at B\. B recorded this time and does not show it\./);

  Object.assign(group, {visibility: 'interval_partly_covered', visibility_reasons: ['uncompared_packets', 'drops_reported']});
  data.inputs.B.excluded = {unsupported_layout: 3};
  await ui.click('Compare points');
  assert.match(ui.text(), /may have missed it\. It has packets here which could not be compared\. It reported dropped packets\./);
  assert.match(ui.text(), /Not compared: unsupported_layout 3/);

  // A's clock is known, but without B's there is no shared time to show.
  Object.assign(group, {status: 'clock_unknown', visibility: 'interval_not_covered', visibility_reasons: ['clock_unknown']});
  group.members[0].normalized = null;
  await ui.click('Compare points');
  assert.match(ui.text(), /unknown whether B recorded this time\. A clock model is missing for this time\./);
  assert.match(ui.text(), /Reference time unknown/);
});

test('settings reach the workspace and a reopened comparison restores them', async () => {
  const data = JSON.parse(readFileSync(new URL(SAMPLE, import.meta.url)));
  const other = {...data.inputs.B.scopes[0].scope, vlans: [10]};
  data.inputs.B.scopes[0].scope = other;
  const ui = await sensorsUI(data.snapshot, sampleInputs(data), (op, args) =>
    op === 'correlate-sensors' ? {...data, profile: args.profile, clocks: args.clocks} : data);
  ui.field('Only one conversation').value = '192.0.2.1:42000, 192.0.2.2:502';
  ui.field('From').value = '5';
  ui.field('Before').value = '9';
  await ui.click('Fill in a clock template');
  await ui.click('Compare points');
  let [, {profile, clocks}] = ui.sent.at(-1);
  assert.deepEqual(plain(profile.selection), {tuple: ['192.0.2.1:42000', '192.0.2.2:502'], time_ns: ['5', '9']});
  assert.deepEqual(plain(clocks.map(row => [row.capture_point, row.reference, row.intervals[0].basis])),
    [['A', 'A', ''], ['B', 'A', '']]);
  assert.match(ui.text(), /Network at Binterface 0 · VLAN 10/);
  await ui.click('Treat as the same network');
  [, {profile}] = ui.sent.at(-1);
  assert.deepEqual(plain(profile.scope_equivalences),
    [{A: data.inputs.A.scopes[0].scope, B: other}]);

  ui.field('Saved comparison').value = data.version;
  await ui.click('Open comparison');
  assert.equal(ui.field('Only one conversation').value, '');
  assert.equal(ui.field('Time tolerance').value, data.profile.window_ns);
  await ui.click('Compare points');
  [, {profile}] = ui.sent.at(-1);
  assert.deepEqual(plain(profile), data.profile);
  await ui.click('candidate 8');
  assert.deepEqual(plain(ui.sent.at(-1)[1]), {version: data.version, page: data.pages.length});
});

test('a comparison beyond its limits says how to make it smaller', async () => {
  const data = JSON.parse(readFileSync(new URL(SAMPLE, import.meta.url)));
  const ui = await sensorsUI(data.snapshot, sampleInputs(data), () => {
    throw Error('correlation_limit · observations · reduce_input');
  });
  await ui.click('Compare points');
  assert.match(ui.text(), /Too much to compare at once\. Choose one conversation or a shorter time\./);
});

// The replies of one workspace, by operation, in the order the panel asks for them.
async function workspaceRun({snapshot, inputs, replies}) {
  const ui = await sensorsUI(snapshot, inputs, op => {
    assert.ok(replies[op]?.length, 'unexpected ' + op);
    return replies[op].shift();
  });
  await ui.click('Compare points');
  assert.match(ui.text(), /partial_visibility · A 1 · B 0/);
  assert.match(ui.text(), /No match at B\. B recorded this time and does not show it\./);
  assert.match(ui.text(), /Save as a case with the packets of A/);
  await ui.click('Show what would be saved');
  assert.match(ui.text(), /Citesthe comparison of capture points/);
  await ui.click('Save as a case');
  assert.match(ui.text(), /Confirm what the case has first/);
  ui.field('Save the content of ').checked = true;
  await ui.click('Save as a case');
  assert.match(ui.text(), /Saved and checked/);
  await ui.click('List saved comparisons');
  assert.match(ui.text(), /1 saved for this snapshot/);
  await ui.click('Open ');
  assert.deepEqual(Object.values(replies).flat(), []);
  return ui.sent;
}

if (process.argv[2] === 'workspace') {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const sent = await workspaceRun(JSON.parse(Buffer.concat(chunks).toString('utf8')));
  // The test runner reports on standard output.
  console.error(JSON.stringify(sent));
}

test('inputs without a point name are counted and not offered', async () => {
  const data = JSON.parse(readFileSync(new URL(SAMPLE, import.meta.url)));
  const unnamed = {input: 'c'.repeat(64), capture_point: {key: 'unnamed', version: '1'}};
  const ui = await sensorsUI(data.snapshot, [unnamed, ...sampleInputs(data)], () => data);
  assert.match(ui.text(), /1 without a capture point name cannot be compared/);
  assert.doesNotMatch(ui.text(), /object Object/);
  await ui.click('Compare points');
  const [, request] = ui.sent.find(([, args]) => args.profile);
  assert.deepEqual(plain(request.profile.inputs), sampleInputs(data).map(row => row.input));
});

// Exercise the workspace panel with the actual Python projection sample.
// This checks DOM and transport behavior without a browser layout engine.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {Element, page, walk} from './dom-harness.test.mjs';
import {timelinePanel} from './timeline.mjs';

const sample = JSON.parse(readFileSync(new URL(
  '../../tools/tests/fixtures/schema_samples/process-timeline.v1.json', import.meta.url)));
const snapshot = sample.snapshot;
const inputs = sample.inputs.map(item => ({input: item.input, ...item.entry}));

function setup(data, reply) {
  const {document, roots} = page();
  document.createElementNS = (_, tag) => new Element(tag);
  Object.assign(globalThis, {Node: Element, document});
  const requests = [];
  const sessions = [];
  const {root, adopt} = timelinePanel({
    current() {},
    request(op, args, guard) {
      guard();
      requests.push([op, args]);
      return reply ? reply(op, args) : data;
    },
    openSession(link) { sessions.push(link); }
  });
  roots.get('main').append(root);
  adopt(snapshot, inputs);
  const nodes = () => walk(root);
  const find = pred => {
    const found = nodes().find(pred);
    assert.ok(found, 'Missing DOM node: ' + pred);
    return found;
  };
  const click = node => node.events.get('click')[0]();
  const press = name => click(find(n => n.tag === 'button' && n.textContent === name));
  const control = (id, value) => {
    const node = find(n => n.attrs.id === 'pt-' + id);
    node.value = value;
    node.events.get('change')[0]();
  };
  return {adopt, nodes, find, press, click, control, root, sessions, requests};
}

function withGaps() {
  const data = structuredClone(sample);
  const {input, scope, session} = data.rows[0];
  data.bands = ['informational', 'pairing-limiting', 'reconstruction-limiting'].map((kind, i) => ({
    id: String(i), input, scope, session, kind, reason: ['member_boundary', 'midstream_start', 'missing_capture_bytes'][i],
    from_ns: '1700000001000000000', to_ns: '1700000002000000000', breaks_series: !!i
  }));
  data.bands.push({...data.bands[2], id: 'different', scope: {...scope, vlans: [20]}});
  const marker = {...data.rows[0], kind: 'undecoded', raw_words: [], address: null, id: 'marker',
    reason: 'conflicting_capture_bytes', time: {unix_ns: null, raw: null, basis: 'first_witness_packet'}};
  data.rows.push(marker);
  data.unknown_time.push(marker.id);
  return data;
}

test('mapped points, exact clocks, scope bands and history keep the exported row identities', async () => {
  const data = withGaps();
  const reported = data.rows[0];
  data.edges = {[reported.session]: {snapshot, edge: 'pinned-edge'}};
  const ui = setup(data, op => op === 'topology' ? {
    snapshot, sessions: [{link: {snapshot, input: reported.input, session: reported.session}}]
  } : data);
  assert.equal(ui.requests.length, 0);
  await ui.press('Show timeline');
  assert.deepEqual(ui.requests, [['timeline', {snapshot, selector: {}, bin_ns: 1000000000}]]);
  const nodes = ui.nodes();
  assert.deepEqual(nodes.filter(n => n.attrs['data-series']).map(n => n.attrs['data-operation']), ['read', 'write']);
  assert.deepEqual(nodes.filter(n => n.tag === 'circle').map(n => n.attrs['data-point']),
    data.series.flatMap(s => s.points));
  assert.deepEqual(nodes.filter(n => n.tag === 'rect').map(n => n.attrs.class), ['pt-note', 'pt-gap', 'pt-gap']);
  assert.equal(nodes.some(n => ['line', 'polyline', 'path'].includes(n.tag)), false);
  assert.equal(nodes.some(n => n.attrs['data-point'] === 'marker'), false);
  assert.match(ui.root.textContent, /Unknown time · 1.*conflicting_capture_bytes/);
  assert.match(ui.root.textContent, /read_back.*7410000000 ns after request/);
  assert.match(ui.root.textContent, /member_boundary.*midstream_start.*missing_capture_bytes/);
  await ui.click(ui.find(n => n.attrs['data-point'] === reported.id));
  const selected = ui.find(n => n.attrs['data-selected'] === reported.id);
  assert.match(selected.textContent, /20 psi/);
  assert.match(selected.textContent, /Wire words2000/);
  assert.match(selected.textContent, /Ticks17000000000040000000Resolution code10Offset seconds0/);
  assert.match(selected.textContent, /Physical effect verifiedNoGraph edgepinned-edge/);
  await ui.press('Show graph edge');
  assert.deepEqual(ui.requests.at(-1), ['topology', {snapshot, edge: data.edges[reported.session], offset: 0}]);
  assert.match(selected.textContent, /Contributing sessions/);
  await ui.press('Inspect session');
  assert.deepEqual(ui.sessions, [{snapshot, input: reported.input, session: reported.session}]);
  const change = data.rows.find(r => r.kind === 'change_observed');
  await ui.click(ui.find(n => n.attrs['data-row'] === change.id));
  assert.match(ui.find(n => n.attrs['data-selected'] === change.id).textContent, /Previous report.*20 psi/);
});

test('a write without a reply says what became of it in plain words', async () => {
  const data = structuredClone(sample);
  const write = data.rows.find(r => r.kind === 'write_requested');
  const reasons = {no_response_before_the_recording_ends: /No reply up to the end of the recording\. The connection had not ended/,
    no_response_before_the_connection_ended: /No reply before the connection ended/,
    response_in_a_later_part: /Replied much later/, response_may_be_missing: /it can be in packets that are missing/};
  const rows = Object.keys(reasons).map(reason => ({...write, id: reason, kind: 'write_unconfirmed', address: null, reason}));
  data.rows.unshift(...rows);
  const ui = setup(data);
  await ui.press('Show timeline');
  for (const [reason, words] of Object.entries(reasons)) {
    assert.match(ui.find(n => n.attrs['data-row'] === reason).textContent, words);
    await ui.click(ui.find(n => n.attrs['data-row'] === reason));
    assert.match(ui.find(n => n.attrs['data-selected'] === reason).textContent, words);
  }
});

test('values that are not verified are apart from the verified ones and say why', async () => {
  const data = structuredClone(sample);
  const [read] = data.series.filter(s => s.operation === 'read');
  const row = {...data.rows.find(r => r.id === read.points[0]), id: 'possible', kind: 'value_candidate',
    association: 'candidate', framing: 'candidate', reason: 'reply_not_verified'};
  data.rows.push(row);
  data.interpretations.push({...data.interpretations.find(m => m.row_id === read.points[0]), row_id: row.id});
  data.series.push({...read, id: 'candidates', operation: 'candidate_read', points: [row.id], bins: []});
  const ui = setup(data);
  ui.control('candidates', 'compare');
  await ui.press('Show timeline');
  assert.equal(ui.requests[0][1].candidates, true);
  const shown = ui.find(n => n.attrs['data-operation'] === 'candidate_read');
  assert.match(shown.textContent, /^Possibly reported.*each value could be from another address/);
  assert.deepEqual(walk(shown).filter(n => n.tag === 'circle').map(n => n.attrs['data-point']), ['possible']);
  assert.match(ui.root.textContent, /Values and replies that are not verified · 1value_candidate/);
  await ui.click(ui.find(n => n.attrs['data-point'] === 'possible'));
  assert.match(ui.find(n => n.attrs['data-selected'] === 'possible').textContent, /Reply matchcandidate.*Reasonreply_not_verified/);
  // A verified series never takes a value that is not.
  data.series.at(-1).operation = 'read';
  await ui.press('Show timeline');
  assert.match(ui.root.textContent, /Invalid timeline point/);
  // The same is true of requests, whose kind has one name.
  Object.assign(row, {kind: 'write_requested', framing: 'candidate'});
  data.series.at(-1).operation = 'candidate_write';
  await ui.press('Show timeline');
  const asked = ui.find(n => n.attrs['data-operation'] === 'candidate_write');
  assert.match(asked.textContent, /^Possibly requested.*could be the middle of another message/);
  data.series.at(-1).operation = 'write';
  await ui.press('Show timeline');
  assert.match(ui.root.textContent, /Invalid timeline point/);
});

function evidence(row, model) {
  const span = {type: 'span', sha256: 'span', frame: '5', member: 0, packet_offset: 1, length: 2};
  return {snapshot, key: row.analysis_key, inputs: {session: row.session}, bundles: [{
    bundle_sha256: row.bundle_sha256, snapshot_sha256: row.analysis_key,
    references: [span, ...[...row.references, model.reference, ...model.field_references].map(sha256 => ({sha256}))],
    fields: [{reference: model.field_references[0], name: 'register_u16', witnesses: ['span']}],
    observations: [], packets: [{frame: '5', member: 0, hex: '0007d000'}]
  }]};
}

test('a point drills into its pinned job, highlights only the observed word and rejects a different pin', async () => {
  const row = sample.rows[0];
  const result = evidence(row, sample.interpretations.find(m => m.row_id === row.id));
  const ui = setup(sample, op => op === 'timeline' ? sample : result);
  await ui.press('Show timeline');
  await ui.click(ui.find(n => n.attrs['data-point'] === row.id));
  await ui.press('Show cited bytes');
  assert.deepEqual(ui.requests.at(-1), ['open-job', {snapshot, key: row.analysis_key, session: row.session}]);
  const marked = () => ui.nodes().filter(n => n.tag === 'mark').map(n => n.textContent);
  assert.deepEqual(marked(), ['07', 'd0']);
  result.bundles[0].snapshot_sha256 = snapshot;
  await ui.press('Show cited bytes');
  assert.deepEqual(marked(), []);
  assert.match(ui.root.textContent, /does not match this timeline point/);
});

test('a point of a long connection names the part that its replay is of', async () => {
  const part = {first: '1220', last: '2435'}, [row] = sample.rows;
  const data = {...sample, rows: [{...row, part}, ...sample.rows.slice(1)]};
  const ui = setup(data, op => op === 'timeline' ? data : evidence(row, sample.interpretations[0]));
  await ui.press('Show timeline');
  await ui.click(ui.find(n => n.attrs['data-point'] === row.id));
  await ui.press('Show cited bytes');
  assert.deepEqual(ui.requests.at(-1),
    ['open-job', {snapshot, key: row.analysis_key, session: row.session, part}]);
  await ui.press('Inspect session');
  assert.deepEqual(ui.sessions, [{snapshot, input: row.input, session: row.session, part}]);
});

test('the device and the times go to the service exactly and changes invalidate pending results and retained controls', async () => {
  let resolve;
  const pending = new Promise(done => { resolve = done; });
  const ui = setup(sample, () => pending);
  ui.control('unit', '1');
  ui.control('address', '100');
  ui.control('space', 'holding_register');
  ui.control('function', '6');
  const time_ns = ['1700000000000000001', '1700000000000000002'];
  ui.control('device', ' 192.0.2.10 ');
  ui.control('start', '2023-11-14 22:13:20.000000001');
  ui.control('end', '2023-11-14 22:13:20.000000002 UTC');
  const old = ui.press('Show timeline');
  assert.deepEqual(ui.requests[0][1], {snapshot, selector: {time_ns, address: 100, unit_id: 1, space: 'holding_register',
    server: {address: '192.0.2.10', port: 502}},
    filters: {functions: [6]}, bin_ns: 1000000000});
  ui.control('address', '65536');
  resolve(sample);
  await old;
  assert.doesNotMatch(ui.root.textContent, /Time bins/);
  await ui.press('Show timeline');
  assert.equal(ui.requests.length, 1);
  assert.match(ui.root.textContent, /Invalid address/);
  const control = ui.find(n => n.tag === 'button' && n.textContent === 'Show timeline');
  ui.adopt(null, []);
  await ui.click(control);
  assert.equal(ui.requests.length, 1);
  assert.equal(ui.root.textContent, '');
});

test('long connections that were not read are named, and too much for a timeline is explained', async () => {
  const {session, input} = sample.rows[0];
  const ui = setup({...sample, omitted: [{input, session, reason: 'no_modbus_sign'}]});
  await ui.press('Show timeline');
  assert.match(ui.root.textContent, /Long connections without a sign of Modbus, not read · 1/);
  assert.doesNotMatch(ui.root.textContent, /DNP3/);
  await ui.press(session);
  assert.deepEqual(ui.sessions, [{snapshot, input, session}]);
  const other = setup({...sample, omitted: [{input, session, reason: 'not_modbus'}]});
  await other.press('Show timeline');
  assert.match(other.root.textContent, /Connections of DNP3 or IEC 104, by their messages or their ports. A timeline has no values of them · 1/);
  assert.doesNotMatch(other.root.textContent, /without a sign of Modbus/);
  const failed = setup(null, () => { throw Error('timeline_limit · replays'); });
  await failed.press('Show timeline');
  assert.match(failed.root.textContent, /too much for one timeline. Choose a device or a shorter time/);
});

test('a timeline of a capture with too many connections says what its intervals cover', async () => {
  const [first, ...rest] = sample.inputs;
  const ui = setup({...sample, edges: {}, inputs: [{...first, limit: 'scopes'}, ...rest]});
  await ui.press('Show timeline');
  assert.match(ui.root.textContent, /too large for one. The coverage intervals are those of the connections in this timeline/);
  const plain = setup(sample);
  await plain.press('Show timeline');
  assert.doesNotMatch(plain.root.textContent, /too large for one/);
});

test('large series use bounded chart pages and a bin links to its original observations', async () => {
  const data = structuredClone(sample);
  const curve = data.series[0];
  const model = data.interpretations.find(m => m.row_id === curve.points[0]);
  data.rows = Array.from({length: 101}, (_, i) => ({...sample.rows[0], id: 'id' + i,
    time: {...sample.rows[0].time, unix_ns: String(1700000000000000000n + BigInt(i))}}));
  data.interpretations = data.rows.map(r => ({...model, row_id: r.id}));
  curve.points = data.rows.map(r => r.id);
  curve.bins = [{count: 101, start_ns: '1700000000000000000', first: 'id0', min: 'id0',
    max: 'id0', last: 'id100', rows: curve.points}];
  data.series = [curve];
  data.history = [];
  const ui = setup(data);
  await ui.press('Show timeline');
  const marks = () => ui.nodes().filter(n => n.tag === 'circle');
  assert.equal(marks().length, 96);
  assert.notEqual(marks()[0].attrs.cx, marks()[1].attrs.cx);
  await ui.press('Next →');
  assert.equal(marks().length, 5);
  await ui.click(ui.find(n => n.attrs['data-link'] === 'id100'));
  assert.ok(ui.find(n => n.attrs['data-selected'] === 'id100'));
});

test('a report that lacks a damaged capture says so above what it has', async () => {
  const lacking = JSON.parse(readFileSync(new URL(
    '../../tools/tests/fixtures/schema_samples/process-timeline.v2.json', import.meta.url)));
  const {press, root} = setup(lacking);
  await press('Show timeline');
  assert.ok(root.textContent.includes('tap is damaged, so its traffic is not here.'), root.textContent);
  assert.ok(root.textContent.includes('tap: 3 files not checked since they changed'), root.textContent);
  assert.ok(!root.textContent.includes('Unexpected timeline schema'));
});

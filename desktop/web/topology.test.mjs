// DOM model only. There is no browser layout or screenshot assertion here.
import assert from 'node:assert/strict';
import test from 'node:test';
import {Element, mountPanel, page, walk} from './dom-harness.test.mjs';
import {devicePanel, topologyPanel} from './topology.mjs';

const pin = 'a'.repeat(64), input = 'b'.repeat(64), session = 'c'.repeat(64);
const link = {snapshot: pin, input, session};

function example(n = 2, m = 1) {
  const nodes = Array.from({length: n}, (_, i) => ({
    kind: 'observed_endpoint', id: i.toString(16).padStart(64, '0'),
    address: '192.0.2.' + (i + 1), capture_point: 'alpha',
    scope: {section: 0, interface: 7, vlans: [10], tunnel_path: [], link_interface: null},
    services: [{transport: 'tcp', port: 502, unit_id: i + 1, id: 'e'.repeat(64)}],
    coverage: 'observed', label: {name: '<pump>', aliases: ['P'], roles: ['display']}
  }));
  const edges = Array.from({length: m}, (_, i) => {
    const id = (i + 1000).toString(16).padStart(64, '0');
    return {id, input, a: nodes[i % n].id, b: nodes[(i + 1) % n].id, transport: 'tcp',
      sessions: 2, packets: {a_to_b: 6, b_to_a: 4}, initiator: nodes[i % n].id,
      initiator_basis: 'first_observed_sender', protocol: 'modbus', protocol_basis: 'decoded',
      link: {snapshot: pin, edge: id, filters: {}, contributions_sha256: 'd'.repeat(64)}};
  });
  return {schema: 'pcap-evidence.topology-export.v1', snapshot: pin, nodes, edges,
    sessions: [], rows: [], next_offset: null, page_size: 12, unknown_time: 1,
    overflow: {nodes: 5000 - n, edges: 5000 - m, sessions: 50000 - 2 * m}};
}

function setup(t, reply) {
  const {document} = page();
  document.createElementNS = (ns, tag) => {
    assert.equal(ns, 'http://www.w3.org/2000/svg');
    return new Element(tag);
  };
  const original = {Node: globalThis.Node, document: globalThis.document};
  Object.assign(globalThis, {Node: Element, document});
  t.after(() => {
    for (const [k, value] of Object.entries(original)) {
      if (value === undefined) delete globalThis[k];
      else globalThis[k] = value;
    }
  });
  const calls = [], inspections = [];
  const ui = topologyPanel({current() {}, openSession: item => inspections.push(item),
    request(op, args, guard) { guard(); calls.push([op, args]); return reply(op, args); }});
  ui.adopt(pin, [{input}]);
  const all = () => walk(ui.root);
  function find(text) {
    const match = all().find(e => e.tag === 'button' && e.textContent === text);
    assert.ok(match, 'Missing button ' + text);
    return match.events.get('click')[0];
  }
  function edit(name, value) {
    const control = all().find(e => e.attrs.id === 'ws-graph-' + name);
    control.value = value;
    for (const handler of control.events.get('input')) handler();
  }
  return {ui, all, edit, find, calls, inspections, click: text => find(text)()};
}

test('topology draws a deterministic bounded subset and reports the complete overflow', async t => {
  let data = example(24, 32);
  const x = setup(t, () => data);
  await x.click('Show topology');
  assert.deepEqual(x.calls[0], ['topology', {snapshot: pin, max_nodes: 24, max_edges: 32, page_size: 12}]);
  const drawing = () => x.all().filter(e => e.tag === 'path' || e.tag === 'g').map(e => e.attrs);
  const first = drawing();
  assert.equal(first.filter(e => e['data-endpoint']).length, 24);
  assert.equal(first.filter(e => e['data-edge']).length, 32);
  assert.match(x.ui.root.textContent, /4968 more edges · 49936 sessions · 4976 more nodes/);
  assert.equal(x.all().filter(e => e.tag === 'button' && e.textContent === '2 sessions').length, 6);
  assert.doesNotMatch(x.ui.root.textContent, /too large to check for lost packets/);
  data.quality = {[input]: null};
  await x.click('Show topology');
  assert.deepEqual(drawing(), first);
  assert.match(x.ui.root.textContent, /too large to check for lost packets/);
  for (data of [example(25, 32), example(24, 33)]) {
    await x.click('Show topology');
    assert.match(x.ui.root.textContent, /Invalid topology page/);
    assert.deepEqual(drawing(), []);
  }
});

test('topology filters keep every digit of a time and drill through pinned sessions to checked rows', async t => {
  const data = example(), analysis_key = '1'.repeat(64), reference = '2'.repeat(64);
  const item = {session, analysis_key, bundle_sha256: '3'.repeat(64), value_reference: reference,
    operation: 'write', space: 'holding_register', address: 5, unit_id: 1, value: 23};
  const x = setup(t, (op, args) => {
    if (op === 'evidence') return {snapshot: pin, link, results: [
      {reference, basis: 'source_records', outcome: 'verified', reason: 'match'}
    ]};
    if (args.link) return {...data, rows: [item]};
    if (args.edge || args.list_unknown) return {...data, sessions: [{link, analysis_key}]};
    return data;
  });
  const bounds = ['1700000000000000000', '1700000000000000001'];
  x.edit('start', '1700000000000000000');
  x.edit('protocol', 'modbus');
  await x.click('Show topology');
  assert.equal(x.calls.length, 0);
  assert.match(x.ui.root.textContent, /Enter times in UTC/);
  x.edit('start', '2023-11-14 22:13:20');
  x.edit('end', '2023-11-14 22:13:20.000000001');
  await x.click('Show topology');
  assert.deepEqual(x.calls[0][1].time_ns, bounds);
  assert.equal(x.calls[0][1].protocol, 'modbus');
  assert.match(x.ui.root.textContent, /192\.0\.2\.1 · alpha · IF 7 · VLAN 10 · <pump>/);
  assert.match(x.ui.root.textContent, /TCP · 502 · Unit 1/);
  assert.equal(x.all().some(n => n.tag === 'pump'), false);
  await x.click('Unknown time · 1');
  assert.ok(x.calls.at(-1)[1].list_unknown);
  await x.click('2 sessions');
  assert.deepEqual(x.calls.at(-1)[1].edge, data.edges[0].link);
  await x.click('Inspect session');
  assert.deepEqual(x.inspections, [link]);
  await x.click('Transaction rows');
  assert.deepEqual(x.calls.at(-1)[1].link, link);
  await x.click('Check value evidence');
  assert.deepEqual(x.calls.at(-1), ['evidence', {snapshot: pin, link, analysis_key,
    bundle_sha256: item.bundle_sha256, references: [reference],
    bases: ['source_records', 'reproduced_derivation']}]);
  assert.match(x.ui.root.textContent, /source_records · verified · match/);
});

test('the transactions of a connection that is too long for one replay name its parts', async t => {
  const data = example(), part = {first: '1220', last: '2435'};
  const item = {session, part, analysis_key: '1'.repeat(64), bundle_sha256: '3'.repeat(64),
    value_reference: '2'.repeat(64), operation: 'read', space: 'holding_register', address: 5, unit_id: 1, value: 23};
  const x = setup(t, (op, args) => op === 'evidence' ? {snapshot: pin, link: {...link, part}, results: []}
    : args.link ? {...data, rows: [item]}
      : args.edge ? {...data, sessions: [{link, analysis_key: null, parts: 3}]} : data);
  await x.click('Show topology');
  await x.click('2 sessions');
  await x.click('Transaction rows');
  assert.deepEqual(x.calls.at(-1)[1].link, link);
  await x.click('Check value evidence');
  assert.deepEqual(x.calls.at(-1)[1].link, {...link, part});
});

test('topology distinguishes uncertain coverage and drops superseded replies and controls', async t => {
  const data = example(3, 1);
  data.nodes[2].coverage = 'not observed, coverage unknown';
  let pending;
  const x = setup(t, () => pending ?? data);
  await x.click('Show topology');
  assert.match(x.ui.root.textContent, /not observed, coverage unknown/);
  assert.doesNotMatch(x.ui.root.textContent, /disconnected/);
  const select = x.find('2 sessions');
  let resume;
  pending = new Promise(resolve => { resume = resolve; });
  const old = select();
  x.ui.adopt('d'.repeat(64), [{input}]);
  resume({...data, sessions: [{link}]});
  await old;
  await select();
  assert.equal(x.calls.length, 2);
  assert.doesNotMatch(x.ui.root.textContent, /Contributing sessions|192\.0\.2\./);
  pending = null;
  await x.click('Show topology');
  assert.match(x.ui.root.textContent, /snapshot_mismatch/);
  x.ui.adopt(null, []);
  assert.equal(x.ui.root.textContent, '');
});

test('a device can be named, renamed and cleared without touching other names', async () => {
  const [a, b] = ['1', '2'].map(n => n.repeat(64));
  const node = (endpoint, address) => ({endpoint, address, capture_point: 'alpha', sessions: 2, services: [502],
    scope: {section: 0, interface: 0, link_interface: null, vlans: [10], tunnel_path: []}});
  const other = {endpoint: b, name: 'HMI', aliases: [], roles: ['display']};
  const asset = {id: '3'.repeat(64), name: 'Skid'};
  let held = {labels: [other], assets: [asset]}, version = 0;
  const ui = mountPanel(devicePanel, pin, (op, args) => {
    if (op === 'endpoints') {
      return {snapshot: args.snapshot, total: 9, endpoints: [node(a, '192.0.2.2'), node(b, '192.0.2.1')], annotations: held};
    }
    held = {labels: args.labels, assets: args.assets};
    return {snapshot: String(++version).repeat(64)};
  });
  assert.equal(ui.sent.length, 0);
  await ui.press('List devices');
  assert.match(ui.text(), /2 of 9 endpoints listed.*192\.0\.2\.2 alpha · IF 0 · VLAN 10 · 2 sessions · Contacted on TCP 502/);
  const field = (label, i) => ui.all().filter(n => n.tag === 'label' && n.textContent === label)[i].children.at(-1);
  field('Name', 0).value = 'PLC-1';
  field('Other names · separate with commas', 0).value = 'pump, skid pump, pump';
  await ui.press('Save name', 0);
  const named = {endpoint: a, name: 'PLC-1', aliases: ['pump', 'skid pump'], roles: []};
  assert.deepEqual(ui.sent[1], ['annotate', {snapshot: pin, labels: [other, named], assets: [asset]}]);
  assert.deepEqual(ui.adopted, ['1'.repeat(64)]);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(field('Name', 0).value, 'PLC-1');
  field('Name', 1).value = 'Operator station';
  await ui.press('Save name', 1);
  assert.deepEqual(held.labels, [named, {...other, name: 'Operator station'}]);
  await new Promise(resolve => setImmediate(resolve));
  field('Name', 0).value = '';
  await ui.press('Save name', 0);
  assert.match(ui.text(), /Enter a name as well as the other names/);
  field('Other names · separate with commas', 0).value = '';
  await ui.press('Save name', 0);
  assert.deepEqual(held.labels, [{...other, name: 'Operator station'}]);
});

test('a name of a device that is not in the captures is kept, and can be removed', async () => {
  const [a, b] = ['1', '2'].map(n => n.repeat(64));
  const gone = {endpoint: b, name: 'Old pump', aliases: [], roles: []};
  const node = {endpoint: a, address: '192.0.2.2', capture_point: 'alpha', sessions: 2, services: [],
    scope: {section: 0, interface: 0, link_interface: null, vlans: [], tunnel_path: []}};
  let labels = [gone];
  const ui = mountPanel(devicePanel, pin, (op, args) => {
    if (op === 'endpoints') return {snapshot: args.snapshot, total: 1, endpoints: [node], annotations: {labels, assets: []}};
    labels = args.labels;
    return {snapshot: '9'.repeat(64)};
  });
  await ui.press('List devices');
  assert.match(ui.text(), /Names of devices that are not in these captures · 1Old pump/);
  ui.all().filter(n => n.tag === 'label' && n.textContent === 'Name')[0].children.at(-1).value = 'PLC-1';
  await ui.press('Save name', 0);
  assert.deepEqual(labels.map(label => label.name), ['Old pump', 'PLC-1']);
  await new Promise(resolve => setImmediate(resolve));
  await ui.press('Remove name', 0);
  assert.deepEqual(labels.map(label => label.name), ['PLC-1']);
  await new Promise(resolve => setImmediate(resolve));
  assert.doesNotMatch(ui.text(), /not in these captures/);
});

test('a topology that lacks a damaged capture says so above what it has', async t => {
  const damaged_inputs = [{input, capture_point: 'tap', state: 'corrupt', files: [], file_count: 1}];
  const x = setup(t, () => ({...example(2, 1), schema: 'pcap-evidence.topology-export.v2', damaged_inputs}));
  await x.click('Show topology');
  assert.match(x.ui.root.textContent, /tap is damaged, so its traffic is not here\./);
  assert.equal(x.all().filter(e => e.attrs['data-endpoint']).length, 2);
});

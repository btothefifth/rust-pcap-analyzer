import test from 'node:test';
import assert from 'node:assert/strict';
import {harness, status, walk} from './dom-harness.test.mjs';

function splitEvent() {
  return {
    sequence: '12', kind: 'protocol.message', protocol: 'enip_cip', status: 'candidate',
    evidence: {
      packets: [{frame: '8'}, {frame: '9'}], byte_length: '9',
      spans: [
        {frame: '9', packet_start: '300', start: '0', end: '3'},
        {frame: '8', packet_start: '254', start: '3', end: '7'},
        {frame: '9', packet_start: '311', start: '7', end: '9'}
      ]
    },
    data: {
      decoder_version: 'product-framing/3', consumed: '9',
      fields: {command: '18446744073709551615', services: [{code: 42}], empty: ''},
      field_ranges: [
        {name: 'command', start: '1', end: '8'},
        {name: 'services', start: '0', end: '1'},
        {name: 'empty', start: '0', end: '0'}
      ]
    }
  };
}

async function fieldInspector(event, load) {
  const requests = [];
  const ui = harness(async (path, args) => {
    requests.push({path, ...args});
    if (path === 'event') return {event, parents: [], children: [], spans: []};
    if (path === 'status') return status('complete');
    if (path === 'query') return {rows: [], has_more: false, next: '0'};
    assert.equal(path, 'packet');
    assert.equal(args.count, 256);
    if (load) await load(args);
    const length = Math.min(256, 320 - args.start);
    const hex = Array.from({length}, (_, i) =>
      ((args.start + i) % 256).toString(16).padStart(2, '0')).join('');
    return {hex, source_start: '1000', captured_length: '320'};
  });
  await ui.run("selectJob('A'); inspect('12')");
  const nodes = () => walk(ui.roots.get('inspector'));
  const find = label => nodes().find(n => n.attrs['aria-label'] === label);
  const marks = () => nodes().filter(n => n.tag === 'mark').map(n => n.textContent.trim());
  return {ui, find, nodes, marks, requests};
}

test('event inspector follows all field contributions across frames and byte pages', async () => {
  const {ui, find, marks, requests} = await fieldInspector(splitEvent());
  await ui.click(find('Show bytes for fields.command'));
  assert.equal(requests.at(-1).frame, '9');
  assert.equal(requests.at(-1).start, 256);
  assert.deepEqual(marks(), ['2d', '2e', '37']);
  await ui.click(ui.button('inspector', 'Field · Frame 8'));
  assert.deepEqual(marks(), ['fe', 'ff']);
  await ui.click(ui.button('inspector', 'More bytes →'));
  assert.deepEqual(marks(), ['00', '01']);
  await ui.click(find('Show bytes for fields.services'));
  assert.deepEqual(marks(), ['2c']);
  assert.equal(find('Show bytes for fields.services.0.code'), undefined);
  assert.equal(find('Show bytes for fields.empty'), undefined);
  assert.equal(ui.roots.get('notice').textContent, '');
});

test('filter pivots send exact strings, booleans and array paths with a fresh cursor', async () => {
  const event = splitEvent();
  event.data.questions = [{name: 'A&B.example', answer: false}];
  const {ui, find, requests} = await fieldInspector(event);
  for (const [path, value] of [
    ['questions.0.name', 'A&B.example'], ['questions.0.answer', 'false'],
    ['fields.command', '18446744073709551615'], ['fields.services.0.code', '42']
  ]) {
    ui.run("S.after='42'; S.history=['0']");
    await ui.click(find('Filter by ' + path + ' = ' + value));
    const query = requests.at(-1);
    assert.equal(query.path, 'query');
    assert.equal(query.protocol, event.protocol);
    assert.equal(query.field, path);
    assert.equal(query.op, 'eq');
    assert.equal(query.value, value);
    assert.equal(query.after, '0');
    assert.equal(ui.run('S.history.length'), 0);
    assert.equal(ui.roots.get('notice').textContent, '');
  }
});

test('generic preview bounds traversal and omits unsafe filters and invalid links', async () => {
  const event = splitEvent();
  event.evidence.spans[1].start = '4';
  event.data = {...event.data, unsafe: 2 ** 53, fraction: 1.5, missing: null,
    'literal.dot': 'a', long: 'b'.repeat(129), nested: {a: {b: {c: {d: {e: {f: {g: {h: 'too deep'}}}}}}}},
    many: Array.from({length: 200}, (_, i) => i)};
  const {nodes, ui} = await fieldInspector(event);
  assert.equal(nodes().filter(n => n.className === 'decoded-row').length, 128);
  const labels = nodes().map(n => n.attrs['aria-label']).filter(Boolean);
  assert.ok(!labels.some(s => s.startsWith('Show bytes')));
  assert.ok(!labels.some(s => /^Filter by (unsafe|fraction|missing|literal|long|nested|field_ranges)/.test(s)));
  assert.match(ui.roots.get('inspector').textContent, /Preview limited to 128 fields/);
  assert.match(ui.roots.get('inspector').textContent, /Message spans do not cover/);
});

test('late byte replies and retained field actions respect inspection bindings', async () => {
  let release;
  const delay = new Promise(resolve => { release = resolve; });
  const {ui, find, requests, marks} = await fieldInspector(splitEvent(), args =>
    args.frame === '9' ? delay : undefined);
  const oldBytes = find('Show bytes for fields.command');
  const oldFilter = find('Filter by fields.services.0.code = 42');
  const pending = ui.click(oldBytes);
  await ui.click(ui.button('inspector', 'Frame 8'));
  release();
  await pending;
  assert.deepEqual(marks(), ['fe', 'ff']);
  ui.run("selectJob('B')");
  const before = requests.length;
  await ui.click(oldFilter);
  await ui.click(oldBytes);
  assert.equal(requests.length, before);
  assert.equal(ui.roots.get('notice').textContent, '');
});

test('known network fields resolve via their reported path and selection can be cleared', async () => {
  const event = splitEvent();
  event.kind = 'network.observed';
  event.protocol = 'icmpv6';
  event.data = {metadata: {neighbor_discovery: {
    status: 'framed', flags: '64', field_ranges: [{name: 'flags', start: '1', end: '2'}]
  }}};
  const {ui, find, marks} = await fieldInspector(event);
  await ui.click(find('Show bytes for metadata.neighbor_discovery.flags'));
  assert.deepEqual(marks(), ['2d']);
  await ui.click(ui.button('inspector', 'Clear field selection'));
  assert.deepEqual(marks(), ['2c', '2d', '2e', '37', '38']);
});

test('unknown decoders and out-of-frame selections never suggest exact byte matches', async () => {
  const next = splitEvent();
  next.data.decoder_version = 'product-framing/999';
  const unknown = await fieldInspector(next);
  assert.equal(unknown.find('Show bytes for fields.command'), undefined);
  assert.ok(unknown.find('Filter by fields.command = 18446744073709551615'));
  const event = splitEvent();
  event.evidence.spans[2].packet_start = '320';
  const {ui, find, marks} = await fieldInspector(event);
  await ui.click(find('Show bytes for fields.command'));
  assert.match(ui.roots.get('notice').textContent, /outside the captured frame/);
  assert.deepEqual(marks(), ['fe', 'ff']);
});

test('embedded MMS result ranges select the reported child at the outer origin', async () => {
  // Mirrors iso/mms.rs: the item is [22,25) and only its last byte is the value.
  const event = splitEvent();
  event.protocol = 'mms';
  event.evidence = {
    packets: [{frame: '9'}, {frame: '8'}], byte_length: '25',
    spans: [
      {frame: '9', packet_start: '54', start: '0', end: '24'},
      {frame: '8', packet_start: '43', start: '24', end: '25'}
    ]
  };
  event.data = {
    decoder_version: 'product-framing/3', consumed: '25',
    fields: {mms_results: [{
      start: 22, end: 25, value: 43, label: 'observed',
      field_ranges: [{name: 'value', start: 24, end: 25}]
    }]},
    field_ranges: [{name: 'mms_results', start: '22', end: '25'}]
  };
  const {ui, find, marks, requests, nodes} = await fieldInspector(event);
  await ui.click(find('Show bytes for fields.mms_results'));
  assert.deepEqual(marks(), ['4c', '4d']);
  await ui.click(find('Show bytes for fields.mms_results.0.value'));
  assert.equal(requests.at(-1).frame, '8');
  assert.deepEqual(marks(), ['2b']);
  assert.equal(find('Show bytes for fields.mms_results.0.label'), undefined);
  assert.ok(find('Filter by fields.mms_results.0.value = 43'));
  const rows = nodes().filter(n => n.className === 'decoded-row');
  assert.ok(!rows.some(n => /field_ranges|\.0\.(start|end)/.test(n.textContent)));
  assert.equal(ui.roots.get('notice').textContent, '');
});

test('split fields are selectable at the span limit and suppressed when either frame exceeds it', async () => {
  for (const [size, first] of [[1024, true], [1025, true], [1025, false]]) {
    const event = splitEvent();
    const frames = Array(size).fill('2');
    if (first) frames.push('3');
    else frames.unshift('3');
    const length = String(frames.length);
    event.evidence = {
      packets: [{frame: '3'}], byte_length: length,
      spans: frames.map((frame, i) => ({
        frame, packet_start: String(frame === '3' ? 17 : i), start: String(i), end: String(i + 1)
      }))
    };
    event.data = {
      decoder_version: 'product-framing/3', consumed: length, fields: {command: '7'},
      field_ranges: [{name: 'command', start: '0', end: length}]
    };
    const {ui, find} = await fieldInspector(event);
    if (size === 1024) {
      assert.ok(find('Show bytes for fields.command'));
    } else {
      assert.equal(find('Show bytes for fields.command'), undefined);
      assert.match(ui.roots.get('inspector').textContent, /1,024 spans per frame/);
      assert.match(ui.roots.get('inspector').textContent, /mapping is incomplete/);
    }
    assert.ok(find('Filter by fields.command = 7'));
  }
});

test('nested ranges stay inside their item and share the total range budget', async () => {
  const event = splitEvent();
  const row = event.data.fields.services[0];
  Object.assign(row, {start: '0', end: '1', field_ranges: [{name: 'code', start: '0', end: '2'}]});
  const invalid = await fieldInspector(event);
  assert.equal(invalid.find('Show bytes for fields.services.0.code'), undefined);
  assert.match(invalid.ui.roots.get('inspector').textContent, /outside its item/);

  row.field_ranges[0].end = '1';
  const ranges = event.data.field_ranges;
  while (ranges.length < 511) ranges.push({name: 'empty', start: '0', end: '0'});
  const exact = await fieldInspector(event);
  assert.ok(exact.find('Show bytes for fields.services.0.code'));
  ranges.push({name: 'empty', start: '0', end: '0'});
  const excess = await fieldInspector(event);
  assert.equal(excess.find('Show bytes for fields.services.0.code'), undefined);
  assert.equal(excess.find('Show bytes for fields.command'), undefined);
  assert.match(excess.ui.roots.get('inspector').textContent, /512 reported ranges/);
});

// DOM model only. tools/tests/test_point_rows.py runs the same searches on a capture.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {mountPanel, walk} from './dom-harness.test.mjs';
import {pointPanel} from './point-search.mjs';

const read = path => JSON.parse(readFileSync(new URL('../../' + path, import.meta.url)));
const {directory} = read('tools/tests/fixtures/register_search_queries.json');
const {searches} = read('tools/tests/fixtures/point_search_queries.json');
const sample = read('tools/tests/fixtures/schema_samples/point-row.v2.json');
const {properties} = read('docs/schemas/point-row.v2.schema.json');
const pin = 'a'.repeat(64);

function result(rows, changes = {}) {
  const {counts, ...rest} = changes;
  return {snapshot: pin, rows, maps: [], next_cursor: null, exhausted: [], reasons: [], missing_members: [], no_reply: [],
    ...rest, counts: {candidates: 2, evaluated: 2, matched: rows.length, verified_pairs: 0,
      candidate_pairs: 0, ambiguous_pairs: 0, pending: 0, unavailable: 0,
      stale_excluded: 0, time_unknown: 0, evaluated_with_undecoded_regions: 0, unknown_predicate: 0, ...counts}};
}

function form(reply) {
  return mountPanel(pointPanel, pin, (op, args) => op === 'endpoints' ? {snapshot: pin, ...directory} : reply(args));
}

async function shown(changes) {
  const ui = form(() => result([{...sample, ...changes}]));
  await ui.press('Search');
  return ui.all().find(n => n.className === 'register-row');
}

test('the form sends the searches that the workspace test runs on a capture', async () => {
  for (const {form: values, sent} of searches) {
    const ui = form(() => result([]));
    for (const [key, value] of Object.entries(values)) ui.fill('ws-point-' + key, value);
    await ui.press('Search');
    const [op, args] = ui.sent.at(-1);
    assert.equal(op, 'search-transactions');
    const {relation, selector, where, ...rest} = args;
    assert.deepEqual({relation, selector, where}, sent, JSON.stringify(values));
    assert.deepEqual(rest, {snapshot: pin, mode: 'available', order: 'time', page_size: 25,
      include_quality: false, include_sessions: false, limits: {candidates: 4096, rows: 16384}});
  }
});

test('the form offers each word of a row, and each has a text', async () => {
  const ui = form(() => assert.fail('sent'));
  for (const key of ['protocol', 'operation', 'kind', 'outcome']) {
    const [any, ...offered] = walk(ui.panel.root).find(n => n.attrs.id === 'ws-point-' + key).options;
    assert.equal(any.value, '');
    // Without a reply is one question, whether the connection ended or not.
    const both = key === 'outcome' ? ['no_reply'] : [];
    assert.deepEqual(offered.map(n => n.value).sort(), [...properties[key].enum, ...both].sort());
    for (const value of properties[key].enum) {
      assert.doesNotMatch((await shown({[key]: value})).textContent, /undefined|null|_/);
    }
  }
});

test('a row says when, what, who and the outcome, and opens its own evidence', async () => {
  const ui = form(() => result([sample]));
  await ui.press('Search');
  const row = ui.all().find(n => n.className === 'register-row');
  assert.match(row.textContent, new RegExp('^2023-11-14 22:13:22[\\d.]* UTCReport · Analog input 7 = 1\\.1' +
    '192\\.0\\.2\\.2 → 192\\.0\\.2\\.1 · DNP3 · Station 10 · Type g30v5 · Function 129Answered'));
  await ui.press('Show evidence');
  assert.deepEqual(ui.opened, [sample]);
  const {mode, ...query} = ui.sent.at(-1)[1];
  assert.deepEqual(ui.searches, [{operation: 'search-transactions', ...query}]);
});

test('a value is shown as the message has it, with its meaning if the protocol gives one', async () => {
  const iec = {protocol: 'iec104', function: 3};
  const plain = {item: 'point', point: 5, last_point: 5, quality: null};
  for (const [changes, expected] of [
    [{kind: 'binary_input', type: 'g1v2', value: '1', value_type: 'boolean'}, 'Report · Binary input 5 = 1 (on)'],
    [{kind: 'binary_input', type: '20', value: '32769', value_type: 'unsigned', ...iec}, 'Report · Binary input 5 = 32769'],
    [{kind: 'double_bit_input', type: 'g3v2', value: '1', value_type: 'unsigned'}, 'Report · Double-bit input 5 = 1 (off)'],
    [{kind: 'binary_command', operation: 'command', type: 'g12v1', value: '65', value_type: 'control_code'},
      'Command · Binary command 5 = 65 (pulse on, close)'],
    [{kind: 'binary_command', operation: 'select', type: 'g12v1', value: '3', value_type: 'control_code'},
      'Select · Binary command 5 = 3 (latch on)'],
    [{kind: 'binary_command', operation: 'command', type: '46', value: '2', value_type: 'unsigned', ...iec},
      'Command · Binary command 5 = 2 (on)'],
    [{kind: 'binary_command', operation: 'command', type: '47', value: '1', value_type: 'unsigned', ...iec},
      'Command · Binary command 5 = 1 (one step lower)'],
    [{kind: 'binary_command', operation: 'command', type: '46', value: '3', value_type: 'unsigned', ...iec},
      'Command · Binary command 5 = 3'],
    [{kind: 'analog_input', type: '9', value: '-0.5', value_type: 'normalized', ...iec},
      'Report · Analog input 5 = -0.5 of the full range'],
    [{kind: 'analog_input', type: '13', value: null, value_type: 'float32', ...iec},
      'Report · Analog input 5 = not a finite number'],
    [{kind: 'octets', type: 'g110v4', value: null, value_type: 'octets'}, 'Report · Octet string 5 = bytes, see the evidence'],
    [{kind: 'analog_input', operation: 'read', type: 'g30v0', item: 'range', point: 2, last_point: 9, value: null,
      value_type: null}, 'Read · Analog inputs 2 to 9'],
    [{kind: 'analog_input', operation: 'read', type: 'g30v0', item: 'range', point: null, last_point: null, value: null,
      value_type: null}, 'Read · Analog inputs'],
    [{kind: 'class', operation: 'read', type: 'g60v2', item: 'range', point: null, last_point: null, value: null,
      value_type: null}, 'Read · Class 1 data'],
    [{kind: 'message', operation: 'confirm', type: null, item: 'message', point: null, last_point: null, value: null,
      value_type: null}, 'Confirm · No point'],
    [{kind: 'message', operation: 'other', type: null, item: 'message', point: null, last_point: null, value: null,
      value_type: null, function: 13}, 'Cold restart'],
    [{kind: 'counter', operation: 'other', type: 'g20v0', item: 'range', point: 1, last_point: 5, value: null,
      value_type: null, function: 7}, 'Freeze · Counters 1 to 5'],
    [{kind: 'link', operation: 'other', type: 'U', item: 'message', point: null, last_point: null, value: null,
      value_type: null, ...iec, function: 7}, 'Start of data transfer']
  ]) {
    const row = await shown({...plain, ...changes});
    assert.equal(walk(row).find(n => n.tag === 'strong').textContent, expected);
  }
});

test('a row shows warning flags, the status of a command and the time of the station', async () => {
  for (const [changes, expected] of [
    [{quality: ['comm_lost', 'over_range']}, /comm lost, over range/],
    [{command_status: 4, outcome: 'rejected'}, /Status 4: not supported.*Rejected/],
    [{command_status: 99, outcome: 'rejected'}, /Status 99Rejected|Status 99.*Rejected/],
    [{device_time: {basis: 'utc_ms', value: '1700000000005', invalid: null, summer: null}},
      /Station time 2023-11-14 22:13:20\.005 UTC/],
    [{device_time: {basis: 'relative_ms', value: '17', invalid: null, summer: null}}, /Station time 17 ms after a time/],
    [{device_time: {basis: 'station_clock', value: '2026-05-04T03:02:00.001', invalid: true, summer: true}},
      /Station time 2026-05-04 03:02:00\.001, time zone not stated, summer time, marked as invalid/],
    [{device_time: {basis: 'minute_of_hour', value: '02:00.001', invalid: false, summer: null}},
      /Station time 02:00\.001, minute and second only/],
    [{device_time: {basis: 'station_clock', value: null, invalid: false, summer: false}}, /Station time is not a time/]
  ]) assert.match((await shown(changes)).textContent, expected);
  const good = await shown({command_status: 0});
  assert.doesNotMatch(good.textContent, /Status|Station time/);
});

test('a row says how sure its reply is', async () => {
  for (const [changes, colour, expected] of [
    [{operation: 'command'}, 'observed', /Accepted$/],
    [{}, 'observed', /Answered$/],
    [{outcome: 'reported', association: 'none'}, 'observed', /Reported$/],
    [{outcome: 'rejected', reply: 'rejected'}, 'rejected', /Rejected$/],
    [{operation: 'command', outcome: 'candidate', association: 'candidate'}, 'candidate', /Reply not verified.*Possibly accepted$/],
    [{operation: 'command', outcome: 'candidate', reply: 'unclear', association: 'candidate'}, 'candidate', /Possibly answered$/],
    [{outcome: 'candidate', reply: 'rejected', association: 'candidate', framing: 'candidate'}, 'candidate',
      /Reply not verified · Start of message not verified.*Possibly rejected$/],
    [{outcome: 'unanswered', association: 'none', reply: null}, 'incomplete', /No reply$/],
    [{outcome: 'open', association: 'none', reply: null}, 'incomplete', /No reply yet$/],
    // Words that this page does not know.
    [{outcome: 'a_later_word', association: 'none'}, 'incomplete', /a later word$/],
    [{outcome: 'candidate', reply: 'a_later_word', association: 'candidate'}, 'candidate', /Possibly a later word$/],
    [{outcome: 'candidate', reply: null, association: 'candidate'}, 'candidate', /Possibly unclear$/],
    [{pairing_reason: 'matched_by_order'}, 'observed', /Matched by order/]
  ]) {
    const row = await shown(changes);
    const badge = walk(row).find(n => n.className?.startsWith('badge '));
    assert.equal(badge.className, 'badge ' + colour);
    assert.match(row.textContent.replace(/Show evidence$/, ''), expected);
  }
});

test('an incomplete search says so in words for points, and decodes for them', async () => {
  let decoded = false;
  const waiting = {counts: {candidates: 5, evaluated: 1, pending: 3, unavailable: 1, unknown_predicate: 1,
    evaluated_with_undecoded_regions: 1}, reasons: ['pending', 'no_protocol_sign', 'evidence_references']};
  const ui = form(args => {
    if (args.mode === 'complete') decoded = true;
    return decoded ? result([sample]) : result([], waiting);
  });
  ui.fill('ws-point-port', '4000');
  await ui.press('Search');
  for (const note of [/3 of 5 sessions not decoded yet\. Decode them to include their points/,
    /1 session left out, some are long and show no sign of DNP3 or IEC 104.*enter its TCP port/,
    /1 session with lost packets, or with bytes that could not be read/,
    /1 message could not be compared.*its value is not a number/]) assert.match(ui.text(), note);
  await ui.press('Decode and search again');
  assert.deepEqual(ui.sent.map(([, args]) => [args.mode, args.relation, args.selector]),
    ['available', 'complete', 'available'].map(mode => [mode, 'points', {port: 4000}]));
  assert.match(ui.text(), /1 to 1 of 1, oldest first/);
});

test('an input the search cannot use is explained and sends nothing', async () => {
  for (const [values, expected] of [
    [{device: 'Boiler'}, /No device is named Boiler/],
    [{station: '65536'}, /Station number must be a whole number from 0 to 65535/],
    [{point: '4294967296'}, /Point number must be a whole number from 0 to 4294967295/],
    [{value: '1e3'}, /Value must be a number such as 12, -3 or 0\.25/],
    [{value: '-'}, /Value must be a number/],
    [{until: 'tomorrow'}, /YYYY-MM-DD/]
  ]) {
    const ui = form(() => assert.fail('sent'));
    for (const [key, value] of Object.entries(values)) ui.fill('ws-point-' + key, value);
    await ui.press('Search');
    assert.match(ui.text(), expected);
  }
});

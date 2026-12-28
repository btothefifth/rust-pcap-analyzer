// DOM model only. tools/tests/test_register_search.py runs the same searches on a capture.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {mountPanel, walk} from './dom-harness.test.mjs';
import {PAIRED, SEVERAL, association, doubt, noReplyText} from './pairs.mjs';
import {pointPanel} from './point-search.mjs';
import {registerPanel} from './register-search.mjs';
import {coverageNotes} from './search-panel.mjs';

const {directory, searches} = JSON.parse(readFileSync(new URL(
  '../../tools/tests/fixtures/register_search_queries.json', import.meta.url)));
const pin = 'a'.repeat(64);
const scope = directory.endpoints[0].scope;

function row(n, changes = {}) {
  return {id: String(n).padStart(64, '0'), analysis_key: 'k' + n, bundle_sha256: 'b' + n, session: 's' + n,
    reply: 'accepted', capture_point: 'local', scope, server: {address: '192.0.2.2', port: 502}, unit_id: 1,
    source_function: 6, operation: 'write', space: 'holding_register', address: 100, value: 2500,
    outcome: 'answered', exception_code: null, request_time_ns: '1700000000005000001',
    response_time_ns: null, association: 'verified', framing: 'verified', ...changes};
}

function result(rows, changes = {}) {
  const {counts, ...rest} = changes;
  return {snapshot: pin, rows, maps: [], next_cursor: null, exhausted: [], reasons: [], missing_members: [], no_reply: [],
    ...rest, counts: {candidates: 2, evaluated: 2, matched: rows.length, verified_pairs: rows.length,
      candidate_pairs: 0, ambiguous_pairs: 0, pending: 0, unavailable: 0,
      stale_excluded: 0, time_unknown: 0, evaluated_with_undecoded_regions: 0, unknown_predicate: 0, ...counts}};
}

function form(reply) {
  return mountPanel(registerPanel, pin, (op, args) => op === 'endpoints' ? {snapshot: pin, ...directory} : reply(args));
}

test('the form sends the searches that the workspace test runs on a capture', async () => {
  for (const {form: values, sent} of searches) {
    const ui = form(() => result([]));
    for (const [key, value] of Object.entries(values)) ui.fill('ws-register-' + key, value);
    await ui.press('Search');
    const [op, args] = ui.sent.at(-1);
    assert.equal(op, 'search-transactions');
    const {relation, selector, where, ...rest} = args;
    assert.deepEqual({relation, selector, where}, sent, JSON.stringify(values));
    assert.deepEqual(rest, {snapshot: pin, mode: 'available', order: 'time', page_size: 25,
      include_quality: false, include_sessions: false, limits: {candidates: 4096, rows: 16384}});
  }
});

test('a period is for the message that is chosen, and for a named device then', async () => {
  const [early, late] = [-(2n ** 127n), 2n ** 127n - 1n].map(String);
  const at = '1700000000000000000', device = {address: '192.0.2.2'};
  for (const [panel, id] of [[registerPanel, 'ws-register-'], [pointPanel, 'ws-point-']]) {
    for (const [time, field] of [['', 'time_ns'], ['request', 'request_time_ns'], ['response', 'response_time_ns']]) {
      for (const [side, op, selector] of [['from', '_ge', [at, late]], ['until', '_lt', [early, at]]]) {
        const ui = mountPanel(panel, pin, () => result([], {counts: {parts: 1}}));
        ui.fill(id + side, '2023-11-14 22:13:20');
        if (time) ui.fill(id + 'time', time);
        await ui.press('Search');
        const sent = ui.sent.at(-1)[1];
        assert.deepEqual([sent.selector, sent.where], [{time_ns: selector}, {and: [{[field + op]: at}]}], id + time + side);
        assert.equal(/are in different parts/.test(ui.text()), time !== '', id + time);
        assert.equal(/searched in full/.test(ui.text()), time === '', id + time);
      }
    }
    // Without a period, or a long connection, there is nothing to say.
    for (const [parts, period] of [[1, ''], [0, '2023-11-14 22:13:20']]) {
      const ui = mountPanel(panel, pin, () => result([], {counts: {parts}}));
      ui.fill(id + 'from', period);
      ui.fill(id + 'time', 'request');
      await ui.press('Search');
      assert.match(ui.text(), /searched in full/);
    }
  }
});

test('a row has the time of its message, and names both', async () => {
  const times = {request_time_ns: '1700000000000000000', response_time_ns: '1700000001000000000'};
  const exchange = {operation: 'write', read: null, write: {start: 7, quantity: 1}};
  const rows = [row(1, times), row(2, {...times, operation: 'read'}), row(3, {...times, ...exchange, role: 'request'}),
    row(4, {...times, ...exchange, role: 'response'}), row(5, {...times, response_time_ns: null, operation: 'read'})];
  const ui = form(() => result(rows));
  await ui.press('Search');
  const shown = ui.all().filter(n => n.className === 'register-row').map(n => n.children[0]);
  assert.deepEqual(shown.map(n => n.textContent.slice(11)), ['22:13:20 UTC', '22:13:21 UTC', '22:13:20 UTC', '22:13:21 UTC', 'n']);
  assert.equal(shown[0].attrs.title, 'Request 2023-11-14 22:13:20 UTC · Reply 2023-11-14 22:13:21 UTC');
  assert.equal(shown[4].attrs.title, 'Request 2023-11-14 22:13:20 UTC');
});

test('a late reply has a row of its own, and both say so', async () => {
  const exchange = {operation: 'write', space: 'holding_register', read: null, write: {start: 7, quantity: 1},
    client: {address: '192.0.2.1', port: 42000}};
  const asked = row(2, {...exchange, role: 'request', outcome: 'answered_later', association: 'none'});
  const answered = row(3, {...exchange, role: 'response'});
  const alone = row(4, {...exchange, role: 'response', outcome: 'asked_earlier', association: 'none',
    request_time_ns: null, response_time_ns: '1700000000005000009', write: null});
  const ui = form(() => result([asked, answered, alone]));
  await ui.press('Search');
  const [first, second, third] = ui.text().split('192.0.2.1 → ').slice(1);
  assert.match(first, /Its reply is a row of its own.*Replied much later/);
  assert.match(second, /Its request is a row of its own.*Accepted/);
  assert.match(third, /Its request is a row of its own.*Asked much earlier/);
});

test('a row says when, who, what and the outcome, and opens its own evidence', async () => {
  const rejected = row(2, {exception_code: 2, outcome: 'exception', reply: 'exception'});
  const request = row(3, {source_function: 23, operation: 'read_write', client: {address: '192.0.2.1', port: 42000},
    read: {start: 100, quantity: 1}, write: {start: 101, quantity: 2}, outcome: 'unanswered', reply: null});
  delete request.value;
  const answer = row(4, {operation: 'read', request_time_ns: null, response_time_ns: '1700000001000000000',
    outcome: 'candidate', association: 'candidate', pairing_reason: 'matched_by_order_unverified_boundary'});
  const refused = row(5, {exception_code: 2, outcome: 'candidate', reply: 'exception', association: 'candidate', framing: 'candidate'});
  const ui = form(() => result([row(1), rejected, request, answer, refused], {maps: [
    {row_id: row(1).id, status: 'interpreted', name: 'setpoint', value: '25', unit: 'psi'}],
  counts: {verified_pairs: 2, candidate_pairs: 2}}));
  await ui.press('Search');
  const text = ui.all().filter(n => n.className === 'register-row').map(n => n.textContent);
  assert.match(text[0], /^2023-11-14 22:13:20\.005000001 UTCWrite 2500 to holding register 100setpoint 25 psi192\.0\.2\.2 · Unit 1 · Function 6Accepted/);
  assert.match(text[1], /Rejected · code 2/);
  assert.match(text[2], /Read holding register 100 and write holding registers 101 to 102192\.0\.2\.1 → 192\.0\.2\.2.*No reply/);
  assert.match(text[3], /^2023-11-14 22:13:21 UTCRead 2500 possibly from holding register 100.*Matched by order · Reply not verifiedPossibly answered/);
  assert.match(text[4], /Reply not verified · Start of message not verifiedPossibly rejected · code 2/);
  assert.doesNotMatch(text.slice(0, 3).join(), /Matched by order|not verified|ossibly/);
  assert.match(ui.text(), /One program made this list\. A second one reads the packets again when you show the evidence/);
  const badges = ui.all().filter(n => n.className?.startsWith('badge ')).map(n => n.className.slice(6));
  assert.deepEqual(badges, ['observed', 'rejected', 'incomplete', 'candidate', 'candidate']);
  assert.match(ui.text(), /1 to 5 of 5, oldest first.*2 sessions searched in full.*Of 5, 2 with a verified reply, 2 with a reply that is not verified\./);
  await ui.press('Show evidence', 1);
  assert.deepEqual(ui.opened, [rejected]);
  const {mode, ...query} = ui.sent.at(-1)[1];
  assert.deepEqual(ui.searches, [{operation: 'search-transactions', ...query}]);
});

test('every outcome that a row can have has its own words', async () => {
  const schema = name => JSON.parse(readFileSync(new URL(`../../docs/schemas/${name}.v2.schema.json`, import.meta.url)));
  for (const [panel, name] of [[registerPanel, 'transaction-row'], [registerPanel, 'modbus-exchange'], [pointPanel, 'point-row']]) {
    const {properties} = schema(name);
    const seen = new Set();
    for (const outcome of properties.outcome.enum) {
      for (const reply of outcome === 'candidate' ? properties.reply.enum.filter(Boolean) : [null]) {
        const found = name === 'point-row' ? {id: 'p', protocol: 'dnp3', item: 'point', kind: 'counter', operation: 'read', point: 1,
          last_point: 1, value: null, source: {}, destination: {}, pairing_reason: ''} : row(1);
        const ui = mountPanel(panel, pin, () => result([{...found, outcome, reply}]));
        await ui.press('Search');
        const badge = ui.all().find(n => n.className?.startsWith('badge ')).textContent;
        assert.match(badge, outcome === 'candidate' ? /^Possibly [a-z]/ : /^[A-Z][a-z ]+$/, `${name} ${outcome} ${reply}`);
        if (outcome !== 'candidate') assert.ok(!seen.has(badge), badge);
        seen.add(badge);
      }
    }
  }
});

test('a request without a reply says until when nothing came, and whether one can still come', async () => {
  const waited = (outcome, until, until_ns, waited_ns) => noReplyText({outcome, until, until_ns, waited_ns});
  const end = '1700000000000000000';
  assert.equal(waited('open', 'recording_end', end, '35000000000'),
    'No reply until 2023-11-14 22:13:20 UTC, the end of the recording, 35 s after the request. The connection had not ended, so one can still have come.');
  assert.equal(waited('unanswered', 'connection_end', end, '7200000000000'),
    'No reply until 2023-11-14 22:13:20 UTC, when the connection ended, 2 hours after the request. A packet that came later belongs to no connection.');
  assert.equal(waited('open', 'not_followed', null, null),
    'No reply until the last packet that was seen of the connection. The connection had not ended, so one can still have come.');
  assert.equal(waited('open', 'recording_end', end, null),
    'No reply until 2023-11-14 22:13:20 UTC, the end of the recording. How long that was cannot be told, because the clock was ' +
    'set back or a time is missing. The connection had not ended, so one can still have come.');
  const asked = row(1, {outcome: 'open', reply: null, association: 'none'});
  const ui = form(() => result([asked, row(2)], {no_reply: [
    {row: asked.id, outcome: 'open', until: 'recording_end', until_ns: end, waited_ns: '100000000'}]}));
  await ui.press('Search');
  const [first, second] = ui.all().filter(n => n.className === 'register-row').map(n => n.textContent);
  assert.match(first, /the end of the recording, 0\.1 s after the request\..*No reply yet/);
  assert.doesNotMatch(second, /No reply/);
});

test('a reply with an earlier time than its request says why', async () => {
  const at = row(1).request_time_ns;
  const ui = form(() => result([row(1, {response_time_ns: String(BigInt(at) + 5n)}), row(2, {response_time_ns: String(BigInt(at) - 5n)})]));
  await ui.press('Search');
  const [first, second] = ui.all().filter(n => n.className === 'register-row').map(n => n.textContent);
  assert.doesNotMatch(first, /earlier time/);
  assert.match(second, /The clock was set back between them, or packets were recorded out of order/);
});

test('how sure a pair is comes from a closed list of reasons', () => {
  const known = JSON.parse(readFileSync(new URL('../../tools/tests/fixtures/pair_reasons.json', import.meta.url)));
  assert.deepEqual({...PAIRED}, known.paired);
  assert.deepEqual([...SEVERAL], known.ambiguous);
  for (const [reason, sure] of Object.entries(PAIRED)) assert.equal(association({status: 'paired', reason}), sure);
  for (const reason of SEVERAL) assert.equal(association({status: 'ambiguous', reason}), 'ambiguous');
  assert.equal(association({status: 'unpaired', reason: 'response_not_observed'}), 'none');
  for (const [status, reason] of [['paired', 'matched_by_something_new'], ['paired', 'new_unverified_boundary'],
    ['paired', 'toString'], ['paired', 'identifier_reuse'], ['ambiguous', 'another_reason'], ['unpaired', 'matched_by_order'],
    ['likely', 'response_not_observed']]) assert.throws(() => association({status, reason}), /does not know the pair/, reason);
});

test('a reply that is not verified says why', () => {
  assert.equal(doubt('candidate_unverified_boundary', 'Packets are missing.'),
    'Packets are missing. The reply could belong to another request.');
  assert.match(doubt('response_time_before_request', 'Packets are missing.'),
    /^The reply has an earlier time than the request\. .*files are in the wrong order\. The reply could belong to another request\.$/);
});

test('a missing file is named with its time and with what was found that goes on in it', () => {
  const gap = {input: 'f', member: 2, file: 'x.pcap', number: null, after_ns: '1700000000000000000', before_ns: '1700000060000000000',
    in_time: true, sessions: [], session_count: 0};
  const note = changes => coverageNotes({counts: {}, reasons: [], exhausted: [], missing_members: [{...gap, ...changes}]})[0];
  assert.equal(note({}), 'Capture file x.pcap is missing. It was recorded between 2023-11-14 22:13:20 UTC and ' +
    '2023-11-14 22:14:20 UTC. Any registers in it are not here. Import the chain again once you have the file.');
  assert.match(note({before_ns: null}), /It was recorded after 2023-11-14 22:13:20 UTC\./);
  assert.match(note({after_ns: null}), /It was recorded before 2023-11-14 22:14:20 UTC\./);
  assert.match(note({in_time: false, session_count: 1}), /UTC\. 1 connection found here goes on in it, so some of what it sent is missing\./);
  assert.match(note({in_time: false, session_count: 3}), /3 connections found here go on in it, so some of what they sent/);
});

test('an incomplete search names what is missing and decodes the rest on request', async () => {
  const waiting = {counts: {candidates: 9, evaluated: 1, pending: 3, unavailable: 2, unknown_predicate: 4,
    evaluated_with_undecoded_regions: 1}, exhausted: ['time_ms'], missing_members: [{input: 'f'.repeat(64), member: 2, file: 'trace_00007.pcap', number: 7,
      after_ns: null, before_ns: null, in_time: true, sessions: [], session_count: 0}],
  reasons: ['pending', 'replay_limit', 'chain_member_missing']};
  let decoded = false;
  const ui = form(args => {
    if (args.mode === 'complete') {
      decoded = true;
      return result([], {counts: {pending: 2}, exhausted: ['replay_jobs']});
    }
    return decoded ? result([row(1)], {counts: {pending: 2}}) : result([], waiting);
  });
  ui.fill('ws-register-device', '192.0.2.2');
  await ui.press('Search');
  for (const note of [/Nothing matched in the decoded sessions/, /3 of 9 sessions not decoded yet/, /too large to decode/,
    /Capture file trace_00007\.pcap is missing, number 7 of its recorder/, /1 session with lost or undecoded packets/,
    /4 messages could not be compared/, /reached its limit on time\. Choose a device/]) assert.match(ui.text(), note);
  assert.doesNotMatch(ui.text(), /searched in full/);
  await ui.press('Decode and search again');
  const modes = ui.sent.filter(([op]) => op === 'search-transactions').map(([, args]) => [args.mode, args.selector]);
  assert.deepEqual(modes, ['available', 'complete', 'available'].map(mode => [mode, {address: '192.0.2.2'}]));
  assert.match(ui.text(), /2 sessions left to decode.*Write 2500/);
});

test('a search names a pause of the recorder, and whether that is known', () => {
  const pause = {input: 'f'.repeat(64), after_file: 'a_7', before_file: 'a_8',
    from_ns: '1700000000000000000', until_ns: '1700000600000000000'};
  const note = changes => coverageNotes({counts: {}, reasons: [], exhausted: [], missing_members: [],
    recorder_pauses: [{...pause, ...changes}]})[0];
  const where = 'Nothing was recorded from 2023-11-14 22:13:20 UTC until 2023-11-14 22:23:20 UTC, between the files a_7 and a_8. ';
  assert.equal(note({stopped: true, because: 'recorder_times'}),
    where + 'The recorder had stopped, as its files say, so any registers of this time are missing here.');
  assert.equal(note({stopped: false, because: 'recorder_times'}), where + 'The files say that the recorder did not record then. ' +
    'It had stopped, or somebody set its clock. If it had stopped, any registers of this time are missing here.');
  assert.ok(note({stopped: false, because: 'longer_than_usual'}).startsWith(where +
    'That is much longer than usual there, so the recorder probably stood still. A quiet network looks the same.'));
  // Other files can lie between these two, so this one does not say that nothing was recorded.
  const again = ': its count of lost packets began again. Nobody knows for how long it stood still.';
  assert.ok(note({stopped: true, because: 'counts_fell'}).startsWith('The recorder was started again at some time from ' +
    '2023-11-14 22:13:20 UTC until 2023-11-14 22:23:20 UTC, between the files a_7 and a_8' + again));
  assert.ok(note({stopped: true, because: 'counts_fell', from_ns: null, until_ns: null}).startsWith(
    'At some time between the files a_7 and a_8 the recorder was started again' + again));
});

test('a search says what was sent beside the sessions, and when nothing was recorded', async () => {
  const none = {packets: 0, packets_not_examined: 0, files_not_examined: 0, udp_sessions: 0, not_recorded: []};
  const notes = left => coverageNotes({counts: {}, reasons: [], exhausted: [], missing_members: [], left_out: {...none, ...left}});
  assert.deepEqual(notes({}), []);
  const day = '1700000000000000000', later = '1700000600000000000';
  assert.deepEqual(notes({not_recorded: [{from_ns: day, until_ns: later}, {from_ns: null, until_ns: day}, {from_ns: later, until_ns: null}]}), [
    'The imported files have no recording from 2023-11-14 22:13:20 UTC until 2023-11-14 22:23:20 UTC.',
    'The imported files have no recording until 2023-11-14 22:13:20 UTC.',
    'The imported files have no recording from 2023-11-14 22:23:20 UTC.']);
  assert.match(notes({packets: 1})[0], /^1 packet with data belongs to no known connection\. Some registers can be missing/);
  assert.match(notes({packets: 40})[0], /^40 packets with data belong to no/);
  assert.match(notes({packets_not_examined: 3})[0], /^3 packets of no known connection could not be looked at/);
  assert.match(notes({files_not_examined: 1})[0], /^Of 1 capture file the packets of no known connection could not/);
  assert.deepEqual(notes({not_recorded: [{from_ns: null, until_ns: null}]}), ['No imported file belongs to this selection.']);
  assert.match(notes({udp_sessions: 1})[0], /^1 session uses UDP\. Only TCP is decoded, so any registers in it are missing/);
  assert.match(notes({udp_sessions: 2})[0], /^2 sessions use UDP\. Only TCP is decoded/);
  const ui = form(() => result([], {coverage: 'incomplete', reasons: ['packets_without_session'], left_out: {...none, packets: 40}}));
  await ui.press('Search');
  assert.match(ui.text(), /40 packets with data belong to no known connection/);
  assert.doesNotMatch(ui.text(), /searched in full/);
});

test('a long session is counted in parts, and a full index asks for a smaller search', async () => {
  const counts = {candidates: 40, parts: 32, evaluated: 8, pending: 30, unavailable: 2};
  const ui = form(args => result([], args.mode === 'complete' ? {counts, exhausted: ['projection_bytes']}
    : {counts, reasons: ['pending', 'no_modbus_sign'], exhausted: ['candidates', 'replay_bytes', 'rows']}));
  ui.fill('ws-register-port', '1502');
  await ui.press('Search');
  for (const note of [/30 of 40 session parts not decoded yet/, /reached its limit on sessions, decoded data\./,
    /more matches than a search can list\. Choose a device/,
    /2 session parts left out, some are long and show no sign of Modbus.*enter its TCP port/]) assert.match(ui.text(), note);
  await ui.press('Decode and search again');
  assert.match(ui.text(), /30 session parts left to decode\. The search index is full\. Choose a device/);
  assert.deepEqual(ui.sent.map(([, args]) => args.selector), Array(3).fill({port: 1502}));
  const whole = form(() => result([], {counts: {parts: 1}}));
  await whole.press('Search');
  assert.match(whole.text(), /2 session parts searched in full/);
});

test('a failed decode can be tried again and a lost capture file cannot', async () => {
  for (const [reason, note, again] of [['replay_failed', /1 session left out, some failed to decode/, true],
    ['source_quarantined', /1 session left out, some lost their capture file/, false],
    ['member_missing', /1 session left out, some lost their capture file/, false]]) {
    const ui = form(() => result([], {counts: {evaluated: 1, unavailable: 1}, reasons: [reason]}));
    await ui.press('Search');
    assert.match(ui.text(), note);
    assert.equal(ui.named('Decode and search again').length === 1, again);
  }
});

test('pages keep the search that found them while the form changes', async () => {
  const following = {undefined: 'second', second: 'third', third: null};
  const ui = form(args => result([row(1)], {counts: {matched: 51}, next_cursor: following[args.cursor]}));
  ui.fill('ws-register-unit', '1');
  await ui.press('Search');
  ui.fill('ws-register-unit', '2');
  await ui.press('Next page');
  assert.deepEqual(ui.sent.at(-1)[1], {...ui.sent.at(-2)[1], cursor: 'second'});
  await ui.press('Next page');
  assert.match(ui.text(), /51 to 51 of 51/);
  await ui.press('Previous page');
  assert.equal(ui.sent.at(-1)[1].cursor, 'second');
  assert.match(ui.text(), /26 to 26 of 51/);
});

test('an input the search cannot use is explained and sends nothing', async () => {
  for (const [values, expected] of [
    [{device: 'Boiler'}, /No device is named Boiler/],
    [{unit: '256'}, /Unit ID must be a whole number from 0 to 255/],
    [{port: '65536'}, /TCP port must be a whole number from 0 to 65535/],
    [{address: '-1'}, /Address must be a whole number from 0 to 65535/],
    [{from: 'yesterday'}, /YYYY-MM-DD/],
    [{from: '2024-01-31', until: '2024-01-31'}, /end time must be after the start time/],
    [{relation: 'exchanges', value: '5'}, /Look for register values to compare one/]
  ]) {
    const ui = form(() => assert.fail('sent'));
    for (const [key, value] of Object.entries(values)) ui.fill('ws-register-' + key, value);
    await ui.press('Search');
    assert.match(ui.text(), expected);
  }
  const twice = structuredClone(directory);
  twice.annotations.labels.push({...twice.annotations.labels[0], endpoint: 'b'.repeat(64), name: 'Pump'});
  const ui = mountPanel(registerPanel, pin, () => ({snapshot: pin, ...twice}));
  ui.fill('ws-register-device', 'pump');
  await ui.press('Search');
  assert.match(ui.text(), /2 devices are named pump/);
});

test('device names are read again after a failure', async () => {
  let failed = false;
  const ui = mountPanel(registerPanel, pin, op => {
    if (op !== 'endpoints') return result([]);
    if (failed) return {snapshot: pin, ...directory};
    failed = true;
    throw Error('workspace_busy');
  });
  ui.fill('ws-register-device', 'PLC-1');
  await ui.press('Search');
  assert.match(ui.text(), /workspace_busy/);
  await ui.press('Search');
  assert.match(ui.text(), /searched in full/);
});

test('a new snapshot keeps the form and drops the results', async () => {
  const ui = form(() => result([row(1)]));
  ui.fill('ws-register-address', '100');
  await ui.press('Search');
  ui.panel.adopt('d'.repeat(64), []);
  assert.doesNotMatch(ui.text(), /Write 2500/);
  assert.equal(walk(ui.panel.root).find(n => n.attrs.id === 'ws-register-address').value, '100');
});

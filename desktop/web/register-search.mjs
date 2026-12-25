// Find reads and writes by device, address, value, outcome and time.
import {utcPeriod, utcText} from './model.mjs';
import {button, el} from './ui.mjs';
import {taskDetails, taskGrid, taskHint, taskInput, taskLine, taskPanel} from './investigation-tools.mjs';

const REGISTER_PAGE = 25;
const REGISTER_LIMITS = Object.freeze({candidates: 4096, rows: 16384});
const OUTCOME_WORDS = {
  answered: 'Accepted',
  exception: 'Rejected',
  unanswered: 'No reply captured',
  answered_later: 'Replied much later',
  ambiguous: 'Reply uncertain',
  unresolved: 'Reply unknown',
  no_request: 'Request not captured',
  asked_earlier: 'Asked much earlier',
  no_response_expected: 'No reply expected'
};

// A reply that is only a candidate may be the answer to another request.
const CANDIDATE_WORDS = {answered: 'Possibly accepted', exception: 'Possibly rejected'};

const LIMIT_WORDS = {
  candidates: 'sessions',
  projection_bytes: 'index size',
  replay_bytes: 'decoded data',
  replay_jobs: 'decoded sessions',
  time_ms: 'time'
};
const NARROW = 'Choose a device or a shorter time.';

const quantity = (n, one, many = one + 's') => n + ' ' + (n === 1 ? one : many);

// Say what a search could not cover, and what to do about it. `coverage` comes from a
// search result or from an answer, which both report it in the same shape.
export function coverageNotes({counts, reasons, exhausted, missing_members: missing}) {
  const notes = [];
  // A long session is decoded and counted in parts.
  const unit = counts.parts ? 'session part' : 'session';
  const waiting = counts.pending + counts.stale_excluded;
  if (waiting) {
    notes.push(`${waiting} of ${quantity(counts.candidates, unit)} not decoded yet. ` +
      'Decode them to include their registers.');
  }
  const unread = quantity(counts.unavailable, unit);
  if (reasons.includes('no_modbus_sign')) {
    notes.push(`Of ${unread} left out, some are long and show no sign of Modbus. ` +
      'If you expect Modbus there, enter its TCP port.');
  }
  if (reasons.includes('replay_limit')) {
    notes.push(`Of ${unread} left out, some are too large to decode. ` +
      'Import a capture that covers a shorter time.');
  }
  if (reasons.includes('replay_failed')) {
    notes.push(`Of ${unread} left out, some failed to decode. Decode again, or open the session to see why.`);
  }
  if (reasons.includes('source_quarantined') || reasons.includes('member_missing')) {
    notes.push(`Of ${unread} left out, some lost their capture file. Restore it and refresh.`);
  }
  for (const {input, member} of missing) {
    notes.push(`Capture file ${member} of input ${input.slice(0, 8)} is missing, so its traffic is not here. ` +
      'Import the chain again once you have the file.');
  }
  if (counts.evaluated_with_undecoded_regions) {
    notes.push(`${quantity(counts.evaluated_with_undecoded_regions, unit)} ` +
      'with lost or undecoded packets. Requests in them can be missing here.');
  }
  if (counts.unknown_predicate) {
    notes.push(`${quantity(counts.unknown_predicate, 'message')} could not be compared with every filter, ` +
      'for example because its time or address is unknown. Remove a filter to see them.');
  }
  if (exhausted.includes('rows')) notes.push('There are more matches than a search can list. ' + NARROW);
  const spent = exhausted.filter(name => name !== 'rows');
  if (spent.length) {
    notes.push('The search reached its limit on ' +
      spent.map(name => LIMIT_WORDS[name] ?? name.replaceAll('_', ' ')).join(', ') + '. ' + NARROW);
  }
  return notes;
}

// Whether decoding could add to a result: sessions wait, or a decode failed and may be tried again.
export function canDecode({counts, reasons}) {
  return counts.pending + counts.stale_excluded > 0 || reasons.includes('replay_failed');
}

// Decode the sessions a search passed over. Progress is kept, so asking again continues.
export async function decodeSessions(send, snapshot, selector) {
  const done = await send('search-transactions', {snapshot, selector, mode: 'complete',
    relation: 'exchanges', page_size: 1, include_quality: false,
    include_sessions: false, limits: {candidates: 4096}});
  const left = done.counts.pending + done.counts.stale_excluded;
  if (!left || !done.exhausted.length) return null;
  return quantity(left, done.counts.parts ? 'session part' : 'session') + ' left to decode. ' +
    (done.exhausted.includes('projection_bytes') ? 'The search index is full. ' + NARROW : 'Continue when ready.');
}

// One field for a device. Names and addresses are read when it is first used.
export function deviceInput(id, snapshot, send, placeholder) {
  const known = el('datalist', {id: id + '-known'});
  let directory;
  function load() {
    directory ??= send('endpoints', {snapshot}).then(data => {
      const names = (data.annotations?.labels ?? []).concat(data.annotations?.assets ?? []);
      known.replaceChildren(...names.map(item => el('option', {value: item.name})),
        ...data.endpoints.map(node => el('option', {value: node.address})));
      return data;
    }, error => {
      directory = null;
      throw error;
    });
    return directory;
  }
  const input = taskInput('Device · name or address', {id, list: id + '-known', placeholder,
    onFocus: () => load().catch(() => {})});
  input.label.append(known);
  return {...input, load};
}

function deviceTerms(text, {endpoints, annotations}) {
  const wanted = text.toLowerCase();
  const named = [...annotations?.labels ?? [], ...annotations?.assets ?? []]
    .filter(item => [item.name, ...item.aliases].some(word => word.toLowerCase() === wanted));
  if (named.length > 1) throw Error(`${named.length} devices are named ${text}. Enter an address instead.`);
  if (!named.length) {
    if (!/^[0-9a-f:.]*[:.][0-9a-f:.]*$/i.test(text)) {
      throw Error(`No device is named ${text}. Name it under Device names, or enter its IP address.`);
    }
    return {where: {server: text}, selector: {address: text}};
  }
  const [item] = named;
  const held = new Set(item.endpoints ?? [item.endpoint]);
  const nodes = endpoints.filter(node => held.has(node.endpoint));
  const where = {or: nodes.map(node =>
    ({capture_point: node.capture_point, scope: node.scope, server: node.address}))};
  if (item.valid_from_ns != null) {
    where.request_time_ns_ge = item.valid_from_ns;
    where.request_time_ns_lt = item.valid_until_ns;
  }
  const [{capture_point, scope, address}] = nodes;
  return {where, selector: nodes.length === 1 ? {capture_point, scope, address} : {}};
}

function wholeNumber(text, name, maximum) {
  const value = /^(\d+|0x[0-9a-f]+)$/i.test(text) ? Number(text) : NaN;
  if (!(value <= maximum)) throw Error(`${name} must be a whole number from 0 to ${maximum}.`);
  return value;
}

export function unitNumber(text) {
  return wholeNumber(text, 'Unit ID', 255);
}

function registerQuery(fields, directory) {
  const read = Object.fromEntries(Object.entries(fields).map(([key, input]) => [key, input.read()]));
  const items = read.relation === 'items';
  const terms = [];
  let selector = {};
  if (read.device) {
    const device = deviceTerms(read.device, directory);
    terms.push(device.where);
    selector = {...device.selector};
  }
  if (read.port) selector.port = wholeNumber(read.port, 'TCP port', 65535);
  if (read.unit) terms.push({unit_id: unitNumber(read.unit)});
  if (read.activity) {
    terms.push(items ? {operation: read.activity}
      : {or: [{operation: read.activity}, {operation: 'read_write'}]});
  }
  if (read.address) terms.push({[items ? 'address' : 'covers']: wholeNumber(read.address, 'Address', 65535)});
  if (read.value) {
    if (!items) throw Error('Values belong to register values. Look for register values to compare one.');
    terms.push({['value_' + read.compare]: wholeNumber(read.value, 'Value', 65535)});
  }
  if (read.outcome) terms.push({outcome: read.outcome});
  if (read.match) terms.push({association: read.match});
  const {start, end, time_ns} = utcPeriod(read.from, read.until);
  if (start) terms.push({request_time_ns_ge: start});
  if (end) terms.push({request_time_ns_lt: end});
  if (time_ns) selector.time_ns = time_ns;
  return {relation: read.relation, selector, where: terms.length ? {and: terms} : {},
    order: 'time', page_size: REGISTER_PAGE, include_quality: false, include_sessions: false,
    limits: REGISTER_LIMITS};
}

function registerPlace(space, start, size = 1) {
  const name = space.replaceAll('_', ' ');
  if (start == null) return name + ' at an unknown address';
  return size === 1 ? name + ' ' + start : `${name}s ${start} to ${start + size - 1}`;
}

function registerAction(row) {
  if ('value' in row) {
    // The address of a value that was read is the one in the request.
    const verb = row.operation === 'write' ? ['Write', 'to']
      : ['Read', row.association === 'candidate' ? 'possibly from' : 'from'];
    return `${verb[0]} ${row.value} ${verb[1]} ${registerPlace(row.space, row.address)}`;
  }
  if (!row.space) return 'Function ' + row.source_function + ', not decoded';
  return row.operation.split('_').map((kind, i) => (i ? kind : kind[0].toUpperCase() + kind.slice(1)) + ' ' +
    registerPlace(row.space, row[kind]?.start, row[kind]?.quantity)).join(' and ');
}

function registerRow(row, reading, open) {
  const candidate = row.association === 'candidate';
  const accepted = row.outcome === 'answered';
  const outcome = accepted && row.operation === 'read' ? (candidate ? 'Possibly answered' : 'Answered')
    : (candidate && CANDIDATE_WORDS[row.outcome]) || OUTCOME_WORDS[row.outcome];
  const colour = candidate ? 'candidate' : accepted ? 'observed' : row.outcome === 'exception' ? 'rejected' : 'incomplete';
  const asked = row.client ? row.client.address + ' → ' : '';
  const byOrder = row.pairing_reason?.startsWith('matched_by_order');
  return el('div', {class: 'register-row', 'data-row': row.id},
    el('time', {}, utcText(row.request_time_ns ?? row.response_time_ns)),
    el('div', {}, el('strong', {}, registerAction(row)),
      reading?.status === 'interpreted' ? el('span', {class: 'register-reading'},
        [reading.name, reading.value, reading.unit].filter(Boolean).join(' ')) : null,
      el('small', {}, asked, row.server.address, ' · Unit ', row.unit_id, ' · Function ', row.source_function,
        byOrder ? el('span', {title: 'The client reuses one transaction ID. The reply is the next one after the request.'},
          ' · Matched by order') : '',
        candidate ? el('span', {title: 'The start of the connection or some packets before this reply are missing, or a request with this transaction ID got no reply or two. The reply could belong to another request.'},
          ' · Reply not verified') : '',
        row.outcome === 'answered_later' ? el('span', {title: 'So many packets are between them that they were decoded apart.'},
          ' · Its reply is a row of its own') : '',
        row.role === 'response' && (row.request_time_ns || row.outcome === 'asked_earlier') ? el('span',
          {title: 'So many packets are between them that they were decoded apart.'}, ' · Its request is a row of its own') : '',
        row.framing === 'candidate' ? el('span', {title: 'Packets before this message are missing, so it could begin somewhere else.'},
          ' · Start of message not verified') : '')),
    el('span', {class: 'badge ' + colour},
      outcome, row.exception_code == null ? '' : ' · code ' + row.exception_code),
    button('Show evidence', () => open(row)));
}

export function registerPanel(context) {
  let fields;
  const view = taskPanel(context, 'ws-registers', 'Find register activity', ({snapshot, form, output, send, action}) => {
    const before = fields;
    const input = (key, label, options) => taskInput(label, {id: 'ws-register-' + key, ...options});
    fields = {
      relation: input('relation', 'Look for', {choices: [['items', 'Register values'], ['exchanges', 'Requests and replies']]}),
      device: deviceInput('ws-register-device', snapshot, send, 'Any device'),
      port: input('port', 'TCP port', {placeholder: 'Any'}),
      unit: input('unit', 'Unit ID', {placeholder: 'Any'}),
      activity: input('activity', 'Activity', {choices: [['', 'Reads and writes'], ['write', 'Writes'], ['read', 'Reads']]}),
      address: input('address', 'Address · from 0', {placeholder: 'Any'}),
      compare: input('compare', 'Value is', {choices: [['eq', 'equal to'], ['ne', 'not equal to'],
        ['gt', 'above'], ['ge', 'at least'], ['lt', 'below'], ['le', 'at most']]}),
      value: input('value', 'Value · raw', {placeholder: 'Any'}),
      outcome: input('outcome', 'Outcome', {choices: [['', 'Any'], ...Object.entries(OUTCOME_WORDS).slice(0, -1)]}),
      match: input('match', 'Reply match', {choices: [['', 'Any, or no reply'], ['verified', 'Verified only'],
        ['candidate', 'Not verified only']]}),
      from: input('from', 'From · UTC', {placeholder: '2024-01-31 08:00:00'}),
      until: input('until', 'Until · UTC, not included', {placeholder: '2024-01-31 09:00:00'})
    };
    for (const [key, old] of Object.entries(before ?? {})) fields[key].field.value = old.field.value;

    async function show(query, cursors = [], progress = null) {
      const page = cursors.length ? {cursor: cursors.at(-1)} : {};
      const data = await send('search-transactions', {snapshot, mode: 'available', ...query, ...page});
      const {counts} = data;
      const readings = new Map(data.maps.map(item => [item.row_id, item]));
      const notes = coverageNotes(data);
      const first = cursors.length * REGISTER_PAGE;
      const more = action('Decode and search again', async () =>
        show(query, [], await decodeSessions(send, snapshot, query.selector)));
      output.replaceChildren(
        el('div', {class: 'register-summary', 'data-complete': String(!notes.length)},
          el('strong', {}, data.rows.length
            ? `${first + 1} to ${first + data.rows.length} of ${counts.matched}, oldest first`
            : counts.evaluated ? 'Nothing matched in the decoded sessions.'
            : counts.candidates ? 'Nothing decoded yet.' : 'No TCP session involves this device and time.'),
          notes.length ? el('ul', {}, notes.map(text => el('li', {}, text)))
            : el('small', {}, quantity(counts.evaluated, counts.parts ? 'session part' : 'session'), ' searched in full.'),
          counts.candidate_pairs || counts.ambiguous_pairs ? el('small', {}, `Of ${counts.matched}, ` +
            [[counts.verified_pairs, 'with a verified reply'], [counts.candidate_pairs, 'with a reply that is not verified'],
              [counts.ambiguous_pairs, 'with several possible replies']]
              .filter(([n]) => n).map(([n, text]) => `${n} ${text}`).join(', ') + '.') : null,
          progress ? taskHint(progress) : null,
          canDecode(data) ? more : null),
        ...data.rows.map(row => registerRow(row, readings.get(row.id), () =>
          context.openTransaction(row, {operation: 'search-transactions', snapshot, ...query}))),
        taskLine(cursors.length ? action('Previous page', () => show(query, cursors.slice(0, -1))) : null,
          data.next_cursor ? action('Next page', () => show(query, [...cursors, data.next_cursor])) : null),
        taskDetails('Search as sent', query));
    }

    const search = action('Search', async () => {
      output.replaceChildren();
      return show(registerQuery(fields, fields.device.read() ? await fields.device.load() : null));
    }, true);
    form.addEventListener('keydown', event => {
      if (event.key === 'Enter' && event.target.tagName === 'INPUT') {
        event.preventDefault();
        search.click();
      }
    });
    form.append(taskHint('Finds Modbus TCP traffic in this snapshot. Requests and replies also list rejected and unanswered requests, bit reads and mask writes. ' +
      'A reply is verified only if the start of its connection and all packets before the reply were captured, and each earlier request with its transaction ID got one reply.'),
      taskGrid(...Object.values(fields).map(item => item.label)), taskLine(search));
  });
  view.root.setAttribute('open', '');
  return view;
}

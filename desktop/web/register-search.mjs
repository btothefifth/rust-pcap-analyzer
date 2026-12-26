// Find reads and writes by device, address, value, outcome and time.
import {utcPeriod, utcText} from './model.mjs';
import {MATCH_CHOICES, SEARCH_PAGE, VALUE_CHOICES, deviceInput, deviceTerms, searchPanel, wholeNumber} from './search-panel.mjs';
import {button, el} from './ui.mjs';
import {taskInput} from './investigation-tools.mjs';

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

export function unitNumber(text) {
  return wholeNumber(text, 'Unit ID', 255);
}

function registerQuery(read, directory) {
  const items = read.relation === 'items';
  const terms = [];
  let selector = {};
  if (read.device) {
    const device = deviceTerms(read.device, directory, 'server', 'request_time_ns');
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
  return {relation: read.relation, selector, where: terms.length ? {and: terms} : {}, ...SEARCH_PAGE};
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
  const input = (key, label, options) => taskInput(label, {id: 'ws-register-' + key, ...options});
  const view = searchPanel(context, {
    id: 'ws-registers', name: 'Find register activity', relation: 'exchanges', things: 'registers',
    hint: 'Finds Modbus TCP traffic in this snapshot. Requests and replies also list rejected and unanswered requests, bit reads and mask writes. ' +
      'A reply is verified only if the start of its connection and all packets before the reply were captured, and each earlier request with its transaction ID got one reply.',
    fields: (snapshot, send) => ({
      relation: input('relation', 'Look for', {choices: [['items', 'Register values'], ['exchanges', 'Requests and replies']]}),
      device: deviceInput('ws-register-device', snapshot, send, 'Any device'),
      port: input('port', 'TCP port', {placeholder: 'Any'}),
      unit: input('unit', 'Unit ID', {placeholder: 'Any'}),
      activity: input('activity', 'Activity', {choices: [['', 'Reads and writes'], ['write', 'Writes'], ['read', 'Reads']]}),
      address: input('address', 'Address · from 0', {placeholder: 'Any'}),
      compare: input('compare', 'Value is', {choices: VALUE_CHOICES}),
      value: input('value', 'Value · raw', {placeholder: 'Any'}),
      outcome: input('outcome', 'Outcome', {choices: [['', 'Any'], ...Object.entries(OUTCOME_WORDS).slice(0, -1)]}),
      match: input('match', 'Reply match', {choices: MATCH_CHOICES}),
      from: input('from', 'From · UTC', {placeholder: '2024-01-31 08:00:00'}),
      until: input('until', 'Until · UTC, not included', {placeholder: '2024-01-31 09:00:00'})
    }),
    query: registerQuery, row: registerRow
  });
  view.root.setAttribute('open', '');
  return view;
}

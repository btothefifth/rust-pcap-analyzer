// Find reads and writes by device, address, value, outcome and time.
import {doubt, NO_REPLY, NO_REPLY_CHOICES, noReplyText, outcomeTerm, plain} from './pairs.mjs';
import {MATCH_CHOICES, PERIOD_HINT, SEARCH_PAGE, VALUE_CHOICES, deviceInput, deviceTerms, periodField, periodInputs, periodTerms,
  rowTime, searchPanel, wholeNumber} from './search-panel.mjs';
import {button, el} from './ui.mjs';
import {taskInput} from './investigation-tools.mjs';

const OUTCOME_WORDS = {
  answered: 'Accepted',
  exception: 'Rejected',
  ...NO_REPLY,
  candidate: 'Possibly accepted or rejected',
  answered_later: 'Replied much later',
  ambiguous: 'Reply uncertain',
  unresolved: 'Reply unknown',
  no_request: 'Request not captured',
  asked_earlier: 'Asked much earlier',
  no_response_expected: 'No reply expected'
};

// Without its own line here, an outcome is a choice of the form in the words above.
const OUTCOME_CHOICES = [['', 'Any'], ...NO_REPLY_CHOICES,
  ...Object.entries(OUTCOME_WORDS).filter(([key]) => !(key in NO_REPLY) && key !== 'no_response_expected')];

// What the reply says, if it could belong to another request.
const CANDIDATE_WORDS = {accepted: 'Possibly accepted', exception: 'Possibly rejected'};

export function unitNumber(text) {
  return wholeNumber(text, 'Unit ID', 255);
}

function registerQuery(read, directory) {
  const items = read.relation === 'items';
  const terms = [];
  let selector = {};
  if (read.device) {
    const device = deviceTerms(read.device, directory, 'server', periodField(read));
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
  if (read.outcome) terms.push(outcomeTerm(read.outcome));
  if (read.match) terms.push({association: read.match});
  const period = periodTerms(read);
  terms.push(...period.terms);
  selector = {...selector, ...period.selector};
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

function registerRow(row, reading, open, waited) {
  const candidate = row.association === 'candidate';
  const accepted = row.outcome === 'answered';
  const read = row.operation === 'read';
  const possibly = read && row.reply === 'accepted' ? 'Possibly answered'
    : CANDIDATE_WORDS[row.reply] ?? OUTCOME_WORDS.candidate;
  const outcome = row.outcome === 'candidate' ? possibly
    : accepted && read ? 'Answered' : OUTCOME_WORDS[row.outcome] ?? plain(row.outcome);
  const colour = candidate ? 'candidate' : accepted ? 'observed' : row.outcome === 'exception' ? 'rejected' : 'incomplete';
  const asked = row.client ? row.client.address + ' → ' : '';
  const asks = row.role ? row.role === 'request' : row.operation === 'write';
  const byOrder = row.pairing_reason?.startsWith('matched_by_order');
  return el('div', {class: 'register-row', 'data-row': row.id},
    rowTime(row, asks ? row.request_time_ns : row.response_time_ns),
    el('div', {}, el('strong', {}, registerAction(row)),
      reading?.status === 'interpreted' ? el('span', {class: 'register-reading'},
        [reading.name, reading.value, reading.unit].filter(Boolean).join(' ')) : null,
      el('small', {}, asked, row.server.address, ' · Unit ', row.unit_id, ' · Function ', row.source_function,
        byOrder ? el('span', {title: 'The client reuses one transaction ID. The reply is the next one after the request.'},
          ' · Matched by order') : '',
        candidate ? el('span', {title: doubt(row.pairing_reason,
          'The start of the connection or some packets before this reply are missing, or a request with this transaction ID got no reply or two.')},
          ' · Reply not verified') : '',
        row.outcome === 'answered_later' ? el('span', {title: 'So many packets are between them that they were decoded apart.'},
          ' · Its reply is a row of its own') : '',
        row.role === 'response' && (row.request_time_ns || row.outcome === 'asked_earlier') ? el('span',
          {title: 'So many packets are between them that they were decoded apart.'}, ' · Its request is a row of its own') : '',
        row.framing === 'candidate' ? el('span', {title: 'Packets before this message are missing, so it could begin somewhere else.'},
          ' · Start of message not verified') : ''),
      waited ? el('small', {}, noReplyText(waited)) : null),
    el('span', {class: 'badge ' + colour},
      outcome, row.exception_code == null ? '' : ' · code ' + row.exception_code),
    button('Show evidence', () => open(row)));
}

export function registerPanel(context) {
  const input = (key, label, options) => taskInput(label, {id: 'ws-register-' + key, ...options});
  const view = searchPanel(context, {
    id: 'ws-registers', name: 'Find register activity', relation: 'exchanges', things: 'registers',
    hint: 'Finds Modbus TCP traffic in this snapshot. Requests and replies also list requests that were rejected or got no reply, bit reads and mask writes. ' +
      'A reply is verified only if the start of its connection and all packets before the reply were captured, and each earlier request with its transaction ID got one reply. ' +
      'A value that was read has the time of the reply, and a written one that of the request. ' + PERIOD_HINT,
    fields: (snapshot, send) => ({
      relation: input('relation', 'Look for', {choices: [['items', 'Register values'], ['exchanges', 'Requests and replies']]}),
      device: deviceInput('ws-register-device', snapshot, send, 'Any device'),
      port: input('port', 'TCP port', {placeholder: 'Any'}),
      unit: input('unit', 'Unit ID', {placeholder: 'Any'}),
      activity: input('activity', 'Activity', {choices: [['', 'Reads and writes'], ['write', 'Writes'], ['read', 'Reads']]}),
      address: input('address', 'Address · from 0', {placeholder: 'Any'}),
      compare: input('compare', 'Value is', {choices: VALUE_CHOICES}),
      value: input('value', 'Value · raw', {placeholder: 'Any'}),
      outcome: input('outcome', 'Outcome', {choices: OUTCOME_CHOICES}),
      match: input('match', 'Reply match', {choices: MATCH_CHOICES}),
      ...periodInputs(input)
    }),
    query: registerQuery, row: registerRow
  });
  view.root.setAttribute('open', '');
  return view;
}

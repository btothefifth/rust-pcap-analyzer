// Find what DNP3 and IEC 104 stations report about their points, and the commands to them.
import {utcText} from './model.mjs';
import {doubt, NO_REPLY, NO_REPLY_CHOICES, noReplyText, outcomeTerm, plain} from './pairs.mjs';
import {MATCH_CHOICES, PERIOD_HINT, SEARCH_PAGE, VALUE_CHOICES, deviceInput, deviceTerms, periodField, periodInputs, periodTerms,
  rowTime, searchPanel, wholeNumber} from './search-panel.mjs';
import {button, el} from './ui.mjs';
import {taskInput} from './investigation-tools.mjs';

const PROTOCOL_WORDS = {dnp3: 'DNP3', iec104: 'IEC 104'};
// What each kind is called, for one of them and for several. A command names what it is for.
const KIND_WORDS = {
  binary_input: ['binary input'],
  double_bit_input: ['double-bit input'],
  analog_input: ['analog input'],
  frozen_analog_input: ['frozen analog input'],
  counter: ['counter'],
  frozen_counter: ['frozen counter'],
  step_position: ['step position'],
  bitstring: ['bit string'],
  protection: ['protection event'],
  binary_output: ['binary output'],
  analog_output: ['analog output'],
  binary_command: ['binary command'],
  analog_command: ['analog command'],
  bitstring_command: ['bit string command'],
  parameter: ['parameter'],
  time: ['time'],
  class: ['data class', 'data classes'],
  interrogation: ['interrogation'],
  initialization: ['initialization'],
  internal_indication: ['internal indication'],
  reset: ['process reset'],
  test: ['test'],
  attribute: ['device attribute'],
  octets: ['octet string'],
  file: ['file'],
  link: ['link control', 'link controls'],
  message: ['message without a point', 'messages without a point'],
  other: ['other object']
};
const OPERATION_WORDS = {
  report: ['Report', 'Reports of a station'],
  command: ['Command', 'Commands'],
  select: ['Select', 'Selects before a command'],
  cancel: ['Cancel', 'Cancelled commands'],
  answer: ['Reply', 'Replies to a command or request'],
  read: ['Read', 'Requests to read'],
  write: ['Write', 'Requests to write'],
  confirm: ['Confirm', 'Confirmations'],
  other: ['Other', 'Other']
};
const POINT_OUTCOMES = {
  reported: 'Reported',
  answered: 'Answered',
  rejected: 'Rejected',
  ...NO_REPLY,
  candidate: 'Possibly answered or rejected',
  answered_later: 'Replied much later',
  no_response_expected: 'No reply expected',
  no_request: 'Request not captured',
  asked_earlier: 'Asked much earlier',
  ambiguous: 'Reply uncertain',
  unresolved: 'Reply unknown'
};
const ACTIONS = ['command', 'select', 'cancel', 'write'];
const LINK_WORDS = {7: 'Start of data transfer', 11: 'Start of data transfer confirmed', 19: 'Stop of data transfer',
  35: 'Stop of data transfer confirmed', 67: 'Connection test', 131: 'Connection test answered'};
// The requests of DNP3 that neither read nor write nor command.
const REQUEST_WORDS = {7: 'Freeze', 8: 'Freeze', 9: 'Freeze and clear', 10: 'Freeze and clear', 11: 'Freeze at a time',
  12: 'Freeze at a time', 13: 'Cold restart', 14: 'Warm restart', 20: 'Let the station report by itself',
  21: 'Stop reports by the station itself', 22: 'Assign to a class', 23: 'Measure the delay', 24: 'Note the time'};
const PULSES = ['no operation', 'pulse on', 'pulse off', 'latch on', 'latch off'];
const STATUS_WORDS = ['accepted', 'select too old', 'no select before it', 'wrong format', 'not supported', 'already active',
  'hardware error', 'station under local control', 'too many commands', 'not authorized', 'stopped by automation',
  'processing limited', 'value out of range', 'downstream under local control', 'already complete', 'blocked',
  'cancelled', 'blocked by another master', 'downstream failure'];

const capital = text => text[0].toUpperCase() + text.slice(1);
const several = ([one, many = one + 's']) => many;

function pointValue({kind, type, value, value_type: form}) {
  if (value === null) {
    return form === 'octets' ? 'bytes, see the evidence' : form?.startsWith('float') ? 'not a finite number' : null;
  }
  const words = form === 'boolean' ? ['off', 'on'][value]
    : form === 'control_code' ? [PULSES[value & 15], [null, 'close', 'trip'][value >> 6]].filter(Boolean).join(', ')
    : kind === 'double_bit_input' ? ['in between', 'off', 'on', 'undetermined'][value]
    // The types with two states: a double command, and a command to go one step.
    : kind === 'binary_command' && ['46', '59'].includes(type) ? [null, 'off', 'on'][value]
    : kind === 'binary_command' && ['47', '60'].includes(type) ? [null, 'one step lower', 'one step higher'][value] : null;
  return form === 'normalized' ? value + ' of the full range' : words ? `${value} (${words})` : value;
}

function pointAction(row) {
  if (row.type === 'U') return LINK_WORDS[row.function] ?? 'Link control ' + row.function;
  const other = row.operation === 'other' && row.protocol === 'dnp3' && REQUEST_WORDS[row.function];
  const verb = other || OPERATION_WORDS[row.operation][0];
  if (row.item === 'message') return other || verb + ' · No point';
  if (row.kind === 'class') return `${verb} · Class ${Number(row.type.split('v')[1]) - 1} data`;
  const {point: first, last_point: last} = row;
  const words = KIND_WORDS[row.kind];
  const place = first === null ? (row.item === 'range' ? several(words) : words[0])
    : first === last ? words[0] + ' ' + first : `${several(words)} ${first} to ${last}`;
  const value = pointValue(row);
  return verb + ' · ' + capital(place) + (value === null ? '' : ' = ' + value);
}

function stationTime({basis, value, invalid, summer}) {
  if (value === null) return 'Station time is not a time';
  const text = basis === 'utc_ms' || basis === 'common_time_ms' ? 'Station time ' + utcText(value + '000000')
    : basis === 'relative_ms' ? `Station time ${value} ms after a time that is not in the message`
    : basis === 'minute_of_hour' ? `Station time ${value}, minute and second only`
    : `Station time ${value.replace('T', ' ')}, time zone not stated`;
  return text + (summer ? ', summer time' : '') + (invalid ? ', marked as invalid' : '');
}

function pointRow(row, _reading, open, waited) {
  const candidate = row.association === 'candidate';
  const possible = row.outcome === 'candidate';
  // What the reply says. If it could belong to another request, that is all that is known.
  const said = possible ? {accepted: 'answered', rejected: 'rejected', unclear: 'answered'}[row.reply] ?? row.reply ?? 'unclear' : row.outcome;
  const acted = said === 'answered' && row.reply !== 'unclear' && (ACTIONS.includes(row.operation) || row.operation === 'answer');
  const outcome = acted ? 'Accepted' : POINT_OUTCOMES[said] ?? plain(said);
  const colour = candidate ? 'candidate' : row.outcome === 'rejected' ? 'rejected'
    : ['answered', 'reported'].includes(row.outcome) ? 'observed' : 'incomplete';
  const iec = row.protocol === 'iec104';
  const message = [PROTOCOL_WORDS[row.protocol], row.station === null ? null : 'Station ' + row.station,
    row.type === null || row.type === 'U' ? null : 'Type ' + row.type,
    row.function === null || row.type === 'U' ? null : (iec ? 'Cause ' : 'Function ') + row.function];
  const status = row.command_status;
  return el('div', {class: 'register-row', 'data-row': row.id},
    rowTime(row, row.time_ns),
    el('div', {}, el('strong', {}, pointAction(row)),
      row.quality?.length ? el('span', {class: 'point-flags'}, row.quality.join(', ').replaceAll('_', ' ')) : null,
      el('small', {}, row.source.address, ' → ', row.destination.address, ' · ', message.filter(Boolean).join(' · '),
        status ? ` · Status ${status}` + (STATUS_WORDS[status] ? ': ' + STATUS_WORDS[status] : '') : '',
        row.pairing_reason.startsWith('matched_by_order') ? el('span',
          {title: 'Several messages have the same number. The reply is the next one after the request.'}, ' · Matched by order') : '',
        candidate ? el('span', {title: doubt(row.pairing_reason,
          'The start of the connection or some packets before this reply are missing, or an earlier request with the same number got no reply or two.')},
          ' · Reply not verified') : '',
        row.framing === 'candidate' ? el('span', {title: 'Packets before this message are missing, so it could begin somewhere else.'},
          ' · Start of message not verified') : ''),
      row.device_time ? el('small', {}, stationTime(row.device_time)) : null,
      waited ? el('small', {}, noReplyText(waited)) : null),
    el('span', {class: 'badge ' + colour}, possible ? 'Possibly ' + outcome.toLowerCase() : outcome),
    button('Show evidence', () => open(row)));
}

function pointNumber(text) {
  if (!/^-?(0|[1-9]\d*)(\.\d+)?$/.test(text)) throw Error('Value must be a number such as 12, -3 or 0.25.');
  return text;
}

function pointQuery(read, directory) {
  const terms = [];
  let selector = {};
  if (read.device) {
    const device = deviceTerms(read.device, directory, 'endpoint', periodField(read));
    terms.push(device.where);
    selector = {...device.selector};
  }
  if (read.port) selector.port = wholeNumber(read.port, 'TCP port', 65535);
  if (read.protocol) terms.push({protocol: read.protocol});
  if (read.station) terms.push({station: wholeNumber(read.station, 'Station number', 65535)});
  if (read.operation) terms.push({operation: read.operation});
  if (read.kind) terms.push({kind: read.kind});
  if (read.point) terms.push({covers: wholeNumber(read.point, 'Point number', 4294967295)});
  if (read.value) terms.push({['value_' + read.compare]: pointNumber(read.value)});
  if (read.quality) terms.push({flagged: read.quality === 'flagged'});
  if (read.outcome) terms.push(outcomeTerm(read.outcome));
  if (read.match) terms.push({association: read.match});
  const period = periodTerms(read);
  terms.push(...period.terms);
  selector = {...selector, ...period.selector};
  return {relation: 'points', selector, where: terms.length ? {and: terms} : {}, ...SEARCH_PAGE};
}

export function pointPanel(context) {
  const input = (key, label, options) => taskInput(label, {id: 'ws-point-' + key, ...options});
  return searchPanel(context, {
    id: 'ws-points', name: 'Find points of DNP3 and IEC 104 stations', relation: 'points', things: 'points',
    hint: 'A station of these protocols has numbered points: switches, measured values, counters and outputs. ' +
      'Each result is what one message says about one point. Values are the numbers in the message, without a unit or a scale. ' +
      'A reply is verified only if the start of its connection and all packets before the reply were captured, and each earlier request with its number got one reply. ' +
      PERIOD_HINT,
    fields: (snapshot, send) => ({
      protocol: input('protocol', 'Protocol', {choices: [['', 'Both'], ...Object.entries(PROTOCOL_WORDS)]}),
      device: deviceInput('ws-point-device', snapshot, send, 'Any device'),
      port: input('port', 'TCP port', {placeholder: 'Any'}),
      station: input('station', 'Station number', {placeholder: 'Any'}),
      operation: input('operation', 'Message', {choices: [['', 'Any'],
        ...Object.entries(OPERATION_WORDS).map(([key, [, name]]) => [key, name])]}),
      kind: input('kind', 'Kind of point', {choices: [['', 'Any'],
        ...Object.entries(KIND_WORDS).map(([key, words]) => [key, capital(several(words))])]}),
      point: input('point', 'Point number', {placeholder: 'Any'}),
      compare: input('compare', 'Value is', {choices: VALUE_CHOICES}),
      value: input('value', 'Value', {placeholder: 'Any'}),
      quality: input('quality', 'Quality', {choices: [['', 'Any'], ['flagged', 'With a warning flag'],
        ['good', 'Without a warning flag']]}),
      outcome: input('outcome', 'Outcome', {choices: [['', 'Any'], ...NO_REPLY_CHOICES,
        ...Object.entries(POINT_OUTCOMES).filter(([key]) => !(key in NO_REPLY))]}),
      match: input('match', 'Reply match', {choices: MATCH_CHOICES}),
      ...periodInputs(input)
    }),
    query: pointQuery, row: pointRow
  });
}

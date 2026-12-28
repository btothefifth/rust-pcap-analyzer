// What the searches of messages share: the device field, what a search left out, and its results.
import {el} from './ui.mjs';
import {damageNotes} from './damage.mjs';
import {count, utcPeriod, utcText} from './model.mjs';
import {taskDetails, taskGrid, taskHint, taskInput, taskLine, taskPanel} from './investigation-tools.mjs';

const PAGE = 25;
// The parts of a request that do not depend on the form.
export const SEARCH_PAGE = Object.freeze({order: 'time', page_size: PAGE, include_quality: false,
  include_sessions: false, limits: Object.freeze({candidates: 4096, rows: 16384})});
export const VALUE_CHOICES = [['eq', 'equal to'], ['ne', 'not equal to'], ['gt', 'above'],
  ['ge', 'at least'], ['lt', 'below'], ['le', 'at most']];
export const MATCH_CHOICES = [['', 'Any, or no reply'], ['verified', 'Verified only'],
  ['candidate', 'Not verified only']];
// Which message of an exchange has to lie within the period, and the field with its time.
const TIME_OF = {'': ['The message shown', 'time_ns'], request: ['Its request', 'request_time_ns'],
  response: ['Its reply', 'response_time_ns']};

const LIMIT_WORDS = {
  candidates: 'sessions',
  projection_bytes: 'index size',
  replay_bytes: 'decoded data',
  replay_jobs: 'decoded sessions',
  time_ms: 'time'
};
const NARROW = 'Choose a device or a shorter time.';
const LOST = {
  registers: 'with lost or undecoded packets. Requests in them can be missing here.',
  points: 'with lost packets, or with bytes that could not be read. Points in them can be missing here.'
};
const UNKNOWN = {
  registers: 'its time or address is unknown',
  points: 'its time is unknown or its value is not a number'
};

// A file that is not there, the times beside it, and what was found that goes on in it.
function missingNote({file, number, after_ns: after, before_ns: before, in_time: chosen, session_count: sessions}, things) {
  const when = after && before ? `It was recorded between ${utcText(after)} and ${utcText(before)}.`
    : after ? `It was recorded after ${utcText(after)}.` : before ? `It was recorded before ${utcText(before)}.` : 'Nobody knows its time.';
  return `Capture file ${file} is missing${number === null ? '' : `, number ${number} of its recorder`}. ${when} ` +
    (chosen ? `Any ${things} in it are not here. ` : '') +
    (sessions ? `${quantity(sessions, 'connection')} found here ${sessions === 1 ? 'goes' : 'go'} on in it, so some of what ${sessions === 1 ? 'it' : 'they'} sent is missing. ` : '') +
    'Import the chain again once you have the file.';
}

const quantity = (n, one, many = one + 's') => n + ' ' + (n === 1 ? one : many);

// What was sent and is in no connection that a search can decode.
function besideNotes({packets, packets_not_examined: unread, files_not_examined: files, udp_sessions: udp, not_recorded: gaps}, things) {
  const notes = [];
  for (const {from_ns: from, until_ns: until} of gaps) {
    const when = [from && `from ${utcText(from)}`, until && `until ${utcText(until)}`].filter(Boolean);
    notes.push(when.length ? `The imported files have no recording ${when.join(' ')}.` : 'No imported file belongs to this selection.');
  }
  if (packets) {
    notes.push(`${quantity(packets, 'packet')} with data ${packets === 1 ? 'belongs' : 'belong'} to no known connection. ` +
      `Some ${things} can be missing here. Often the recorder cut such packets short, or a connection went on after its end.`);
  }
  if (unread) {
    notes.push(`${quantity(unread, 'packet')} of no known connection could not be looked at. Some ${things} can be missing here.`);
  }
  if (files) {
    notes.push(`Of ${quantity(files, 'capture file')} the packets of no known connection could not be looked at. ` +
      `Some ${things} can be missing here. Search again, or choose a shorter time.`);
  }
  if (udp) {
    notes.push(`${quantity(udp, 'session')} ${udp === 1 ? 'uses' : 'use'} UDP. Only TCP is decoded, so any ${things} in ${udp === 1 ? 'it' : 'them'} are missing here.`);
  }
  return notes;
}

// Say what a search could not cover, and what to do about it. `coverage` comes from a
// search result or from an answer, which both report it in the same shape.
export function coverageNotes({counts, reasons, exhausted, missing_members: missing, left_out: beside}, things = 'registers') {
  const notes = [];
  // A long session is decoded and counted in parts.
  const unit = counts.parts ? 'session part' : 'session';
  const waiting = counts.pending + counts.stale_excluded;
  if (waiting) {
    notes.push(`${waiting} of ${quantity(counts.candidates, unit)} not decoded yet. ` +
      `Decode them to include their ${things}.`);
  }
  const unread = quantity(counts.unavailable, unit);
  if (reasons.includes('no_modbus_sign')) {
    notes.push(`Of ${unread} left out, some are long and show no sign of Modbus. ` +
      'If you expect Modbus there, enter its TCP port.');
  }
  if (reasons.includes('no_protocol_sign')) {
    notes.push(`Of ${unread} left out, some are long and show no sign of DNP3 or IEC 104. ` +
      'If you expect one of them there, enter its TCP port.');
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
  notes.push(...missing.map(gap => missingNote(gap, things)));
  if (beside) notes.push(...besideNotes(beside, things));
  if (counts.evaluated_with_undecoded_regions) {
    notes.push(`${quantity(counts.evaluated_with_undecoded_regions, unit)} ` + LOST[things]);
  }
  if (counts.unknown_predicate) {
    notes.push(`${quantity(counts.unknown_predicate, 'message')} could not be compared with every filter, ` +
      `for example because ${UNKNOWN[things]}. Remove a filter to see them.`);
  }
  if (exhausted.includes('rows')) notes.push('There are more matches than a search can list. ' + NARROW);
  const spent = exhausted.filter(name => name !== 'rows');
  if (spent.length) {
    notes.push('The search reached its limit on ' +
      spent.map(name => LIMIT_WORDS[name] ?? name.replaceAll('_', ' ')).join(', ') + '. ' + NARROW);
  }
  return notes;
}

const marks = tags => tags.length ? `VLAN ${tags.join(', then ')}` : 'no VLAN mark';
const portName = ({name, interface: number, link_interface: link}) =>
  (name ? `“${name}”` : `interface ${number}`) + (link == null ? '' : `, device ${link}`);

// Signs that a line came in on two ports, or that traffic was recorded twice. The search joined
// and left out nothing for them. A person can declare what they show.
export function portSigns({lines = [], one_way: single = [], twice = [], compared} = {}) {
  return [
    ...lines.map(({ports: [one, other], connections, only_candidate: only, declaration}) => ({
      text: `${portName(one)} and ${portName(other)} look like the two directions of one line. ` +
        `${quantity(connections, 'connection')} of ${count(compared)} compared ` +
        `${connections === 1 ? 'has' : 'have'} one direction on each, so their requests have no replies here. ` +
        (only ? '' : 'One of the two fits another interface as well, so look at the cables first. ') +
        'If you know that it is so, say it in the description of the recorder, and give the recording a new name.',
      declaration
    })),
    ...single.map(port => ({text: `${portName(port)} has only one direction of each connection ` +
      `(${count(port.one_direction)}). The other one was not recorded there, and nothing here looks like it.`})),
    ...twice.map(({vlans: [one, other], connections}) => ({
      text: `${quantity(connections, 'connection')} may be here twice, with ${marks(one)} and with ${marks(other)}. ` +
        'Both are listed, and one says nothing for the other.'
    }))
  ];
}

// Whether decoding could add to a result: sessions wait, or a decode failed and may be tried again.
export function canDecode({counts, reasons}) {
  return counts.pending + counts.stale_excluded > 0 || reasons.includes('replay_failed');
}

// Decode the sessions a search passed over. Progress is kept, so asking again continues.
export async function decodeSessions(send, snapshot, selector, relation = 'exchanges') {
  const done = await send('search-transactions', {snapshot, selector, mode: 'complete',
    relation, page_size: 1, include_quality: false,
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

// The conditions for a device. `end` is the member of a row with its address, and `time` the
// one that says when, because a name can belong to a device for some time only.
export function deviceTerms(text, {endpoints, annotations}, end, time) {
  const wanted = text.toLowerCase();
  const named = [...annotations?.labels ?? [], ...annotations?.assets ?? []]
    .filter(item => [item.name, ...item.aliases].some(word => word.toLowerCase() === wanted));
  if (named.length > 1) throw Error(`${named.length} devices are named ${text}. Enter an address instead.`);
  if (!named.length) {
    if (!/^[0-9a-f:.]*[:.][0-9a-f:.]*$/i.test(text)) {
      throw Error(`No device is named ${text}. Name it under Device names, or enter its IP address.`);
    }
    return {where: {[end]: text}, selector: {address: text}};
  }
  const [item] = named;
  const held = new Set(item.endpoints ?? [item.endpoint]);
  const nodes = endpoints.filter(node => held.has(node.endpoint));
  const where = {or: nodes.map(node =>
    ({capture_point: node.capture_point, scope: node.scope, [end]: node.address}))};
  if (item.valid_from_ns != null) {
    where[time + '_ge'] = item.valid_from_ns;
    where[time + '_lt'] = item.valid_until_ns;
  }
  const [{capture_point, scope, address}] = nodes;
  return {where, selector: nodes.length === 1 ? {capture_point, scope, address} : {}};
}

// The fields for a period, and what they ask for.
export function periodInputs(input) {
  return {
    from: input('from', 'From · UTC', {placeholder: '2024-01-31 08:00:00'}),
    until: input('until', 'Until · UTC, not included', {placeholder: '2024-01-31 09:00:00'}),
    time: input('time', 'From and until are for', {choices: Object.entries(TIME_OF).map(([key, [name]]) => [key, name])})
  };
}

// The field with the time that a period is for. A name of a device has to be valid at that time too.
export function periodField(read) {
  return TIME_OF[read.from || read.until ? read.time : ''][1];
}

export function periodTerms(read) {
  const {start, end, time_ns} = utcPeriod(read.from, read.until);
  const field = periodField(read);
  return {terms: [...start ? [{[field + '_ge']: start}] : [], ...end ? [{[field + '_lt']: end}] : []],
    selector: time_ns ? {time_ns} : {}};
}

export const PERIOD_HINT = '“From” and “Until” test the message that a row shows, or its request or its reply if you choose ' +
  'so. A long connection is decoded in parts, and a row can only be tested by the other message if both are in one part.';

// A row of a part does not know a message in another part, whose time could be in the period.
export function periodNotes(read, {parts}) {
  return parts && periodField(read) !== TIME_OF[''][1] ? ['Long connections are decoded in parts. If a request and its reply ' +
    `are in different parts, their rows can be missing here. Choose “${TIME_OF[''][0]}” to test each by its own time.`] : [];
}

// When the message of a row was sent. A tooltip has the times of both messages.
export function rowTime(row, time) {
  const both = [['Request', row.request_time_ns], ['Reply', row.response_time_ns]].filter(([, at]) => at != null);
  return el('time', {title: both.map(([name, at]) => name + ' ' + utcText(at)).join(' · ')}, utcText(time));
}

export function wholeNumber(text, name, maximum) {
  const value = /^(\d+|0x[0-9a-f]+)$/i.test(text) ? Number(text) : NaN;
  if (!(value <= maximum)) throw Error(`${name} must be a whole number from 0 to ${maximum}.`);
  return value;
}

// A form for one kind of search and the pages of its results. `fields` makes the inputs, of which
// one is the device. `query` makes the request from what they hold, and `row` shows one result.
// `relation` is the one to decode with.
export function searchPanel(context, {id, name, hint, relation, things, fields: inputs, query: ask, row: show}) {
  let fields;
  return taskPanel(context, id, name, ({snapshot, form, output, send, action}) => {
    const before = fields;
    fields = inputs(snapshot, send);
    for (const [key, old] of Object.entries(before ?? {})) fields[key].field.value = old.field.value;

    async function results(read, query, cursors = [], progress = null) {
      const page = cursors.length ? {cursor: cursors.at(-1)} : {};
      const data = await send('search-transactions', {snapshot, mode: 'available', ...query, ...page});
      const {counts} = data;
      const readings = new Map(data.maps.map(item => [item.row_id, item]));
      const waited = new Map(data.no_reply.map(item => [item.row, item]));
      const notes = [...damageNotes(data), ...coverageNotes(data, things), ...periodNotes(read, counts)];
      const signs = portSigns(data.two_ports);
      const first = cursors.length * PAGE;
      const more = action('Decode and search again', async () =>
        results(read, query, [], await decodeSessions(send, snapshot, query.selector, relation)));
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
          data.rows.length ? el('small', {}, 'One program made this list. A second one reads the packets again when you show the evidence of a result.') : null,
          signs.length ? el('ul', {class: 'port-signs'}, signs.map(({text, declaration}) =>
            el('li', {}, text, declaration ? taskDetails('What to add to the description', declaration) : null))) : null,
          progress ? taskHint(progress) : null,
          canDecode(data) ? more : null),
        ...data.rows.map(row => show(row, readings.get(row.id), () =>
          context.openTransaction(row, {operation: 'search-transactions', snapshot, ...query}), waited.get(row.id))),
        taskLine(cursors.length ? action('Previous page', () => results(read, query, cursors.slice(0, -1))) : null,
          data.next_cursor ? action('Next page', () => results(read, query, [...cursors, data.next_cursor])) : null),
        taskDetails('Search as sent', query));
    }

    const search = action('Search', async () => {
      output.replaceChildren();
      const read = Object.fromEntries(Object.entries(fields).map(([key, input]) => [key, input.read()]));
      return results(read, ask(read, read.device ? await fields.device.load() : null));
    }, true);
    form.addEventListener('keydown', event => {
      if (event.key === 'Enter' && event.target.tagName === 'INPUT') {
        event.preventDefault();
        search.click();
      }
    });
    form.append(taskHint(hint), taskGrid(...Object.values(fields).map(item => item.label)), taskLine(search));
  });
}

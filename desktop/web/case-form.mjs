// Save a case: choose what it has, see that counted by the server, agree to it and save it.
import {damageNote} from './damage.mjs';
import {fileSize} from './library.mjs';
import {button, el, facts} from './ui.mjs';

const CASE_NOTE = 20000;
const COMPLETE = 'self_contained';
const caseText = text => el('p', {class: 'tx-note'}, text);
const caseCount = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;

/** What a case can have, and what somebody else can and cannot check with it. */
const CASE_KINDS = {
  [COMPLETE]: ['Complete', 'It has every packet of this connection. Somebody else can check the packets and ' +
    'decode them again without this workspace.'],
  selected_records: ['Only the packets of this transaction', 'Somebody else can check these packets. They cannot ' +
    'decode the connection again, so they rely on you for the values and for which reply belongs to which request.'],
  references_only: ['No packets', 'It has the decoded values and says which packets they came from. Somebody else ' +
    'can see whether the file is intact, and needs the capture files to check anything more.']
};
const DEVICE_NAMES = [['related', 'Those of the devices in this connection'], ['none', 'None'],
  ['all', 'All names in this workspace']];

const PAIR_WORDS = {
  verified: 'The reply matches this request, and no other one.',
  candidate: 'Not verified. The reply could belong to another request.',
  ambiguous: 'Not clear. More than one request or reply fits.',
  none: 'There is no pair of a request and its reply.'
};

/** How sure the pair is, in words and as the analysis names it. */
export function pairText(pair) {
  return `${PAIR_WORDS[pair.association]} (${pair.pairing_status}, ${pair.pairing_reason})`;
}

function listedNames(names) {
  if (!names) return 'This snapshot has none';
  const sum = key => names.labels[key] + names.assets[key];
  return [`${sum('saved') || 'None'} saved`,
    sum('unrelated') && `${sum('unrelated')} of them of devices that are not in this connection`,
    sum('left_out') && `${sum('left_out')} not saved`].filter(Boolean).join(', ');
}

function listedIndexes(indexes) {
  const saved = indexes.filter(item => item.included), left = indexes.length - saved.length;
  const packets = saved.reduce((sum, item) => sum + item.packets, 0);
  const files = saved.slice(0, 3).map(item => item.file).join(', ') + (saved.length > 3 ? ` and ${saved.length - 3} more` : '');
  return [saved.length ? `For ${files}. They list ${caseCount(packets, 'packet')} by position and digest, also of other connections` : 'None',
    left && `${caseCount(left, 'capture file')} without one`].filter(Boolean).join('. ');
}

function listedTransactions({others}, complete) {
  if (!others) return 'Only this one';
  return `This one and ${caseCount(others, 'other')} ${complete ? 'in the same connection' : 'in the same packets'}`;
}

/** The first few of a list, so that a long one does not hide the rest of the contents. */
function firstFew(items, most, total = items.length) {
  const shown = items.slice(0, most);
  return shown.join(', ') + (total > shown.length ? ` and ${total - shown.length} more` : '');
}

const NOTE_KINDS = {comment: 'comment', hardware: 'hardware', system: 'operating system', application: 'program',
  interface: 'interface', description: 'description of an interface', filter: 'capture filter',
  address: 'address of the recorder', other: 'something else'};

/** What the recorder wrote beside the packets. It is in every case that has packets. */
function listedNotes({interfaces, notes, more}) {
  if (!notes.length) return 'None';
  const shown = notes.map(({kind, text}) =>
    `${NOTE_KINDS[kind] ?? kind} ${text === null ? 'that cannot be shown here' : `“${text}”`}`);
  const total = notes.length + more;
  return `${caseCount(total, 'note')} about ${caseCount(interfaces, 'interface')} and the packets: ${firstFew(shown, 12, total)}`;
}

const CITED = {correlation: 'the comparison of capture points', baseline: 'the alert, its run and its rules',
  coverage: 'what is missing from the capture'};

/** An alert comes with its whole run, and that can name devices that are in no saved packet. */
function listedCites(cites) {
  return Object.entries(cites).map(([kind, {other_addresses: devices, other_sessions: sessions}]) => {
    const others = [sessions && caseCount(sessions, 'other connection'),
      devices.length && `${caseCount(devices.length, 'other device')}: ${firstFew(devices, 5)}`].filter(Boolean).join(' and ');
    return (CITED[kind] ?? kind) + (others && ` (names ${others})`);
  }).join(', ');
}

/** What the server counted in the case that it would save. */
export function caseContents(data) {
  const [found] = data.findings, {packets, link: {part}} = found;
  const rest = packets.listed - packets.content;
  const captures = data.other_captures.map(item => item.point ?? `file ${item.file}`);
  return facts({
    'Packets with their content': [packets.content || 'None',
      rest && `${rest} more only by file, position and digest`].filter(Boolean).join(', '),
    'Connections': data.sessions + (part ? `, of which packets ${part.first} to ${part.last} of ${packets.session}` : ''),
    'Transactions': listedTransactions(found.transactions, data.mode === COMPLETE),
    'Request and reply': pairText(found.pairing),
    ...packets.content && {'Notes of the recorder': listedNotes(found.recorder)},
    'Names of devices': listedNames(found.annotations),
    'Packet indexes': listedIndexes(found.indexes),
    'Register map': found.register_maps ? `The whole file, ${caseCount(found.register_maps, 'map')}` : 'None',
    ...Object.keys(found.cites).length && {'Cites': listedCites(found.cites)},
    ...captures.length && {'Other captures': `The case names all captures of this snapshot, without their packets: ${firstFew(captures, 10)}`},
    ...found.search && {'Your search': 'The search that led here, as you gave it'},
    'Size': `${fileSize(data.bytes)} without your note`,
    'Place': `${data.folder} in the workspace. Nothing is sent anywhere.`
  });
}

/** What a case lacks that somebody would need to decode it again. */
const LACKS = {
  reproducible_with_sources: 'To decode it again, somebody needs the original capture files. The case does not have all packets and packet indexes itself.',
  selected_records: 'It has only the packets that the result cites, so the connection cannot be decoded again from it.'
};
export const lacks = closures => [...new Set(closures)].filter(state => state !== 'reproducible_offline')
  .map(state => LACKS[state] ?? state);

let caseForms = 0;

/** `select` finds the transaction and what cites it. Such a case is always complete. */
export function caseSaver({snapshot, send, select, cites = false, saved: tell = () => {}}) {
  const group = `case-kind-${++caseForms}`;
  let mode = COMPLETE;
  const choices = Object.entries(CASE_KINDS).filter(([kind]) => !cites || kind === COMPLETE).map(([kind, [name, says]]) =>
    el('label', {class: 'case-kind'},
      cites ? null : el('input', {type: 'radio', name: group, value: kind, checked: kind === mode, onChange() {
        mode = kind;
        names.hidden = kind !== COMPLETE;
        clear();
      }}), el('strong', {}, name), el('small', {}, says)));
  const named = el('select', {onChange: clear}, DEVICE_NAMES.map(([value, text]) => el('option', {value}, text)));
  const names = el('label', {}, 'Names of devices to save', named);
  const note = el('textarea', {rows: 3, maxlength: CASE_NOTE, autocomplete: 'off'});
  const contents = el('div');
  const status = el('div', {role: 'status'});
  // Contents that were shown for another choice say nothing about this one.
  function clear() {
    contents.replaceChildren();
    status.replaceChildren();
  }
  async function attempt(control, doing, run) {
    control.disabled = true;
    status.textContent = doing;
    try {
      await run();
    } catch (error) {
      const changed = error.message.startsWith('case_changed') && 'What the case would have is different now. Look at it again.';
      status.replaceChildren(el('span', {class: 'ws-error', role: 'alert'}, changed || error.message));
    } finally {
      control.disabled = false;
    }
  }
  function agree(text) {
    const box = el('input', {type: 'checkbox'});
    return {box, label: el('label', {class: 'case-agree'}, box, el('span', {}, text))};
  }
  function show(request, data) {
    const [{packets, annotations, closure, recorder}] = data.findings;
    const kept = annotations ? annotations.labels.saved + annotations.assets.saved : 0;
    const notes = recorder.notes.length + recorder.more;
    const consents = [
      packets.content && agree(`Save the content of ${caseCount(packets.content, 'packet')}` +
        `${notes ? ` and ${caseCount(notes, 'note')} of the recorder` : ''}. It can have passwords, addresses and process values.`),
      kept && agree(`Save ${caseCount(kept, 'name')} of devices with their roles.`)
    ].filter(Boolean);
    const save = button('Save as a case', () => {
      if (consents.some(({box}) => !box.checked)) {
        status.textContent = 'Confirm what the case has first.';
        return;
      }
      return attempt(save, 'Saving…', async () => {
        const result = await send('case-export', {...request, contents_sha256: data.contents_sha256,
          ...packets.content && {include_raw_bytes: true}, note: note.value.trim()});
        for (const {box} of consents) box.checked = false;
        status.replaceChildren(caseText('Saved and checked. Give the file to somebody else, and tell them the case ' +
          'digest in another way, so that they can see that it is this one. Nothing in the file shows who made it.'),
        facts({'File in the workspace': result.file, 'Case digest': result.manifest_sha256}));
        tell(result);
      });
    });
    contents.replaceChildren(...[damageNote(data)].filter(Boolean), caseContents(data),
      ...(request.mode === COMPLETE ? lacks([closure]) : []).map(caseText),
      ...consents.map(({label}) => label), el('div', {class: 'ws-actions'}, save));
  }
  const look = button('Show what would be saved', () => {
    clear();
    const chosen = {mode, annotations: mode === COMPLETE ? named.value : 'none'};
    return attempt(look, 'Counting. Nothing is saved yet…', async () => {
      const request = {snapshot, selections: [await select()], ...chosen};
      const data = await send('case-preview', request);
      // Somebody can choose again while this one is counted.
      if (mode !== chosen.mode || mode === COMPLETE && named.value !== chosen.annotations) return clear();
      show(request, data);
      status.replaceChildren();
    });
  });
  return el('div', {class: 'case-form'}, el('div', {role: 'group', 'aria-label': 'What the case has'}, choices), names,
    el('label', {}, 'Note · what this shows and why it matters', note), el('div', {class: 'ws-actions'}, look), contents, status);
}

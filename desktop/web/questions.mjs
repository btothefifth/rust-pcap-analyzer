// Ask which writes a device received before a time, and read the checked answer.
import {damageNote, damageNotes} from './damage.mjs';
import {utcNs, utcText} from './model.mjs';
import {button, el} from './ui.mjs';
import {taskDetails, taskGrid, taskHint, taskInput, taskLine, taskPanel} from './investigation-tools.mjs';
import {unitNumber} from './register-search.mjs';
import {canDecode, coverageNotes, decodeSessions, deviceInput} from './search-panel.mjs';
import {transactionPages} from './witnesses.mjs';

// How sure each statement of an answer is.
const SURE = {
  verified: 'read again from the packets',
  candidate: 'not certain',
  unknown: 'not known'
};
const REASON_WORDS = {
  device_name_unresolved: 'No device has this name or address. Name it under Device names.',
  device_name_ambiguous: 'Several devices have this name or address. Give one of them its own name.',
  context_changed: 'The evidence changed after your preview. Preview it again.',
  context_bytes: 'The evidence is too large for one answer. Choose an earlier time.',
  time_ms: 'The question took too long. Choose an earlier time.',
  capture_quality_unavailable: 'The capture is too large to check for lost packets, so none are reported here.'
};

function excludedNotes(excluded) {
  if (!excluded) return [];
  const list = (counts, name) => Object.entries(counts).map(([key, n]) => `${name} ${key} (${n})`).join(', ');
  const notes = [];
  if (Object.keys(excluded.units).length) {
    notes.push('Not listed, because you asked about one unit: requests to ' + list(excluded.units, 'unit') + '.');
  }
  if (Object.keys(excluded.functions).length) {
    notes.push('Not decoded, and might have changed data: ' + list(excluded.functions, 'function') + '.');
  }
  if (excluded.reply_without_request) {
    notes.push(`Replies to writes whose request was not captured: ${excluded.reply_without_request}.`);
  }
  if (excluded.request_time_unknown) {
    notes.push(`Writes at an unknown time: ${excluded.request_time_unknown}.`);
  }
  if (excluded.outside_label_validity) {
    notes.push(`Writes at a time when the device did not have this name: ${excluded.outside_label_validity}.`);
  }
  return notes;
}

function questionAnswer(data, open, more) {
  const evidence = new Map(data.evidence.map(item => [item.row, item]));
  const {coverage} = data;
  const stopped = data.reasons.filter(reason => REASON_WORDS[reason]).map(reason => REASON_WORDS[reason]);
  const matched = coverage?.counts.matched ?? 0;
  const earlier = matched - data.evidence.length;
  const notes = [...damageNotes(data), ...stopped, ...(coverage ? coverageNotes(coverage) : []), ...excludedNotes(data.excluded)];
  const candidates = data.claims.filter(claim => claim.asserted?.outcome === 'candidate').length;
  if (candidates) {
    notes.push(`Writes of which it is not certain whether the device accepted them: ${candidates}. ` +
      'Packets are missing, or a request with the same transaction ID got no reply or two, so their replies could belong to other requests.');
  }
  if (data.reasons.includes('earlier_writes_not_listed')) {
    notes.unshift(`${earlier} earlier writes are counted but not listed. Choose an earlier time to see them.`);
  }
  const said = (text, label) => el('p', {}, el('bdi', {}, text), ' ', el('strong', {class: 'question-label'}, label));
  const row = (item, ...parts) => el('div', {class: 'register-row'}, el('div', {}, parts),
    item ? button('Show evidence', () => open(item)) : null);
  // Each part of a claim is as sure as it says. A claim that the evidence does not support has its own words.
  const parts = claim => claim.outcome === 'supported' ? claim.statements.map(({text, outcome, label}) => said(text, SURE[outcome] ?? label))
    : [said(claim.text, claim.label)];
  const [totals, listed] = [true, false].map(kind => data.claims.filter(claim => (claim.kind === 'count') === kind));
  return el('div', {},
    el('div', {class: 'register-summary', 'data-complete': String(!data.partial)},
      el('strong', {}, !data.claims.length ? 'No answer'
        : `${matched} ${matched === 1 ? 'write' : 'writes'} before ${utcText(data.shutdown_ns)}` +
          (data.partial ? '. This answer is incomplete.' : '.')),
      ...totals.flatMap(parts),
      notes.length ? el('ul', {}, notes.map(text => el('li', {}, text))) : null,
      !data.claims.length && !notes.length ? taskHint(data.reasons.join(', ').replaceAll('_', ' ')) : null,
      coverage && canDecode(coverage) ? more : null),
    transactionPages(listed, claim => row(evidence.get(claim.citation?.row), ...parts(claim))),
    data.omitted.length ? el('div', {class: 'tx-caution'}, taskHint('The provider left out this evidence:'),
      transactionPages(data.omitted, item => row(evidence.get(item.row), said(item.text, 'not reported')))) : null,
    taskDetails('Question, query and checks', {device: data.device, query: data.query, calls: data.calls,
      reasons: data.reasons, coverage, quality: data.quality, context_sha256: data.context_sha256}));
}

export function questionPanel(context) {
  let fields;
  return taskPanel(context, 'ws-questions', 'What was written before a shutdown?', ({snapshot, form, output, send, action}) => {
    const before = fields;
    let approved = null;
    const changed = () => {
      approved = null;
      output.replaceChildren();
    };
    fields = {
      device: deviceInput('ws-question-device', snapshot, send, 'PLC-1 or 192.0.2.2'),
      time: taskInput('Shutdown · UTC', {id: 'ws-question-time', placeholder: '2024-01-31 08:00:00', onInput: changed}),
      unit: taskInput('Unit ID', {id: 'ws-question-unit', placeholder: 'All units', onInput: changed})
    };
    fields.device.field.addEventListener('input', changed);
    for (const [key, old] of Object.entries(before ?? {})) fields[key].field.value = old.field.value;

    function asked() {
      if (!fields.device.read()) throw Error('Enter a device name or address.');
      return {snapshot, provider: 'builtin', question: `Writes to ${fields.device.read()} before the shutdown`,
        shutdown_ns: utcNs(fields.time.read()),
        ...(fields.unit.read() && {unit_id: unitNumber(fields.unit.read())})};
    }
    async function answer(progress = null) {
      const data = await send('question', {...asked(), ...(approved && {approved_sha256: approved})});
      const more = action('Decode and ask again', async () => {
        approved = null;
        await answer(await decodeSessions(send, snapshot, data.query.selector));
      });
      output.replaceChildren(el('div', {}, progress ? taskHint(progress) : null,
        questionAnswer(data, row => context.openTransaction(row, {operation: 'search-transactions', ...data.query}), more)));
    }
    async function preview() {
      const data = await send('question-preview', asked());
      approved = data.context_sha256;
      output.replaceChildren(el('div', {}, damageNote(data), el('p', {class: 'tx-note tx-caution'}, data.warning),
        approved ? el('details', {open: true}, el('summary', {}, 'Exact data the answer uses · ', approved),
          el('pre', {class: 'json'}, data.context))
        : taskHint(data.reasons.map(reason => REASON_WORDS[reason] ?? reason.replaceAll('_', ' ')).join(' '))));
    }
    form.append(taskHint('Lists every write request the device received, in time order, with its reply. ' +
      'Fixed rules on this computer write the answer. No model is used and nothing is sent anywhere.'),
    taskGrid(...Object.values(fields).map(item => item.label)),
    taskLine(action('Preview the data', preview), action('Show writes', () => answer(), true)));
  });
}

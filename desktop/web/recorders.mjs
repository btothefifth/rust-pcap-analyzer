// Recorders that the server follows: how far their files are imported, and what holds them up.
import {count} from './model.mjs';
import {S, StaleResponse} from './state.mjs';
import {button, el, facts, panel} from './ui.mjs';

const RECORDER_PAUSE = 5000;
const RECORDER_SILENCE = 120;
const RECORDER_STATES = {
  current: 'Up to date',
  importing: 'Importing',
  decoding: 'Up to date · decoding Modbus',
  waiting: 'Waiting',
  failing: 'Failing · tries again'
};
const RECORDER_STOPS = {
  missing_file: 'a file is missing',
  refused_file: 'a file cannot be imported',
  two_files_one_number: 'two files have the same number',
  numbers_jump: 'the numbers jump too far'
};

function recorderDelay(seconds) {
  if (seconds == null) return 'Unknown';
  if (seconds < 90) return seconds.toFixed(seconds < 10 ? 1 : 0) + ' s';
  return seconds < 5400 ? Math.round(seconds / 60) + ' min' : (seconds / 3600).toFixed(1) + ' h';
}

const recorderPlace = value => value == null ? 'None yet' : String(value);

function recorderTrouble(report) {
  const found = [];
  const {stopped_by: stop, error, missing, refused, changed_after_import: changed, too_late: late} = report;
  if (error) found.push([error.error, error.artifact, error.action].filter(Boolean).join(' · '));
  if (stop) {
    const after = stop.goes_on_after == null ? 'It waits until this is settled.'
      : `It goes on after ${stop.goes_on_after} later files. ${stop.later_files} came.`;
    found.push(`Stopped at ${stop.place}: ${RECORDER_STOPS[stop.reason] ?? stop.reason}. ` +
      (stop.later_files == null ? 'It needs a decision.' : after));
  }
  if (missing?.count) found.push(`Given up: ${count(missing.count)} (${missing.first.join(', ')})`);
  for (const row of refused?.first ?? []) found.push(`Refused: ${row.file} · ${row.error} · ${row.action}`);
  if (changed?.count) found.push(`Written again after the import: ${changed.first.join(', ')}`);
  if (late?.count) found.push(`Came too late for a place: ${late.first.join(', ')}`);
  if (report.decoded_dropped) found.push('Decoded results were dropped to make room for newer ones.');
  if (report.decode_storage_full) found.push('There is no space for more decoded results.');
  const {decode_error: broken, not_decoded: undecoded} = report;
  if (broken) found.push('Decoding fails: ' + [broken.error, broken.artifact, broken.action].filter(Boolean).join(' · '));
  if (undecoded?.count) found.push(`Connections that could not be decoded: ${count(undecoded.count)}`);
  return found;
}

function recorderStatus({path, report, seconds_since_report: age, seconds_in_step: busy}) {
  // A step waits for people before it begins to work, and after an error the next one waits a minute.
  const began = busy > 1 ? ` · the step began ${recorderDelay(busy)} ago` : '';
  if (!report) {
    return el('div', {class: 'ws-section'}, el('p', {class: 'ws-message'}, path + ' · starting' + began));
  }
  const lines = recorderTrouble(report);
  if (age > RECORDER_SILENCE) {
    lines.unshift(`No report for ${recorderDelay(age)}. ` +
      'A step takes that long, waits for other work in this workspace, or hangs.');
  }
  if (report.condition === 'failing' && report.files == null) {
    return el('div', {class: 'ws-section'}, el('strong', {}, path),
      lines.map(line => el('span', {class: 'ws-error'}, line)));
  }
  const dropped = report.packets_dropped_by_recorder;
  return el('div', {class: 'ws-section'},
    el('strong', {}, `${report.capture_point} · ${report.recording}`),
    el('p', {class: 'ws-message'}, RECORDER_STATES[report.condition] ?? report.condition),
    lines.map(line => el('span', {class: 'ws-error'}, line)),
    facts({
      'Last report': recorderDelay(age) + ' ago' + began,
      'Searchable up to': recorderPlace(report.searchable_through),
      ...report.decode_pending != null && {'Decoded up to': recorderPlace(report.decoded_through)},
      'Finished by the recorder': recorderPlace(report.sealed_through),
      'Files waiting': count(report.pending.files) +
        (report.pending.files ? ` · oldest ${recorderDelay(report.pending.oldest_seconds)}` : ''),
      'Until searchable': `median ${recorderDelay(report.seconds_to_searchable.median)} · longest ${recorderDelay(report.seconds_to_searchable.longest)}`,
      'Dropped by the recorder': dropped ? count(dropped.packets) + ' packets' : 'Not reported'
    }));
}

// `pinned` names the snapshot on screen. A newer one replaces it only when asked to.
export function recorderPanel({current, request, adopt, pinned}) {
  const root = el('div', {id: 'ws-recorders'});
  const rows = el('div');
  const newest = el('div', {class: 'ws-actions'});
  if (!S.recorders) return {root, look() {}};
  root.append(panel('Recorders', 'FOLLOWING'), rows, newest);

  function show({recorders}) {
    rows.replaceChildren(...recorders.map(recorderStatus));
    const pins = name => recorders.map(row => row.report?.[name]).filter(Boolean);
    const [fresh, decoded] = [pins('snapshot'), pins('decoded_snapshot')];
    const choices = [];
    if (fresh.length && !fresh.includes(pinned())) {
      choices.push(button('Show the newest files', () => adopt(fresh[0]), {class: 'primary'}));
    }
    // A search of the newest ones may have to decode connections that went on since.
    if (decoded.length && ![...fresh, pinned()].some(pin => decoded.includes(pin))) {
      choices.push(button('Show the newest decoded files', () => adopt(decoded[0])));
    }
    newest.replaceChildren(...choices);
  }

  async function look() {
    try {
      current();
      show(await request('recorders', {}));
      current();
    } catch (error) {
      if (error instanceof StaleResponse) return;
      rows.replaceChildren(el('span', {class: 'ws-error', role: 'alert'}, error.message));
    }
    globalThis.setTimeout?.(look, RECORDER_PAUSE);
  }
  return {root, look};
}

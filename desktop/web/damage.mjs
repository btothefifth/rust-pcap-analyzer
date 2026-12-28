// Damaged captures: which ones an answer lacks, what is wrong with them, and their repair. And those
// that nobody has read as they are now, which an answer rests on.
import {count, utcText} from './model.mjs';
import {button, el, facts, panel} from './ui.mjs';

const DAMAGE_STATES = {
  missing: 'Files are missing',
  unreadable: 'Files cannot be read',
  corrupt: 'Files are damaged',
  incompatible: 'Made by a program that this one does not know'
};
const DAMAGE_REASONS = {
  file_missing: 'missing',
  size_changed: 'has another size than at its import',
  content_changed: 'has other bytes than at its import',
  link: 'is a link',
  no_file: 'something else is in its place',
  no_permission: 'may not be read',
  read_error: 'the disk cannot read it',
  unknown_record: 'its layout is unknown'
};
const DAMAGE_ACTIONS = {
  repair_input: 'Repair it. The index is made again from the capture, and the capture is taken from its original.',
  restore_backup: 'The record of this capture is damaged, and nothing else says what belongs to it. Restore the workspace from a backup.',
  check_disk: 'Check the disk and the permissions of the workspace.',
  update_program: 'Open the workspace with the version of the program that made it.'
};
const DAMAGE_LEFT = {
  restore_backup: 'only a backup has it',
  check_permissions: 'check its permissions',
  check_disk: 'the disk cannot read it. Check the disk',
  update_program: 'only the version of the program that made it can read it',
  folder_moved: 'its folder is a link. Put the folder back in its place',
  original_missing: 'its original is not in the capture directory. If it was moved, enter where it is now',
  original_changed: 'the original has other bytes now',
  recorder_files: 'its folder has too many files to look through. Enter the file itself',
  original_unreadable: 'the original cannot be read',
  needs_capture: 'it is made from a capture that is damaged too',
  other_bytes: 'these programs make other bytes than those of the import. Use the version that imported it',
  earlier_layout: 'it was imported by an earlier version. Only a backup has it'
};
const MADE_AGAIN = {
  rows: 'Rows of searches',
  plans: 'Division of long connections',
  search_documents: 'Search index of a recording',
  names: 'Record of object names',
  snapshots: 'Record of a snapshot',
  replay_records: 'Records of decoded results'
};

/** A capture as people know it. Without its record the name can be unknown. */
export function damagedName({capture_point: point, input}) {
  return typeof point === 'string' ? point : `Capture ${input.slice(0, 8)}`;
}

function damagePeriod({first_timestamp_ns: first, last_timestamp_ns: last}) {
  return first == null ? 'Unknown' : `${utcText(first)} to ${utcText(last)}`;
}

/** Why a request was refused that needs damaged captures. */
export function damageRefusal(rows) {
  return rows.map(row => `${damagedName(row)} is damaged: ${row.files[0].file} ` +
    `${DAMAGE_REASONS[row.reason] ?? row.reason}. ${DAMAGE_ACTIONS[row.action] ?? row.action}`).join(' ');
}

/** What an answer lacks or rests on unread. Nothing if it had everything. */
export function damageNotes({damaged_inputs: rows = [], unchecked_inputs: unread = []}) {
  return [...rows.map(row => `${damagedName(row)} is damaged, so its traffic is not here. See Damaged captures.`),
    ...unread.map(row => `${damagedName(row)}: ${uncheckedFiles(row)}, so this may rest on damaged data.`)];
}

function uncheckedFiles({unchecked}) {
  return `${count(unchecked)} ${unchecked === 1 ? 'file' : 'files'} not checked yet`;
}

const CHOICES = {annotation_revision: 'Names of devices', maps: 'Register map', ports: 'Ports of the devices'};
const LEFT_OUT = {missing: 'the file is gone', damaged: 'the file is damaged',
  superseded: 'an earlier version of the program did not take it over'};

/** Which choices of people the workspace goes on without. */
export function leftOutNotes({settings_left_out: rows = []}) {
  return rows.map(({setting, value, why}) => `${CHOICES[setting] ?? setting}` +
    `${setting === 'annotation_revision' ? `, set ${value}` : ''}: not used now, because ${LEFT_OUT[why] ?? why}. ` +
    (setting === 'annotation_revision' ? 'Choose a set with select-annotations.' : 'Choose it again in the next refresh.'));
}

function leftReason(row) {
  return (DAMAGE_LEFT[row.why] ?? row.why) + (row.led_to ? `. It leads to ${row.led_to}` : '');
}

export function damageNote(data) {
  const notes = damageNotes(data);
  return notes.length ? el('p', {class: 'tx-note tx-caution', role: 'status'}, notes.join(' ')) : null;
}

function damagedFiles(files, total, why) {
  return el('ul', {}, files.map(row => el('li', {}, el('code', {}, row.file), ' · ', why(row))),
    total > files.length ? el('li', {}, `and ${count(total - files.length)} more`) : null);
}

// `repaired` is called after a repair, whatever it could do.
export function damagePanel({request, current, repaired}) {
  const root = el('div', {id: 'ws-damage'});
  // What the last repair of each said.
  const outcomes = new Map();

  function outcome({restored_count: restored, left, left_count: more}) {
    return el('div', {role: 'status'},
      el('p', {}, `${count(restored)} ${restored === 1 ? 'file' : 'files'} restored.` + (more ? ' Not restored:' : '')),
      more ? damagedFiles(left, more, leftReason) : null);
  }

  function capture(row, isEarlier) {
    const original = el('input', {placeholder: 'folder, capture.pcap or recorder.json', autocomplete: 'off', list: 'captures',
      'aria-label': 'Original capture, if it was moved'});
    const status = el('div', {}, outcomes.get(row.input) ?? null);
    const repair = button('Repair', async () => {
      repair.disabled = true;
      status.textContent = 'Repairing. This reads the whole capture…';
      const path = original.value.trim();
      try {
        const done = await request('repair-input', {input: row.input, ...path && {path}});
        current();
        outcomes.set(row.input, outcome(done));
        await repaired();
      } catch (error) {
        current();
        status.replaceChildren(el('span', {class: 'ws-error', role: 'alert'}, error.message));
      } finally {
        repair.disabled = false;
      }
    });
    return el('div', {class: 'ws-detail', 'data-input': row.input},
      el('strong', {}, damagedName(row)),
      el('p', {class: 'ws-error'}, DAMAGE_STATES[row.state] ?? row.state),
      isEarlier ? el('p', {}, 'Only earlier snapshots have it.') : null,
      facts({'Affected time': damagePeriod(row)}),
      damagedFiles(row.files, row.file_count, file => DAMAGE_REASONS[file.reason] ?? file.reason),
      el('p', {}, DAMAGE_ACTIONS[row.action] ?? row.action),
      row.action === 'repair_input' ? el('div', {class: 'ws-actions'}, original, repair) : null, status);
  }

  /** Show what `status` says of the captures and of what was made again. */
  function show(data) {
    const {inputs, damaged_earlier: earlier = [], made_again: again = []} = data;
    const damaged = [...inputs.filter(row => row.state && row.state !== 'intact'), ...earlier];
    const unread = inputs.filter(row => row.unchecked);
    const failed = again.filter(row => row.state !== 'intact');
    const whole = [...outcomes.keys()].filter(input => !damaged.some(row => row.input === input));
    root.replaceChildren();
    if (damaged.length || whole.length) root.append(panel('Damaged captures', count(damaged.length)));
    if (damaged.length) {
      root.append(el('p', {class: 'tx-note'}, 'All other captures can be used. Nothing can be removed until this is repaired.'),
        ...damaged.map(row => capture(row, earlier.includes(row))));
    }
    root.append(...leftOutNotes(data).map(text => el('p', {class: 'tx-note tx-caution', 'data-left-out': ''}, text)));
    if (unread.length) {
      root.append(el('details', {class: 'ws-section tx-caution', open: true, 'data-unchecked': unread.length},
        el('summary', {}, 'Captures not checked yet'),
        el('p', {class: 'tx-note'}, 'Nobody has read these files as they are now, for example after a copy of the workspace. ' +
          'Each operation reads some of them, and verify-workspace reads all of them.'),
        el('ul', {}, unread.map(row => el('li', {}, `${damagedName(row)} · ${uncheckedFiles(row)}`)))));
    }
    for (const input of whole) {
      const name = [...inputs, ...earlier].find(row => row.input === input);
      root.append(el('p', {}, `${name ? damagedName(name) : input.slice(0, 8)} is intact again.`), outcomes.get(input));
      outcomes.delete(input);
    }
    if (again.length) {
      root.append(el('details', {class: 'ws-section' + (failed.length ? ' tx-caution' : ''), open: failed.length > 0},
        el('summary', {}, failed.length ? 'Index files that are damaged again and again · check the disk'
          : 'Index files that were damaged and made again'),
        el('ul', {}, again.map(row => el('li', {}, `${MADE_AGAIN[row.what] ?? row.what} · ${count(row.count)} ×` +
          (row.error ? ' · ' + [row.error.error, row.error.artifact, row.error.action].filter(Boolean).join(' · ') : ''))))));
    }
  }
  return {root, show};
}

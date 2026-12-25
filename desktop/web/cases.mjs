// Portable cases: save the selected transaction, and list, check and annotate what was saved.
import {taskGrid, taskHint, taskInput, taskLine, taskPanel} from './investigation-tools.mjs';
import {sessionWhen} from './session-explorer.mjs';
import {button, el, facts} from './ui.mjs';

const NOTE = 20000;

/** Below one transaction. `send` refuses an answer that comes after another selection. */
export function caseForm({snapshot, link, analysis_key, bundle_sha256, query, send}) {
  const note = taskInput('Note · what this shows and why it matters', {rows: 3, maxlength: NOTE});
  const consent = el('input', {type: 'checkbox'});
  const status = el('div', {role: 'status'});
  const save = button('Save as a case', async () => {
    if (!consent.checked) {
      status.textContent = 'Confirm that the case may include captured bytes.';
      return;
    }
    save.disabled = true;
    status.textContent = 'Saving…';
    try {
      const selection = {link, bundle_sha256, ...query && {query}, ...analysis_key && {analysis_key}};
      const saved = await send('case-export',
        {snapshot, selections: [selection], include_raw_bytes: true, note: note.read()});
      consent.checked = false;
      status.replaceChildren(taskHint('Saved and checked. Give the file to somebody else, and tell them the case ' +
        'digest in another way, so that they can see that it is this one.'),
      ...lacks(saved.closures).map(text => taskHint(text)),
      facts({'File in the workspace': saved.file, 'Case digest': saved.manifest_sha256}));
    } catch (error) {
      status.replaceChildren(el('span', {class: 'ws-error', role: 'alert'}, error.message));
    } finally {
      save.disabled = false;
    }
  });
  return el('details', {class: 'ws-section'}, el('summary', {}, 'Save this transaction as a case'),
    taskHint('A case is one file with the packets, the decoded values and how they were made. It can be checked ' +
      'on another computer without this workspace.'),
    note.label, taskLine(el('label', {}, consent, ' Include sensitive packet bytes'), save), status);
}

const WHOLE = 'reproducible_offline';
/** What a case lacks that somebody would need to decode it again. */
const LACKS = {
  reproducible_with_sources: 'To decode it again, somebody needs the original capture files. The case does not have all packets and packet indexes itself.',
  selected_records: 'It has only the packets that the result cites, so the connection cannot be decoded again from it.'
};
const KEPT = {
  available: 'Everything that it was made from is still in this workspace or in the case.',
  dependency_missing: 'Something that it was made from is no longer in this workspace.',
  dependency_mismatch: 'Something that it was made from was changed in this workspace.'
};

const lacks = closures => [...new Set(closures)].filter(state => state !== WHOLE).map(state => LACKS[state] ?? state);

function decodedAgain(row) {
  if (row.reproduction === 'reproduced') return 'Decoding the saved packets again gave the same result.';
  if (row.closure !== WHOLE) return 'The packets were not decoded again.';
  return 'The packets were not decoded again, because the programs here are not the ones that made it.';
}

function checkedPackets(findings) {
  const all = [...new Set(findings.map(row => row.records))];
  if (all.join() !== 'record_verified') return 'The packets are not in the case, so they were not checked.';
  return 'The packets have the digests that it names, and the decoded values follow from them.';
}

export function checkedCase(data) {
  const {findings, workspace} = data;
  const whole = findings.every(row => row.closure === WHOLE);
  return el('ul', {}, [
    data.manifest === 'expected_digest_matched' ? 'It is the case with this digest, and no file in it was changed.'
      : 'Its files belong together. No digest was given, so this does not show that it is the case that was sent to you.',
    checkedPackets(findings),
    ...new Set(findings.map(decodedAgain)),
    ...lacks(findings.map(row => row.closure)),
    workspace && (KEPT[workspace.outcome] ?? workspace.outcome),
    workspace && workspace.outcome !== 'available' && whole && 'The case itself has what it needs.',
    'This does not show who made it.'
  ].filter(Boolean).map(text => el('li', {}, text)));
}

export function casePanel(context) {
  return taskPanel(context, 'ws-cases', 'Saved cases', ({snapshot, form, output, send, action, session}) => {
    const path = taskInput('Case file · below the capture directory', {placeholder: 'received.zip'});
    const digest = taskInput('Case digest from the sender', {placeholder: 'SHA-256'});
    async function show(offset = 0) {
      const data = await send('case-list', offset ? {offset} : {});
      output.replaceChildren(
        taskHint(data.total ? `${data.total} saved in this workspace, the latest first.` : 'No case is saved in this workspace.'),
        ...data.cases.map(card),
        taskLine(offset ? action('Latest cases', () => show()) : null,
          data.next_offset === null ? null : action('Earlier cases', () => show(data.next_offset))));
    }
    function card(row) {
      if (row.damaged) {
        return el('details', {class: 'ws-section'}, el('summary', {}, 'Damaged case · ', sessionWhen(row.saved_ns)),
          taskHint('This file is not what was saved, so it cannot be used. With a copy of the case, put the copy in ' +
            'its place in the workspace. The panel does not replace it.'),
          facts({'File in the workspace': row.file, 'Case digest': row.manifest_sha256}));
      }
      const result = el('div');
      const note = taskInput('Note', {rows: 3, maxlength: NOTE});
      note.field.value = row.note;
      const [first] = row.findings;
      const here = first?.link?.snapshot === snapshot;
      const verify = action('Check it', async () => result.replaceChildren(checkedCase(
        await send('case-verify', {manifest_sha256: row.manifest_sha256, ...row.pin && {pin: row.pin}}))));
      const revise = action('Save as a new version', async () => {
        await send('case-revise', {manifest_sha256: row.manifest_sha256, note: note.read()});
        await show();
      });
      return el('details', {class: 'ws-section'},
        el('summary', {}, row.note.split('\n', 1)[0].slice(0, 120) || 'Case without a note', ' · ', sessionWhen(row.saved_ns)),
        facts({'File in the workspace': row.file, 'Case digest': row.manifest_sha256,
          ...row.previous && {'New version of': row.previous}}),
        ...lacks(row.findings.map(item => item.closure)).map(text => taskHint(text)),
        taskLine(verify, here ? session('Open its session', first.link)
          : first?.link && row.snapshot_kept ? action('Go to its snapshot', () => context.adopt(row.snapshot)) : null),
        result,
        row.note_cut ? taskHint('The note is longer than what is shown here. Change it on the command line.') : el('details', {},
          el('summary', {}, 'Change the note'), note.label, taskLine(revise)));
    }
    form.append(taskLine(action('Show saved cases', () => show())),
      el('details', {}, el('summary', {}, 'Take in a case from somebody else'), taskGrid(path.label, digest.label),
        taskLine(action('Check and keep it', async () => {
          const data = await send('case-import',
            {path: path.read(), ...digest.read() && {expected_manifest_sha256: digest.read()}});
          output.replaceChildren(checkedCase(data), facts({'Case digest': data.manifest_sha256}));
        }))));
  });
}

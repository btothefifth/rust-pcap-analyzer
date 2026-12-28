// Portable cases: save the selected transaction, and list, check and annotate what was saved.
import {caseSaver, lacks, pairText} from './case-form.mjs';
import {taskGrid, taskHint, taskInput, taskLine, taskPanel} from './investigation-tools.mjs';
import {sessionWhen} from './session-explorer.mjs';
import {damageNotes} from './damage.mjs';
import {el, facts} from './ui.mjs';

const NOTE = 20000;

/** Below one transaction. `send` refuses an answer that comes after another selection. */
export function caseForm({snapshot, link, analysis_key, bundle_sha256, query, send}) {
  const selection = {link, bundle_sha256, ...query && {query}, ...analysis_key && {analysis_key}};
  return el('details', {class: 'ws-section'}, el('summary', {}, 'Save as a case'),
    taskHint('A case is one file for somebody else, or for later. Choose what it has. You see what that is before anything is saved.'),
    caseSaver({snapshot, send, select: () => selection}));
}

const WHOLE = 'reproducible_offline';
const KEPT = {
  available: 'Everything that it was made from is still in this workspace or in the case.',
  dependency_missing: 'Something that it was made from is no longer in this workspace.',
  dependency_mismatch: 'Something that it was made from was changed in this workspace.'
};

function decodedAgain(row) {
  if (row.reproduction === 'reproduced') return 'Decoded again on this computer: the saved packets gave the same result.';
  if (row.closure !== WHOLE) return 'Not decoded again on this computer.';
  return 'Not decoded again on this computer, because the programs here are not the ones that made it.';
}

function checkedPackets(findings) {
  const all = [...new Set(findings.map(row => row.records))];
  if (all.join() !== 'record_verified') return 'The packets are not in the case, so nothing shows that the values came from them.';
  return 'The packets have the digests that it names, and each value is in its packet at the position that it gives.';
}

/** The sender names the ports. Those of Modbus say which end of a connection is the device. */
function portsText(ports) {
  if (!ports) return null;
  const named = [['modbus', 'Modbus'], ['dnp3', 'DNP3'], ['iec104', 'IEC 104']]
    .map(([name, title]) => `${title} ${(ports[name] ?? []).join(', ')}`);
  return `The case says on which ports the devices listen: ${named.join(' · ')}. For Modbus they decide which end of a ` +
    'connection is the device. Nothing in the packets shows whether they are right.';
}

export function checkedCase(data) {
  const {findings, workspace, unchecked_inputs: unread} = data;
  const whole = findings.every(row => row.closure === WHOLE);
  return el('ul', {}, [
    data.manifest === 'expected_digest_matched' ? 'Checksums: it is the case with this digest, and no file in it was changed.'
      : 'Checksums: its files belong together. No digest was given, so this does not show that it is the case that was sent to you.',
    checkedPackets(findings),
    ...new Set(findings.map(decodedAgain)),
    data.timeline_rebuilt === false && 'Another version of this program made the timeline. Its rows, values, times and changes are those that ' +
      'this version finds in the packets of the case. It gives other reasons for some rows.',
    whole && 'Somebody else can decode it again without the capture files and without a network, with the same programs.',
    ...lacks(findings.map(row => row.closure)),
    ...new Set(findings.map(row => 'Request and reply: ' + pairText(row.pairing))),
    findings.some(row => row.declared_start) && 'It is from a later part of a long connection. The case says what the packets ' +
      'before that part showed, and how sure its replies are rests on it. Only somebody with the capture files can check that.',
    ...new Set(findings.map(row => portsText(row.declared_ports))),
    ...damageNotes({unchecked_inputs: unread}).map(text => `The case says of the time when it was made: ${text}`),
    workspace && (KEPT[workspace.outcome] ?? workspace.outcome),
    workspace && workspace.outcome !== 'available' && whole && 'The case itself has what it needs.',
    ...damageNotes({unchecked_inputs: workspace?.unchecked_inputs}).map(text => `In this workspace now: ${text}`),
    'Nothing shows who made it. Anybody can make a case whose checks all pass.'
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
      if (row.older) {
        return el('details', {class: 'ws-section'}, el('summary', {}, 'Case of an earlier version · ', sessionWhen(row.saved_ns)),
          taskHint('This version cannot read it. Open the transaction again and save a new case, or use the earlier version.'),
          facts({'File in the workspace': row.file, 'Case digest': row.manifest_sha256}));
      }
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
          'Request and reply': [...new Set(row.findings.map(item => pairText(item.pairing)))].join(' '),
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

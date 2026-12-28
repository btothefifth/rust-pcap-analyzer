import assert from 'node:assert/strict';
import test from 'node:test';
import {casePanel, checkedCase} from './cases.mjs';
import {mountPanel, walk} from './dom-harness.test.mjs';

const snapshot = 'a'.repeat(64), other = 'b'.repeat(64);
const pairing = {association: 'verified', pairing_status: 'paired', pairing_reason: 'matching_identifiers_not_causality'};
const saved = (name, fields = {}) => ({
  manifest_sha256: name.repeat(64), file: `investigation/cases/${name}.zip`, bytes: 1000,
  saved_ns: '1700000000000000000', previous: null, pin: null, snapshot, snapshot_kept: true, mode: 'self_contained',
  note: 'Setpoint raised\nby hand', note_cut: false,
  findings: [{link: {snapshot, input: 'c'.repeat(64), session: 'd'.repeat(64)}, bundle_sha256: 'e'.repeat(64),
    pairing, closure: 'reproducible_offline', cites: []}],
  ...fields
});
const whole = {pairing, reproduction: 'reproduced', closure: 'reproducible_offline', records: 'record_verified'};
const outcome = fields => ({manifest_sha256: '1'.repeat(64), manifest: 'expected_digest_matched',
  findings: [whole], ...fields});

test('saved cases are listed, checked and get a new note', async () => {
  const link = {...saved('2').findings[0].link, snapshot: other};
  const pages = [
    {cases: [saved('1', {pin: 'f'.repeat(64), previous: '9'.repeat(64)}),
      saved('2', {note: '', snapshot: other, findings: [{...saved('2').findings[0], link}]})], total: 3, next_offset: 2},
    {cases: [saved('3', {snapshot: other, snapshot_kept: false, note_cut: true, mode: 'references_only',
      findings: [{link, closure: 'reproducible_with_sources',
        pairing: {...pairing, association: 'candidate', pairing_reason: 'candidate_unverified_boundary'}}]})], total: 3, next_offset: null}
  ];
  const ui = mountPanel(casePanel, snapshot, (op, args) => op === 'case-list' ? pages[args.offset ? 1 : 0]
    : op === 'case-verify' ? outcome({workspace: {outcome: 'dependency_missing'}}) : {});
  await ui.press('Show saved cases');
  assert.match(ui.text(), /3 saved in this workspace.*Setpoint raised · .*2023-11-14.*New version of/);
  assert.match(ui.text(), /The reply matches this request, and no other one\./);
  assert.match(ui.text(), /Case without a note/);
  assert.equal(ui.named('Open its session').length, 1);
  assert.equal(ui.named('Go to its snapshot').length, 1);
  await ui.press('Check it');
  assert.deepEqual(ui.sent.at(-1), ['case-verify', {manifest_sha256: '1'.repeat(64), pin: 'f'.repeat(64)}]);
  assert.match(ui.text(), /gave the same result\..*no longer in this workspace\..*itself has what it needs.*Nothing shows who made it/);
  await ui.press('Check it', 1);
  assert.deepEqual(ui.sent.at(-1), ['case-verify', {manifest_sha256: '2'.repeat(64)}]);
  const note = walk(ui.panel.root).find(n => n.tag === 'textarea');
  assert.equal(note.value, 'Setpoint raised\nby hand');
  note.value = 'Raised twice';
  await ui.press('Save as a new version');
  assert.deepEqual(ui.sent.slice(-2), [
    ['case-revise', {manifest_sha256: '1'.repeat(64), note: 'Raised twice'}], ['case-list', {}]]);
  await ui.press('Earlier cases');
  assert.deepEqual(ui.sent.at(-1), ['case-list', {offset: 2}]);
  // Its snapshot is gone and its note is not shown whole, so neither can be used here.
  for (const name of ['Open its session', 'Go to its snapshot', 'Save as a new version']) assert.equal(ui.named(name).length, 0);
  assert.match(ui.text(), /Not verified\. The reply could.*somebody needs the original capture files.*longer than what is shown/);
  await ui.press('Latest cases');
  await ui.press('Go to its snapshot').catch(() => {});
  assert.deepEqual(ui.adopted, [other]);
});

test('a damaged case hides no other', async () => {
  const {manifest_sha256, file, bytes, saved_ns, pin} = saved('4');
  const ui = mountPanel(casePanel, snapshot, () => ({
    cases: [{manifest_sha256, file, bytes, saved_ns, pin, damaged: 'invalid_case'}, saved('5')], total: 2, next_offset: null
  }));
  await ui.press('Show saved cases');
  assert.match(ui.text(), /Damaged case · .*not what was saved.*4\.zip.*Setpoint raised/);
  assert.equal(ui.named('Check it').length, 1);
});

test('a case of an earlier version is not called damaged', async () => {
  const {manifest_sha256, file, bytes, saved_ns, pin} = saved('6');
  const ui = mountPanel(casePanel, snapshot, () => ({
    cases: [{manifest_sha256, file, bytes, saved_ns, pin, older: true}], total: 1, next_offset: null
  }));
  await ui.press('Show saved cases');
  assert.match(ui.text(), /Case of an earlier version · .*save a new case/);
  assert.doesNotMatch(ui.text(), /Damaged/);
  assert.equal(ui.named('Check it').length, 0);
});

test('a case from somebody else is checked with and without its digest', async () => {
  const ui = mountPanel(casePanel, snapshot, (_op, args) => outcome({
    manifest: args.expected_manifest_sha256 ? 'expected_digest_matched' : 'integrity_only',
    findings: [{...whole, reproduction: 'reproduction_unavailable'}]
  }));
  const [path, digest] = walk(ui.panel.root).filter(n => n.tag === 'input');
  path.value = 'received.zip';
  await ui.press('Check and keep it');
  assert.deepEqual(ui.sent.at(-1), ['case-import', {path: 'received.zip'}]);
  assert.match(ui.text(), /belong together. No digest was given.*programs here are not the ones/);
  digest.value = '1'.repeat(64);
  await ui.press('Check and keep it');
  assert.deepEqual(ui.sent.at(-1),
    ['case-import', {path: 'received.zip', expected_manifest_sha256: '1'.repeat(64)}]);
  assert.match(ui.text(), /Checksums: it is the case with this digest, and no file in it was changed/);
});

test('the result of a check says no more than what was checked', () => {
  const text = fields => checkedCase(outcome(fields)).textContent;
  const lost = {workspace: {outcome: 'dependency_missing'}};
  const partial = {...whole, reproduction: 'reproduction_unavailable'};
  assert.match(text(lost), /no longer in this workspace\.The case itself has what it needs/);
  const cited = text({...lost, findings: [{...partial, closure: 'selected_records'}]});
  assert.match(cited, /digests that it names.*Not decoded again on this computer\..*only the packets that the result cites/);
  const none = text({...lost, findings: [{...partial, closure: 'reproducible_with_sources', records: 'unavailable'}]});
  assert.match(none, /packets are not in the case, so nothing shows that the values came from them.*needs the original capture files/);
  for (const shown of [cited, none]) assert.doesNotMatch(shown, /itself has what it needs|programs here/);
  assert.doesNotMatch(text({manifest: 'integrity_only'}), /changed/);
  // Decoded again here, and can be decoded again elsewhere, are two statements.
  const unknown = text({findings: [{...partial}]});
  assert.match(unknown, /Not decoded again on this computer, because.*Somebody else can decode it again without the capture files/);
  for (const shown of [cited, none]) assert.doesNotMatch(shown, /Somebody else can decode it again/);
  for (const [association, says] of [['verified', /no other one/], ['candidate', /Not verified/], ['ambiguous', /Not clear/],
    ['none', /There is no pair/]]) assert.match(text({findings: [{...whole, pairing: {...pairing, association}}]}), says);
  assert.match(text({findings: [{...whole, declared_start: true}]}), /later part of a long connection.*Only somebody with the capture files/);
  assert.doesNotMatch(text({findings: [{...whole, declared_start: false}]}), /later part/);
  const ports = {dnp3: [20000], iec104: [2404], modbus: [502, 5020]};
  assert.match(text({findings: [{...whole, declared_ports: ports}]}), /devices listen: Modbus 502, 5020 · DNP3 20000 · IEC 104 2404/);
  assert.doesNotMatch(text({findings: [{...whole, declared_ports: null}]}), /devices listen/);
  const unread = unchecked => ({unchecked_inputs: [{input: 'e'.repeat(64), capture_point: 'line-5', unchecked}]});
  const saved = text({...unread(3), workspace: {outcome: 'available', ...unread(1)}});
  assert.match(saved, /when it was made: line-5: 3 files not checked yet.*In this workspace now: line-5: 1 file not checked yet/);
  assert.doesNotMatch(text({}), /not checked yet/);
  const alone = {association: 'none', pairing_status: 'unpaired', pairing_reason: 'no_response'};
  assert.match(text({findings: [{...whole, pairing: alone}]}),
    /There is no pair of a request and its reply\. \(unpaired, no_response\)/);
});

test('a timeline of another version is said to have other reasons', () => {
  const told = fields => checkedCase(outcome(fields)).textContent;
  assert.match(told({timeline_rebuilt: false}), /Another version of this program made the timeline\. .*other reasons for some rows/);
  for (const fields of [{}, {timeline_rebuilt: true}]) assert.doesNotMatch(told(fields), /timeline/);
});

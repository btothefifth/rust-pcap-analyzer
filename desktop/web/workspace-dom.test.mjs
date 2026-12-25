// Both the HTTP bridge and the controller test drive the investigator view.
// The expected frame is always the oracle's frame local to its member.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {harness, selectField, walk} from './dom-harness.test.mjs';

export function workspaceOracle(mode) {
  assert.ok(['modbus', 'dnp3'].includes(mode));
  const root = new URL('../../fixtures/rotated/' + mode + '/', import.meta.url);
  const {target} = JSON.parse(readFileSync(new URL('expected.json', root))).sessions;
  const field = target.fields.find(f => f.name === (mode === 'modbus' ? 'read_start_zero_based' : 'iin'));
  assert.deepEqual(field.spans.map(s => s.hex), mode === 'modbus' ? ['ab', 'cd'] : ['90', '08']);
  assert.deepEqual(field.spans.map(s => s.member), [1, 2]);
  return {root, target, field};
}

export function indexedPage({snapshot, link}) {
  return {snapshot, next_cursor: null, group_by: null, coverage: {sessions: 1, gaps: [], untimed: 0},
    rows: [{session: link.session, input: link.input, link, frame_count: '7', payload_bytes: '124',
      transport: 'tcp', initiator_ip: '192.0.2.1', initiator_port: 41000,
      responder_ip: '192.0.2.2', responder_port: 502,
      first_ns: '1700000000000000001', last_ns: '1700000001000000001', capture_point: 'left',
      scope: {section: 0, interface: 0, link_interface: null, vlans: [7, 9], tunnel_path: []},
      application_candidates: ['modbus'], tcp_signs: ['midstream']}]};
}

export async function workspaceMarks(mode, data) {
  const {target, field} = workspaceOracle(mode);
  const {snapshot, link} = data;
  assert.equal(link.session, target.identity);
  const ui = harness(async (path, args, post) => {
    assert.equal(post, true);
    if (path === 'workspace/status') return {snapshot, inputs: []};
    assert.equal(args.snapshot, snapshot);
    if (path === 'workspace/search-sessions') {
      const page = indexedPage(data);
      page.rows[0].frame_count = String(target.packets.length);
      page.rows[0].responder_port = mode === 'modbus' ? 502 : 20000;
      return page;
    }
    if (path === 'workspace/unassigned') return {snapshot, rows: []};
    assert.equal(path, 'workspace/open');
    assert.equal(args.link, link);
    return data;
  });
  await ui.run("S.view='Investigator'; render()");
  await ui.click(ui.button('main', 'Open session'));
  await selectField(ui, field.role, field.name, '0x' + field.value.toString(16));
  const inspector = ui.roots.get('inspector');
  assert.ok(ui.roots.get('main').textContent.includes(snapshot));
  assert.equal(walk(inspector).filter(n => n.tag === 'mark').length, 2);
  const rows = walk(inspector).filter(n => n.className === 'tx-witness');
  assert.equal(rows.length, field.spans.length);
  for (const [i, span] of field.spans.entries()) {
    const packet = target.packets.find(p => p.label === span.label);
    assert.equal(rows[i].attrs['data-member'], String(packet.member));
    assert.equal(rows[i].attrs['data-frame'], packet.frame);
    assert.ok(rows[i].textContent.includes('Version ' + packet.object.version));
    assert.ok(rows[i].textContent.includes('Record offset ' + packet.record_offset));
    assert.match(rows[i].textContent, /record_verified/);
    assert.doesNotMatch(rows[i].textContent, /audited/);
    const marks = walk(rows[i]).filter(n => n.tag === 'mark');
    assert.deepEqual(marks.map(n => [n.attrs.title, n.textContent]),
      [['Packet offset ' + span.packet_offset, span.hex]]);
  }
  assert.equal(ui.roots.get('notice').textContent, '');
}

if (process.argv[2]) {
  let length = 0;
  const chunks = [];
  for await (const chunk of process.stdin) {
    length += chunk.length;
    assert.ok(length <= (8 << 20), 'workspace response too large');
    chunks.push(chunk);
  }
  await workspaceMarks(process.argv[2], JSON.parse(Buffer.concat(chunks).toString('utf8')));
}

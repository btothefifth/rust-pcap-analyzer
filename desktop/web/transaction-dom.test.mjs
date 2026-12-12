// The desktop HTTP integration test pipes a real /api/bundles JSON response to
// this process. Drive the same view, pagination and field clicks as app.test.mjs.
import assert from 'node:assert/strict';
import {transactionUI, walk} from './dom-harness.test.mjs';

async function response() {
  let length = 0;
  const chunks = [];
  for await (const chunk of process.stdin) {
    length += chunk.length;
    assert.ok(length <= (16 << 20), 'bundle response too large');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

// A request and response can both contain registers. Follow the actual pager
// until the requested role, field name and value are visible in one row.
async function selectField(ui, role, name, value) {
  const layer = walk(ui.roots.get('main')).find(n =>
    n.tag === 'section' && n.textContent.includes('Decoded values'));
  assert.ok(layer, 'missing decoded values layer');
  for (;;) {
    const controls = walk(layer).filter(n => n.tag === 'button');
    const field = controls.find(n => n.className === 'tx-field' &&
      n.textContent.startsWith(role + name) && n.textContent.includes(value));
    if (field) return ui.click(field);
    const next = controls.find(n => n.textContent === 'Next →');
    assert.ok(next && !('disabled' in next.attrs), 'missing field ' + name);
    const previous = layer.textContent;
    await ui.click(next);
    assert.notEqual(layer.textContent, previous, 'field pager did not advance');
  }
}

async function checkFixture(mode) {
  assert.ok(['modbus', 'omitted', 'conflict', 'duplicate', 'gap'].includes(mode));
  const {bundles} = await response();
  assert.equal(bundles.length, 1);
  const omitted = mode === 'omitted';
  const ui = await transactionUI(requested => {
    assert.equal(requested, omitted);
    return bundles;
  }, undefined, omitted);
  const main = ui.roots.get('main');
  const inspector = ui.roots.get('inspector');
  if (mode === 'modbus' || omitted) {
    await selectField(ui, 'request', 'read_start_zero_based', '0xabcd');
    assert.deepEqual(ui.marks(), omitted ? [['4'], ['5']] : [['4', 'ab'], ['5', 'cd']]);
    await selectField(ui, 'response', 'register_u16', '0x1234');
    assert.deepEqual(ui.marks(), omitted ? [['6'], ['7']] : [['6', '12'], ['7', '34']]);
    if (omitted) {
      assert.match(main.textContent, /Payload bytes omitted/);
      assert.match(inspector.textContent, /Payload bytes omitted/);
    }
  } else if (mode === 'conflict') {
    await ui.click(ui.find('competing witnesses'));
    assert.match(main.textContent, /conflicting_capture_bytes/);
    assert.match(inspector.textContent, /Alternative 1.*Alternative 2/s);
    assert.deepEqual(ui.marks(), [['6', 'b7'], ['7', 'b6']]);
  } else if (mode === 'duplicate') {
    await ui.click(ui.find('duplicate bytes'));
    assert.match(inspector.textContent, /Duplicate witness/);
    const header = ['05', '64', '11', '44', '01', '00', '02', '00', 'b7', '3b'];
    assert.deepEqual(ui.marks(), [['6', ...header], ['7', ...header]]);
  } else {
    await ui.click(ui.find('Sequence gap'));
    assert.match(main.textContent, /missing_capture_bytes/);
    assert.match(inspector.textContent, /Sequence gap/);
    assert.deepEqual(ui.marks(), []);
  }
  assert.equal(ui.roots.get('notice').textContent, '');
}

// A generic node --test discovery run has no response stream.
if (process.argv[2]) await checkFixture(process.argv[2]);

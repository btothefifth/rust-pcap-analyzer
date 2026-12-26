// Work only with the selected bundle. Packet frame numbers may recur across members.
import {jobApi} from './api.mjs';
import {StaleResponse, requireBinding} from './state.mjs';
import {button, el, jsonPreview} from './ui.mjs';

const CHECK_BASES = [
  ['stored_bundle', 'Stored bundle', 'Compare with the stored value only.'],
  ['source_records', 'Source records', 'Check packet records, interpreting blocks and spans.'],
  ['reproduced_derivation', 'Reproduce derivation', 'Run the named producer and compare its output.']
];

export function evidenceState(value) {
  const tone = ['span', 'derived'].includes(value) ? ''
    : ['interpreted', 'candidate'].includes(value) ? 'candidate'
    : ['verified', 'observed', 'paired'].includes(value) ? 'observed'
    : ['contradicted', 'conflicting'].includes(value) ? 'rejected' : 'incomplete';
  return el('span', {class: 'badge ' + tone}, value);
}

export function transactionPages(entries, draw, size = 8, initial = 0) {
  const block = el('div');
  function page(at) {
    const end = Math.min(entries.length, at + size);
    block.replaceChildren(...entries.slice(at, end).map((item, i) => draw(item, at + i)));
    if (entries.length > size) {
      block.append(el('div', {class: 'tx-pager'},
        button('← Previous', () => page(at - size), {disabled: !at}),
        el('small', {}, `${at + 1}–${end} of ${entries.length}`),
        button('Next →', () => page(end), {disabled: end === entries.length})));
    }
  }
  page(Math.floor(Math.max(0, initial) / size) * size);
  return block;
}

// A check is all or nothing. Never keep a previous result next to new check settings.
export function referenceChecks(bundle, references, binding, settings, workspaceCheck) {
  const output = el('div', {'aria-live': 'polite'});
  let generation = 0;
  const choices = CHECK_BASES.map(([basis, label, hint], i) => {
    const input = el('input', {type: 'checkbox', value: basis, onChange: () => {
      generation++;
      output.replaceChildren();
    }});
    input.checked = i === 0;
    return {input, control: el('label', {class: 'tx-choice'}, input,
      el('span', {}, label, el('small', {}, hint)))};
  });
  async function check() {
    requireBinding(binding);
    const n = ++generation;
    const guard = () => {
      if (n !== generation) throw new StaleResponse();
    };
    const bases = choices.filter(c => c.input.checked).map(c => c.input.value);
    if (!bases.length) {
      output.textContent = 'Choose a basis first.';
      return;
    }
    output.textContent = 'Checking references…';
    try {
      const request = {bundle_sha256: bundle.bundle_sha256, references, bases};
      const {results} = workspaceCheck
        ? await workspaceCheck(binding, request, guard)
        : await jobApi(binding, 'bundles/check', {...request, ...settings}, true, false, guard);
      const expected = new Set(references.flatMap(id => bases.map(b => id + '/' + b)));
      const rows = results.map(r => {
        if (!expected.delete(r.reference + '/' + r.basis) ||
            !['verified', 'contradicted', 'unavailable'].includes(r.outcome)) {
          throw Error('Unexpected check result');
        }
        return el('div', {class: 'tx-result'}, el('code', {}, r.basis), evidenceState(r.outcome),
          el('small', {title: r.reference}, r.reference.slice(0, 12), ' · ', r.reason));
      });
      if (expected.size) throw Error('Incomplete check result');
      output.replaceChildren(...rows);
    } catch (e) {
      requireBinding(binding);
      guard();
      output.textContent = 'No results. ' + e.message;
    }
  }
  return el('section', {class: 'block'}, el('h3', {}, 'Check cited evidence'),
    choices.map(c => c.control), button('Check references', check, {class: 'tx-check'}), output);
}

const packetKey = record => record.member + '/' + record.frame;

// Only lines intersecting a selected span are needed. Page very long spans and
// keep a separate viewport per packet, so the second witness is never hidden.
function packetLines(hex, spans) {
  if (typeof hex !== 'string' || hex.length % 2 || !/^[0-9a-f]*$/.test(hex)) {
    throw Error('Invalid witness bytes');
  }
  const lines = new Map();
  for (const {packet_offset: start, length} of spans) {
    if (!Number.isSafeInteger(start) || start < 0 || !Number.isSafeInteger(length) ||
        length <= 0 || start + length > hex.length / 2) throw Error('Invalid witness extent');
    for (let i = start; i < start + length; i++) {
      const at = i - i % 8;
      lines.set(at, (lines.get(at) ?? 0) | (1 << (i - at)));
    }
  }
  return transactionPages([...lines.keys()].sort((a, b) => a - b), at => {
    const row = el('div', {class: 'tx-bytes'}, el('small', {}, '0x' + at.toString(16).padStart(4, '0')));
    for (let i = at; i < Math.min(at + 8, hex.length / 2); i++) {
      const selected = lines.get(at) & (1 << (i - at));
      row.append(el(selected ? 'mark' : 'span', {title: 'Packet offset ' + i},
        hex.slice(2 * i, 2 * i + 2)));
    }
    return row;
  });
}

export function witnessIndex(bundle, verification) {
  const refs = new Map(bundle.references.map(r => [r.sha256, r]));
  const packets = new Map(bundle.packets.map(p => [packetKey(p), p]));
  function resolve(id) {
    if (!refs.has(id)) throw Error('Reference absent from this transaction');
    return refs.get(id);
  }
  // A field span may be a strict subrange of a repeated observation.
  // Equal values at unrelated stream offsets are not retransmissions.
  const duplicates = new Map();
  for (const r of bundle.observations) {
    if (r.status !== 'observed') continue;
    for (const id of r.witnesses.slice(1)) {
      const span = resolve(id);
      const key = packetKey(span);
      if (!duplicates.has(key)) duplicates.set(key, []);
      duplicates.get(key).push(span);
    }
  }
  function witnesses(ids, status) {
    const groups = new Map();
    for (const id of ids) {
      const ref = resolve(id);
      if (ref.type !== 'span') throw Error('Expected a packet span');
      const key = packetKey(ref);
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(ref);
    }
    return [...groups].map(([key, spans], index) => {
      const {member, frame} = spans[0];
      const heading = (member ? 'Member ' + member + ' · ' : '') + 'Frame ' + frame;
      const duplicate = spans.some(s => duplicates.get(key)?.some(d =>
        d.packet_offset <= s.packet_offset &&
        d.packet_offset + d.length >= s.packet_offset + s.length));
      const label = status === 'conflicting' ? 'Alternative ' + (index + 1)
        : duplicate ? 'Duplicate witness' : 'Witness ' + (index + 1);
      const offsets = spans.map(s => s.length === 1 ? String(s.packet_offset)
        : '[' + s.packet_offset + ', ' + (s.packet_offset + s.length) + ')');
      const excerpt = bundle.payload_bytes_omitted
        ? el('small', {}, 'Payload bytes omitted')
        : packetLines(packets.get(key)?.hex, spans);
      return el('section', {class: 'tx-witness', 'data-frame': frame, 'data-member': member},
        el('div', {class: 'tx-top'}, el('strong', {}, heading), el('small', {}, label)),
        verification ? el('small', {class: 'ws-record'}, spans[0].object.store, '/',
          spans[0].object.key, ' · Version ', spans[0].object.version,
          ' · Record offset ', spans[0].record_offset, ' · ', verification) : null,
        el('small', {}, offsets.length > 1 ? 'Packet offsets ' : 'Packet offset ', offsets.join(', ')), excerpt,
        el('details', {}, el('summary', {}, 'Spans & hashes'), jsonPreview(spans)));
    });
  }
  return {resolve, witnesses};
}

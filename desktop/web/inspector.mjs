// The evidence inspector: one event, what it was derived from and what was derived from it,
// and the packet bytes behind it.
import {bytes, overlaps, packetRefs} from './model.mjs';
import {S, StaleResponse, beginInspection, jobBinding, requireBinding} from './state.mjs';
import {jobApi} from './api.mjs';
import {$, badge, button, el, facts, jsonPreview, panel} from './ui.mjs';
import {decodedPanel} from './decoded-fields.mjs';
import {applyFieldFilter} from './events.mjs';

// Show one event. `origin` is the binding of the control that offered it, so a control left
// over from an earlier job or an earlier inspection cannot open anything.
export async function inspect(sequence, origin = jobBinding()) {
  requireBinding(origin);
  beginInspection(sequence);
  const binding = jobBinding(S.inspection);
  const d = await jobApi(binding, 'event', {sequence});
  requireBinding(binding);
  const e = d.event;
  const n = $('#inspector');
  n.replaceChildren(panel('Evidence inspector', 'EVENT ' + sequence + ' · RUN ' + binding.job));
  n.append(
    el(
      'div',
      {class: 'block'},
      badge(e.status),
      facts({
        'Kind': e.kind,
        'Protocol': e.protocol ?? 'Unknown / not applicable',
        'Session / window': e.session ?? 'Not assigned',
        'Stream range': e.stream_range
          ? `${e.stream_range.start}…${e.stream_range.end}`
          : 'Not applicable',
        'Reconstructed hash': e.evidence.reconstructed_sha256 ?? 'No reconstructed bytes'
      })
    )
  );

  const fields = decodedPanel(e,
    selection => focusField(e, binding, selection, 0),
    (path, value) => {
      requireBinding(binding);
      return applyFieldFilter(binding, e.protocol, path, value);
    });
  if (fields) n.append(fields);

  const relations = el('div', {class: 'block'}, el('h3', {}, 'Evidence relationships'));
  for (const [label, ids] of [
    ['Inputs', d.parents],
    ['Derived', d.children]
  ]) {
    relations.append(el('small', {}, label + ': '));
    for (const id of ids) {
      relations.append(button('#' + id, () => inspect(id, binding), {class: 'relation'}));
    }
    if (!ids.length) relations.append(el('small', {}, 'none in this bounded query'));
    relations.append(el('br'));
  }
  if (d.truncated) {
    relations.append(el('small', {}, 'Relationship preview reached its explicit limit.'));
  }
  n.append(relations);

  const refs = packetRefs(e);
  const source = el('div', {class: 'block'}, el('h3', {}, 'Original source bytes'));
  for (const r of refs.slice(0, 16)) {
    source.append(
      button('Frame ' + r.frame, () => showHex(r.frame, e, binding), {class: 'relation'})
    );
  }
  if (!refs.length) {
    source.append(el('small', {}, 'No direct packet reference. Follow the related input events.'));
  }
  n.append(source);
  const spans = el(
    'details',
    {class: 'block'},
    el('summary', {}, `${d.spans.length} selected source spans`),
    jsonPreview(d.spans)
  );
  n.append(
    spans,
    el(
      'details',
      {class: 'block'},
      el('summary', {}, 'Structured event (bounded preview)'),
      jsonPreview(e)
    )
  );

  if (refs.length) await showHex(refs[0].frame, e, binding);
  requireBinding(binding);
  document
    .querySelectorAll('tr[data-seq]')
    .forEach(r => r.classList.toggle('selected', r.dataset.seq === sequence));
}

function focusField(event, binding, selection, index) {
  const {frame, ranges} = selection.fragments[index];
  return showHex(frame, event, binding, Math.floor(ranges[0][0] / 256) * 256, selection);
}

// Show 256 bytes of one packet, marking a selected field or the event's source spans.
// A later request for bytes makes this one stale.
async function showHex(frame, event, binding, start = 0, selection = null) {
  requireBinding(binding);
  const request = ++S.hexRequest;
  const check = () => {
    if (request !== S.hexRequest) throw new StaleResponse();
  };
  const p = await jobApi(binding, 'packet', {frame, start, count: 256}, false, false, check);
  requireBinding(binding);
  check();
  const part = selection?.fragments.find(item => item.frame === frame);
  const captured = Number(p.captured_length);
  if (part && (!Number.isSafeInteger(captured) ||
      !part.ranges.every(([, end]) => end <= captured))) {
    throw Error('The selected field falls outside the captured frame.');
  }
  const values = bytes(p.hex);
  const n = el(
    'div',
    {class: 'block', id: 'hex-block'},
    el('h3', {}, 'Packet ' + frame + ' · hash checked · run ' + binding.job)
  );
  n.append(
    el('small', {}, `Source offset ${p.source_start} · ${p.captured_length} captured bytes`)
  );
  if (part) {
    const onPage = part.ranges.some(([a, b]) => a < start + values.length && start < b);
    n.append(el('code', {class: 'decoded-focus', role: 'status'},
      selection.path, onPage ? '' : ' · No selected bytes on this page'),
      button('Clear field selection', () => showHex(frame, event, binding, start), {class: 'relation'}));
    if (selection.fragments.length > 1) {
      const choices = el('div', {'aria-label': 'Contributing frames'});
      selection.fragments.forEach((item, index) => choices.append(
        button('Field · Frame ' + item.frame, () => focusField(event, binding, selection, index), {
          class: 'relation', 'aria-pressed': String(item === part)
        })));
      n.append(choices);
    }
  }

  const pre = el('div', {class: 'hex'});
  const ranges = part?.ranges ?? (event?.evidence?.spans ?? [])
    .filter(s => s.frame === frame)
    .map(s => [BigInt(s.packet_start), BigInt(s.packet_start) + BigInt(s.end) - BigInt(s.start)]);
  for (let i = 0; i < values.length; i += 16) {
    const row = el(
      'div',
      {},
      (BigInt(start) + BigInt(i)).toString(16).padStart(8, '0') + '  '
    );
    for (let j = i; j < Math.min(i + 16, values.length); j++) {
      const absolute = BigInt(start + j);
      const selected = ranges.some(([a, b]) => overlaps(absolute, absolute + 1n, a, b));
      row.append(el(selected ? 'mark' : 'span', {}, values[j].toString(16).padStart(2, '0') + ' '));
    }
    pre.append(row);
  }

  // List the events whose source spans lie in the bytes shown.
  const showDerived = async () => {
    const r = await jobApi(
      binding,
      'reverse',
      {frame, start, end: Math.min(start + 256, Number(p.captured_length))},
      false,
      false,
      check
    );
    const result = el('div', {}, el('small', {}, 'Direct span-derived events: '));
    for (const e of r.rows) {
      result.append(
        button('#' + e.sequence, () => inspect(e.sequence, binding), {class: 'relation'})
      );
    }
    if (!r.rows.length) {
      result.append(
        el('small', {}, 'No direct source-span derivatives; packet references remain separate.')
      );
    }
    n.append(result);
  };
  n.append(
    pre,
    el(
      'div',
      {class: 'row'},
      button('← Bytes', () => showHex(frame, event, binding, Math.max(0, start - 256), selection), {
        disabled: start === 0
      }),
      button('More bytes →', () => showHex(frame, event, binding, start + 256, selection), {
        disabled: BigInt(start + 256) >= BigInt(p.captured_length)
      }),
      button('Derived from viewport', showDerived)
    )
  );
  $('#hex-block')?.remove();
  $('#inspector').append(n);
  if (part) (pre.querySelector('mark') ?? n).scrollIntoView({block: 'nearest', inline: 'nearest'});
}

// Transaction evidence is a separate, deterministic selection over the bound source.
// Indexed event paging remains available independently in the same view.
import {jobApi} from './api.mjs';
import {S, beginInspection, jobBinding, requireBinding} from './state.mjs';
import {$, button, el, facts, jsonPreview, panel, safe} from './ui.mjs';
import {evidenceState, referenceChecks, transactionPages, witnessIndex} from './witnesses.mjs';

function transactionLabel(bundle) {
  return `${bundle.protocol.toUpperCase()} · Flow ${bundle.flow} · Transaction ${bundle.transaction}`;
}

function layer(number, title, ...body) {
  return el('section', {class: 'tx-layer'}, el('h3', {}, el('span', {}, number), title), ...body);
}

function rangeLabel(range) {
  const end = BigInt(range.offset) + BigInt(range.length);
  return `Direction ${range.direction} · [${range.offset}, ${end})`;
}

function fieldValue(value) {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
    return value + ' · 0x' + value.toString(16);
  }
  return typeof value === 'object' ? JSON.stringify(value) : String(value);
}

function transactionDetail(bundle, binding, selected) {
  const {resolve, witnesses} = witnessIndex(bundle);
  const inspector = $('#inspector');
  const obs = bundle.observations;
  const pair = bundle.pairing;
  let active;
  let initial;

  // A new subject also invalidates a pending check on the old one.
  function show(subject, control, scroll = false) {
    requireBinding(binding);
    if (!selected()) return;
    beginInspection();
    const current = jobBinding(S.inspection, binding.render);
    active?.setAttribute('aria-pressed', 'false');
    control?.setAttribute('aria-pressed', 'true');
    active = control;
    const {title, status, note, reference, spans = []} = subject;
    const cited = reference ? [reference] : spans;
    const detail = el('div', {id: 'transaction-inspection'},
      panel('Evidence inspector', bundle.protocol.toUpperCase() + ' · ' + bundle.transaction),
      el('div', {class: 'block tx-subject'}, el('small', {}, transactionLabel(bundle)),
        el('div', {class: 'tx-top'}, el('strong', {}, title), evidenceState(status)),
        el('div', {}, note)));
    inspector.replaceChildren(detail);
    if (spans.length) {
      detail.append(...witnesses(spans, status));
    } else if (status === 'missing') {
      detail.append(el('p', {class: 'tx-note'}, 'Sequence gap. No captured bytes cover this range.'));
    }
    if (reference) {
      const ref = resolve(reference);
      const inputs = transactionPages(ref.inputs ?? [], (id, i) => {
        const source = resolve(id);
        const label = source.type === 'span' ? 'Frame ' + source.frame : source.kind;
        return button('Input ' + (i + 1) + ' · ' + label, () => {
          requireBinding(current);
          show({title: label, status: source.type, reference: id,
            note: source.sha256, spans: source.type === 'span' ? [id] : []});
        }, {class: 'relation', title: id});
      });
      detail.append(el('details', {class: 'block'}, el('summary', {}, 'Reference & inputs'),
        inputs, jsonPreview(ref)));
    }
    if (cited.length) detail.append(referenceChecks(bundle, cited, current));
    inspector.scrollTop = 0;
    if (scroll && globalThis.matchMedia?.('(max-width: 900px)').matches) {
      inspector.setAttribute('tabindex', '-1');
      inspector.focus({preventScroll: true});
      inspector.scrollIntoView({block: 'start'});
    }
  }

  function pick(content, subject, className, preferred = false) {
    const control = button(content, () => show(subject, control, true), {
      class: className, 'aria-pressed': 'false', 'aria-controls': 'inspector'
    });
    if (!initial || preferred) initial = {control, subject};
    return control;
  }

  const issue = obs.findIndex(r => r.status !== 'observed');
  const observations = transactionPages(obs, (r, i) => {
    const repeated = r.status === 'observed' && r.witnesses.length > 1;
    const label = rangeLabel(r);
    const note = repeated ? `${r.witnesses.length} witnesses · duplicate bytes`
      : r.status === 'missing' ? 'Sequence gap'
      : r.status === 'conflicting' ? `${r.witnesses.length} competing witnesses`
      : r.status === 'truncated' ? 'Captured length below original'
      : `${r.witnesses.length} witness${r.witnesses.length === 1 ? '' : 'es'}`;
    return pick([el('code', {}, label), el('small', {}, note), evidenceState(r.status)],
      {title: label, status: r.status, note, spans: r.witnesses}, 'tx-range', i === issue);
  }, 5, issue);

  const fields = transactionPages(bundle.fields, (f, i) => {
    const value = fieldValue(f.value);
    const subject = {title: f.name, status: f.status, note: f.role + ' · ' + value,
      reference: f.reference, spans: f.witnesses};
    const field = pick([
      el('span', {}, el('small', {}, f.role), el('strong', {}, f.name)),
      el('code', {}, value), evidenceState(f.status)
    ], subject, 'tx-field', issue < 0 && i === 0);
    if (!f.address_reference) return field;
    const address = 'Register ' + f.address;
    return el('div', {}, field, pick([address, evidenceState(pair.status)], {
      title: address, status: pair.status, note: pair.reason, reference: f.address_reference
    }, 'tx-address'));
  });

  const undecoded = transactionPages(bundle.undecoded, region =>
    el('div', {class: 'tx-undecoded'},
      el('strong', {}, 'Undecoded · Direction ' + region.direction),
      region.reference ? pick(region.reason, {title: 'Undecoded region',
        status: 'undecoded', note: region.reason, reference: region.reference}, 'tx-address')
        : el('div', {}, region.reason),
      transactionPages(region.ranges, i => {
        const r = obs[i];
        return pick([rangeLabel(r), evidenceState(r.status)], {
          title: rangeLabel(r), status: r.status, note: region.reason, spans: r.witnesses
        }, 'tx-address');
      })));

  const pairing = pick([el('span', {}, pair.reason), evidenceState(pair.status)], {
    title: 'Transaction pairing', status: pair.status, note: pair.reason, reference: pair.reference
  }, 'tx-pair');
  const content = el('div', {class: 'tx-detail'},
    el('details', {class: 'tx-origin'},
      el('summary', {}, 'Selection · ', bundle.bundle_sha256.slice(0, 16), '… · ',
        bundle.payload_bytes_omitted ? 'Payload bytes omitted' : 'Packet bytes included'),
      facts({'Bundle SHA-256': bundle.bundle_sha256,
        'Snapshot SHA-256': bundle.snapshot_sha256 ?? 'No investigation snapshot',
        'Run': binding.job, 'Capture': S.status.source_name})),
    layer('01', 'Observed bytes', observations),
    layer('02', 'Decoded values', undecoded, fields,
      !bundle.fields.length ? el('small', {}, 'No decoded fields in this transaction.') : null),
    layer('03', 'Transaction pairing', pairing,
      pair.boundaries.length ? el('small', {}, 'Limiting boundaries · ', pair.boundaries.join(', ')) : null),
    layer('04', 'Interpretations', bundle.interpretations.length
      ? transactionPages(bundle.interpretations, value => jsonPreview(value))
      : el('small', {}, 'No register map interpretation is attached.')));
  show(initial.subject, initial.control);
  return content;
}

export async function transactions(main, binding, tools, redraw) {
  beginInspection();
  $('#inspector').replaceChildren(panel('Evidence inspector', 'TRANSACTION'));
  const omitted = S.omitPayload;
  tools.append(button(omitted ? 'Include packet bytes' : 'Omit payload bytes', () => {
    requireBinding(binding);
    S.omitPayload = !omitted;
    return redraw();
  }));
  if (omitted) {
    main.append(el('p', {class: 'tx-note tx-caution'},
      'Payload bytes omitted. Decoded values, addresses, timing and hashes can still identify traffic.'));
  }
  const pending = el('p', {class: 'tx-note', role: 'status'}, 'Building transaction evidence…');
  main.append(pending);
  let data;
  try {
    data = await jobApi(binding, 'bundles', {payload_bytes_omitted: omitted}, true);
  } catch (error) {
    requireBinding(binding);
    pending.textContent = 'No transaction evidence loaded. ' + error.message;
    return;
  }
  const {bundles} = data;
  if (!bundles.length) {
    pending.textContent = 'No supported transactions in this capture. Browse indexed events for other observations.';
    return;
  }
  pending.remove();
  const options = el('select', {'aria-label': 'Transaction'});
  for (const [i, b] of bundles.entries()) {
    if (b.payload_bytes_omitted !== omitted) throw Error('Unexpected payload mode');
    options.append(el('option', {value: i}, transactionLabel(b) + ' · ' + b.pairing.status));
  }
  const body = el('div');
  const position = el('small');
  let selection = 0;
  function select(index) {
    requireBinding(binding);
    const revision = ++selection;
    S.transactionIndex = index;
    options.selectedIndex = index;
    position.textContent = `${index + 1} of ${bundles.length}`;
    prev.disabled = index === 0;
    next.disabled = index === bundles.length - 1;
    body.replaceChildren();
    $('#inspector').replaceChildren();
    body.append(transactionDetail(bundles[index], binding, () => selection === revision));
  }
  const prev = button('←', () => select(options.selectedIndex - 1), {'aria-label': 'Previous transaction'});
  const next = button('→', () => select(options.selectedIndex + 1), {'aria-label': 'Next transaction'});
  options.addEventListener('change', () => safe(() => select(options.selectedIndex)));
  main.append(el('div', {class: 'tx-select'}, options, prev, position, next), body);
  select(Math.min(S.transactionIndex, bundles.length - 1));
}

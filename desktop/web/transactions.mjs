// Transaction evidence is a separate, deterministic selection over the bound source.
// Indexed event paging remains available independently in the same view.
import {jobApi} from './api.mjs';
import {S, beginInspection, jobBinding, requireBinding} from './state.mjs';
import {$, button, el, facts, jsonPreview, panel, safe} from './ui.mjs';
import {evidenceState, referenceChecks, transactionPages, witnessIndex} from './witnesses.mjs';

function transactionLabel(bundle) {
  return `${bundle.protocol.toUpperCase()} · Flow ${bundle.flow} · Transaction ${bundle.transaction}`;
}

// A pair is a candidate if part of the connection was not captured, or if other messages with its
// identifier have no partner. The names end alike for every protocol, see
// docs/streaming/CONTRACT.md.
function pairState({status, reason}) {
  return status === 'paired' && reason.endsWith('unverified_boundary') ? 'candidate' : status;
}

// What a reply has in common with its request. An IEC 104 command has no number of its own.
const NUMBER = {modbus: 'transaction ID', dnp3: 'sequence number', iec104: 'type and address'};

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

// Keep wire values separate from the operator's overlay. The engine supplies
// exact decimal/rational strings, ordered bits and the reason for its choice.
function registerOverlay(bundle, byReference, pick, settings) {
  if (bundle.protocol !== 'modbus') {
    return el('small', {}, 'Register maps apply to Modbus transactions only.');
  }
  if (!settings.register_map_sha256) {
    return el('small', {}, S.registerMap
      ? 'Register map off. Apply it to interpret the decoded registers.'
      : 'No register map is configured for this workspace.');
  }
  if (!bundle.interpretations.length) {
    return el('small', {}, 'No register interpretations for this transaction.');
  }
  const rows = transactionPages(bundle.interpretations, item => {
    const location = [item.role, item.space, item.address ?? 'address unknown'].join(' · ');
    const name = item.name ?? 'Register';
    const reading = item.status === 'interpreted' && item.value !== null
      ? [item.value, item.unit].filter(v => v !== null && v !== '').join(' ')
      : item.reason;
    const spans = new Set();
    for (const id of item.field_references) {
      const field = byReference.get(id);
      if (!field) throw Error('Map input absent from this transaction');
      for (const span of field.witnesses) spans.add(span);
    }
    const label = [item.map_id, item.version].filter(v => v != null).join(' · ');
    return pick([
      el('span', {}, el('small', {}, location), el('strong', {}, name)),
      el('span', {}, el('code', {}, reading), el('small', {}, label)),
      evidenceState(item.status)
    ], {
      title: name, status: item.status, reference: item.reference, spans: [...spans],
      note: el('span', {}, location, el('strong', {class: 'tx-reading'}, reading)),
      interpretation: item
    }, 'tx-field tx-interpretation');
  });
  return el('div', {}, el('small', {},
    'Zero-based addresses. Engineering values depend on the selected map and do not establish equipment state.'), rows);
}

function mapSelection(item) {
  const details = {
    'Reason': item.reason,
    'Raw bits': item.raw_bits,
    'Conversion': item.conversion,
    'Map ID': item.map_id,
    'Version': item.version,
    'Map SHA-256': item.map_sha256,
    'Matched scope': item.matched_scope,
    'Request (Unix ns)': item.request_unix_ns
  };
  if (item.role === 'response') {
    details['Response (Unix ns)'] = item.response_unix_ns;
    if (item.response_version != null) details['Response version'] = item.response_version;
  }
  return el('section', {class: 'block'}, el('h3', {}, 'Register map selection'), facts(details));
}

function transactionDetail(bundle, binding, selected, settings, workspace) {
  const {resolve, witnesses} = witnessIndex(bundle, workspace?.verification);
  const inspector = $('#inspector');
  const byReference = new Map(bundle.fields.map(field => [field.reference, field]));
  const obs = bundle.observations;
  const pair = bundle.pairing;
  const state = pairState(pair);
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
    if (subject.interpretation) detail.append(mapSelection(subject.interpretation));
    if (reference) {
      const ref = resolve(reference);
      const inputs = transactionPages(ref.inputs ?? [], (id, i) => {
        const source = resolve(id);
        const field = byReference.get(id);
        const label = source.type === 'span' ? 'Frame ' + source.frame : field?.name ?? source.kind;
        return button('Input ' + (i + 1) + ' · ' + label, () => {
          requireBinding(current);
          show({title: label, status: field?.status ?? source.type, reference: id,
            note: field ? field.role + ' · ' + fieldValue(field.value) : source.sha256,
            spans: field?.witnesses ?? (source.type === 'span' ? [id] : [])});
        }, {class: 'relation', title: id});
      });
      detail.append(el('details', {class: 'block'}, el('summary', {}, 'Reference & inputs'),
        inputs, jsonPreview(ref)));
    }
    if (cited.length) detail.append(referenceChecks(bundle, cited, current, settings, workspace?.check));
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
    return el('div', {}, field, pick([address, evidenceState(state)], {
      title: address, status: state, note: pair.reason, reference: f.address_reference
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

  const pairing = pick([el('span', {}, pair.reason), evidenceState(state)], {
    title: 'Transaction pairing', status: state, note: pair.reason, reference: pair.reference
  }, 'tx-pair');
  const overlay = layer('04', 'Interpretations', workspace && !bundle.interpretations.length
    ? el('small', {}, 'No register interpretations in this snapshot.')
    : registerOverlay(bundle, byReference, pick, settings));
  const items = bundle.interpretations;
  const interpreted = items.filter(item => item.status === 'interpreted').length;
  const jump = settings.register_map_sha256 && items.length
    ? button(`${interpreted} interpreted · ${items.length - interpreted} unavailable ↓`, () => {
        requireBinding(binding);
        overlay.setAttribute('tabindex', '-1');
        overlay.focus({preventScroll: true});
        overlay.scrollIntoView({block: 'start'});
      }, {class: 'tx-jump'})
    : null;
  const content = el('div', {class: 'tx-detail'}, jump,
    el('details', {class: 'tx-origin'},
      el('summary', {}, 'Selection · ', bundle.bundle_sha256.slice(0, 16), '… · ',
        bundle.payload_bytes_omitted ? 'Payload bytes omitted' : 'Packet bytes included'),
      facts({'Bundle SHA-256': bundle.bundle_sha256,
        'Snapshot SHA-256': bundle.snapshot_sha256 ?? 'No investigation snapshot',
        ...(workspace ? {'Session': workspace.link.session, 'Input': workspace.link.input}
          : {'Run': binding.job, 'Capture': S.status.source_name})})),
    layer('01', 'Observed bytes', observations),
    layer('02', 'Decoded values', undecoded, fields,
      !bundle.fields.length ? el('small', {}, 'No decoded fields in this transaction.') : null),
    layer('03', 'Transaction pairing', pairing,
      state === 'candidate' ? el('small', {}, 'Part of the connection was not captured',
        pair.reason.startsWith('matched_by_order') ? `, or a request with this ${NUMBER[bundle.protocol]} got no reply or two` : '',
        '. The reply could belong to another request.') : null,
      pair.boundaries.length ? el('small', {}, 'Limiting boundaries · ', pair.boundaries.join(', ')) : null),
    overlay);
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
  // Pin the exact file chosen for this render on every follow-up check too.
  const settings = {payload_bytes_omitted: omitted};
  const map = S.registerMap;
  if (map) {
    const enabled = S.applyMap;
    if (enabled) settings.register_map_sha256 = map.sha256;
    const toggle = button(enabled ? 'Remove register map' : 'Apply register map', () => {
      requireBinding(binding);
      S.applyMap = !enabled;
      return redraw();
    }, {'aria-pressed': String(enabled)});
    main.append(el('div', {class: 'tx-map'},
      el('details', {}, el('summary', {}, 'Modbus register map · ', enabled ? 'On' : 'Off',
        ' · ', map.capture_point),
        facts({'Capture point': map.capture_point, 'File SHA-256': map.sha256})), toggle));
  }
  if (omitted) {
    main.append(el('p', {class: 'tx-note tx-caution'},
      'Payload bytes omitted. Decoded values, addresses, timing and hashes can still identify traffic.'));
  }
  const pending = el('p', {class: 'tx-note', role: 'status'}, 'Building transaction evidence…');
  main.append(pending);
  let data;
  try {
    data = await jobApi(binding, 'bundles', settings, true);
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
  transactionList(main, binding, bundles, settings);
}

// Both a single-capture job and a pinned workspace session supply the same
// transaction bundles. Each owns its selection and reference-check route.
export function transactionList(main, binding, bundles, settings, workspace = null) {
  const options = el('select', {'aria-label': 'Transaction'});
  for (const [i, b] of bundles.entries()) {
    if (b.payload_bytes_omitted !== settings.payload_bytes_omitted) throw Error('Unexpected payload mode');
    options.append(el('option', {value: i}, transactionLabel(b) + ' · ' + pairState(b.pairing)));
  }
  const body = el('div');
  const position = el('small');
  let selection = 0;
  function select(index) {
    requireBinding(binding);
    workspace?.guard();
    const revision = ++selection;
    if (!workspace) S.transactionIndex = index;
    options.selectedIndex = index;
    position.textContent = `${index + 1} of ${bundles.length}`;
    prev.disabled = index === 0;
    next.disabled = index === bundles.length - 1;
    body.replaceChildren();
    $('#inspector').replaceChildren();
    body.append(transactionDetail(bundles[index], binding, () => {
      workspace?.guard();
      return selection === revision;
    }, settings, workspace));
    if (workspace?.below) body.append(workspace.below(bundles[index]));
  }
  const prev = button('←', () => select(options.selectedIndex - 1), {'aria-label': 'Previous transaction'});
  const next = button('→', () => select(options.selectedIndex + 1), {'aria-label': 'Next transaction'});
  options.addEventListener('change', () => safe(() => select(options.selectedIndex)));
  main.append(el('div', {class: 'tx-select'}, options, prev, position, next), body);
  select(workspace ? 0 : Math.min(S.transactionIndex, bundles.length - 1));
}

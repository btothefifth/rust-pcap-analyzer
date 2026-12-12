import {bytes, count, productFields, shortValue, timestamp} from './model.mjs';
import {jobApi} from './api.mjs';
import {S, beginInspection, jobBinding, requireBinding, StaleResponse} from './state.mjs';
import {button, el, facts, jsonPreview, safe} from './ui.mjs';
import {icon} from './icons.mjs';

const BYTE_PAGE = 256;
const hexAt = n => n.toString(16).toUpperCase().padStart(4, '0');
// Link and ICMPv6 observations carry their own ranges without an application message.
const FIELD_OBSERVATIONS = new Set([
  'icmpv6',
  'lldp', 'bacnet_mstp', 'ieee802154', 'socketcan', 'ptp', 'goose', 'sampled_values', 'ethercat', 'profinet_rt', 'powerlink', 'stp'
]);

function localSpans(item, frame) {
  return (item?.evidence?.spans ?? []).filter(s => s.frame === frame).map(s => {
    const start = Number(s.packet_start);
    return [start, start + Number(BigInt(s.end) - BigInt(s.start))];
  });
}

function wireSection(title, hint, open, ...content) {
  return el('details', {open}, el('summary', {}, icon('chevron', 14), title, el('small', {}, hint)), ...content);
}

function wireGrid(page, ranges, choose) {
  const grid = el('div', {class: 'wire-grid', tabindex: 0, 'aria-label': 'Packet hex and ASCII'});
  const values = bytes(page.hex);
  for (let i = 0; i < values.length; i += 16) {
    const offset = Number(page.packet_start) + i;
    const raw = el('span', {class: 'hex-words'});
    const ascii = el('span', {class: 'hex-text'});
    for (const [j, value] of values.slice(i, i + 16).entries()) {
      const pos = offset + j;
      const attrs = {
        class: ranges.some(([a, b]) => pos >= a && pos < b) ? 'hit' : '',
        title: 'Offset ' + pos + ' · ' + value,
        onClick: () => choose(pos)
      };
      raw.append(el('span', attrs, value.toString(16).padStart(2, '0')));
      ascii.append(el('span', attrs, value > 31 && value < 127 ? String.fromCharCode(value) : '.'));
    }
    grid.append(el('div', {class: 'hex-row'}, el('span', {}, hexAt(offset)), raw, ascii));
  }
  if (!values.length) grid.append('This frame contains no captured bytes.');
  return grid;
}

function wireFields(event, frame, select, items, product) {
  function fieldButton(field, ranges) {
    const label = shortValue(field.name).replaceAll('_', ' ');
    const item = {ranges, label};
    item.node = button([el('span', {}, label), el('b', {}, shortValue(field.value))], () => select(item), {
      class: 'wire-field', title: 'Show contributing bytes in frame ' + frame
    });
    items.push(item);
    return item.node;
  }
  const discovery = event.protocol === 'icmpv6' && event.data?.metadata?.neighbor_discovery;
  if (discovery && discovery.status !== 'framed') {
    return [wireSection('Neighbor Discovery', shortValue(discovery.kind).replaceAll('_', ' '), true,
      el('p', {class: 'wire-note'}, 'Decoder note · ', shortValue(discovery.status).replaceAll('_', ' ')))];
  }
  if (product) {
    const {fields, warnings} = product;
    const {support = event.data.metadata?.neighbor_discovery?.status, issues} = event.data;
    const notes = Array.isArray(issues) ? issues.slice(0, 8).map(issue =>
      el('p', {class: 'wire-note'}, 'Decoder note · ', shortValue(issue).replaceAll('_', ' '))) : [];
    if (issues?.length > 8) notes.push(el('p', {}, 'Showing the first 8 decoder notes.'));
    const title = 'Decoded fields · ' + fields.length + ' in frame';
    return [wireSection(title, support, true, notes,
      fields.map(field => fieldButton(field, field.ranges)),
      warnings.map(warning => el('p', {class: 'wire-note'}, warning)))];
  }
  const {semantic_subset, object_fields, object_semantic_subset, object_semantic_subsets} = event.data;
  const subset = semantic_subset ?? object_fields ?? object_semantic_subset;
  const reports = subset ? (subset.interpretations ?? [subset]) :
    (object_semantic_subsets ?? []).map(fragment => fragment.object_fields);
  const groups = [];
  for (const report of reports) {
    for (const record of report.records ?? []) {
      const fields = [];
      for (const field of record.fields ?? []) {
        const ranges = localSpans(field, frame);
        if (!ranges.length) continue;
        fields.push(fieldButton(field, ranges));
        if (items.length === 128) break;
      }
      if (fields.length) {
        const context = [report.context, record.kind].filter(Boolean).join(' · ');
        groups.push(wireSection(context.replaceAll('_', ' '), fields.length + ' fields', true, fields));
      }
      if (items.length === 128) return [...groups, el('p', {}, 'Preview limited to 128 fields.')];
    }
  }
  return groups;
}

export async function frameDetails(dock, row, origin, follow, related, message = row.messages[0]) {
  requireBinding(origin);
  beginInspection();
  const binding = jobBinding(S.inspection, origin.render);
  dock.replaceChildren(el('p', {class: 'empty'}, 'Checking frame ' + row.frame + '…'));
  const net = row.network;
  const observation = message ?? (FIELD_OBSERVATIONS.has(net?.protocol) ? net : null);
  const [packet, detail] = await Promise.all([
    jobApi(binding, 'packet', {frame: row.frame, start: 0, count: BYTE_PAGE}),
    observation ? jobApi(binding, 'event', {sequence: observation.seq}) : null
  ]);
  requireBinding(binding);
  const event = detail?.event;
  const items = [];
  const data = el('div', {class: 'wire-data'});
  const label = el('small', {role: 'status'});
  let active = null;
  let page = packet;
  const product = productFields(event, row.frame, packet.captured_length);
  const whole = product?.whole ?? localSpans(event, row.frame);
  let ranges = whole;
  function draw() {
    const offset = Number(page.packet_start);
    const stop = offset + page.hex.length / 2;
    const length = Number(page.captured_length);
    const mark = ranges.map(([a, b]) => hexAt(a) + (b > a + 1 ? '–' + hexAt(b - 1) : '')).join(', ');
    label.textContent = mark ? (active?.label ?? 'Selection') + ' · ' + mark : 'Hex / ASCII';
    for (const item of items) item.node.setAttribute('aria-pressed', String(item === active));
    const grid = wireGrid(page, ranges, pos => {
      const contains = item => item.ranges.some(([a, b]) => pos >= a && pos < b);
      const hit = active?.node && contains(active) ? active : items.find(contains);
      if (hit) {
        hit.node.closest('details').open = true;
        hit.node.scrollIntoView({block: 'nearest'});
      }
      return safe(() => select(hit ?? {ranges: [[pos, pos + 1]], label: 'Byte ' + pos}, pos));
    });
    data.replaceChildren(grid,
      el('div', {class: 'byte-foot'}, icon('check', 14), 'Hash checked', el('span', {}, label),
        length > BYTE_PAGE ? [
          button(icon('back', 14), () => load(offset - BYTE_PAGE), {'aria-label': 'Previous bytes', disabled: !offset}),
          count(offset + 1) + '–' + count(stop) + ' / ' + count(length),
          button(icon('chevron', 14), () => load(stop), {'aria-label': 'Next bytes', disabled: stop >= length})
        ] : null));
  }
  async function load(offset) {
    requireBinding(binding);
    const id = ++S.hexRequest;
    if (offset !== Number(page.packet_start)) {
      const result = await jobApi(binding, 'packet', {frame: row.frame, start: offset, count: BYTE_PAGE},
        false, false, () => { if (id !== S.hexRequest) throw new StaleResponse(); });
      requireBinding(binding);
      if (id !== S.hexRequest) return;
      page = result;
    }
    draw();
  }
  async function select(item, position) {
    active = item;
    ranges = item?.ranges ?? whole;
    await load(Math.floor((position ?? ranges[0]?.[0] ?? 0) / BYTE_PAGE) * BYTE_PAGE);
    data.querySelector('.hit')?.scrollIntoView({block: 'nearest', inline: 'nearest'});
  }
  const info = el('div', {class: 'wire-tree'},
    wireSection('Frame ' + row.frame, row.size + ' bytes captured', !net,
      facts({'Time (s)': timestamp(row.ns), 'Wire length': row.original, 'Link type': row.link,
        'Section / interface': row.section + ' / ' + row.interface, 'Source offset': packet.source_start,
        'Packet SHA-256': packet.packet_sha256})));
  if (net && (net !== observation || net.source_ip || net.destination_ip)) info.append(wireSection((net.transport ?? net.protocol ?? 'Network').toUpperCase(),
    net.source_port == null ? '' : [net.source_port, net.destination_port].join(' → '), !message,
    facts({'Source': net.source_ip, 'Destination': net.destination_ip,
      'Source port': net.source_port, 'Destination port': net.destination_port,
      'Session': net.session})));
  if (event) {
    if (row.messages.length > 1) {
      const switcher = el('select', {'aria-label': 'Message in frame'},
        row.messages.map(m => el('option', {value: m.seq}, m.protocol + ' · event ' + m.seq)));
      switcher.value = message.seq;
      switcher.addEventListener('change', () => safe(() =>
        frameDetails(dock, row, origin, follow, related, row.messages.find(m => m.seq === switcher.value))));
      info.append(switcher);
    }
    info.append(button([icon('packets', 15), event.protocol, el('small', {}, event.status + ' · #' + observation.seq)],
      () => select(null), {class: 'wire-message'}),
      ...wireFields(event, row.frame, select, items, product),
      wireSection('Structured event', 'JSON', false, jsonPreview(event)));
  }
  if (row.message_count > row.messages.length || row.network_count > 1)
    info.append(el('p', {}, 'Showing a limited selection. Open related events for other observations.'));
  const copied = el('small', {role: 'status'});
  const copy = button([icon('copy', 14), 'Copy hex'], async () => {
    requireBinding(binding);
    await navigator.clipboard.writeText(page.hex);
    copied.textContent = 'Copied';
    setTimeout(() => { copied.textContent = ''; }, 1800);
  }, {title: 'Copy the displayed page as hexadecimal'});
  dock.replaceChildren(
    el('section', {class: 'wire-pane'},
      el('div', {class: 'panel-top'}, icon('events', 16), el('h3', {}, 'Packet details'),
        net?.session ? button('Follow session', () => follow(net.session)) : null,
        button('Events', () => related(row.frame), {title: 'Show related events'})),
      info),
    el('section', {class: 'wire-pane'},
      el('div', {class: 'panel-top'}, icon('bytes', 17), el('h3', {}, 'Packet bytes'),
        el('small', {}, count(row.size) + ' B'), copied, copy), data));
  draw();
}

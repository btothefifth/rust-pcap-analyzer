// Timeline: packet counts in exact capture-time buckets, drawn as an SVG bar chart.
import {damageNote} from './damage.mjs';
import {count, serverEndpoint, timestamp, utcPeriod} from './model.mjs';
import {jobApi} from './api.mjs';
import {qualityFailure} from './quality.mjs';
import {StaleResponse} from './state.mjs';
import {transactionPages, witnessIndex} from './witnesses.mjs';
import {button, el, facts, panel, safe} from './ui.mjs';

export async function timeline(main, binding) {
  main.append(panel('Capture-time timeline', 'BOUNDED 10,000-PACKET PAGE'));
  const d = await jobApi(binding, 'timeline');
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 720 230');
  svg.classList.add('chart');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'Packet counts in exact capture-time buckets');
  const max = Math.max(1, ...d.buckets.map(b => b.count));
  for (let i = 0; i < d.buckets.length; i++) {
    const r = document.createElementNS(ns, 'rect');
    r.setAttribute('x', String(20 + i * 680 / d.buckets.length));
    r.setAttribute('y', String(200 - 170 * d.buckets[i].count / max));
    r.setAttribute('width', String(Math.max(1, 680 / d.buckets.length - 2)));
    r.setAttribute('height', String(170 * d.buckets[i].count / max));
    const title = document.createElementNS(ns, 'title');
    title.textContent = timestamp(d.buckets[i].start_ns) + ': ' + d.buckets[i].count + ' packets';
    r.append(title);
    svg.append(r);
  }
  main.append(
    el(
      'div',
      {class: 'panel-body'},
      svg,
      facts({
        'Unknown timestamps': count(d.unknown),
        'Scope': d.scope,
        'More source packets': d.has_more
          ? 'Yes; this is not the complete capture histogram'
          : 'No additional packets in this query'
      })
    )
  );
}

// Workspace observations use their own versioned projection. The browser
// positions existing points only. All pairing, map and history decisions
// already belong to the verified server result.
function processSvg(tag, attrs, label) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, String(value));
  if (label != null) node.textContent = label;
  return node;
}

function processLocation(device) {
  const {scope, server, unit_id, capture_point} = device;
  return [typeof capture_point === 'string' ? capture_point : capture_point.key,
    'Interface ' + scope.interface, scope.vlans.length ? 'VLAN ' + scope.vlans.join('/') : 'Untagged',
    server && server.address + ':' + server.port, unit_id != null && 'Unit ' + unit_id].filter(Boolean).join(' · ');
}

function processValue(model) {
  return model?.status === 'interpreted' && model.value != null
    ? [model.value, model.unit].join(' ') : model?.reason;
}

// Why a write has no reply here.
const REPLY_WORDS = {
  no_response_before_the_recording_ends: 'No reply up to the end of the recording. The connection had not ended',
  no_response_before_the_connection_ended: 'No reply before the connection ended',
  response_in_a_later_part: 'Replied much later, in another part of the connection',
  response_may_be_missing: 'Reply unknown, it can be in packets that are missing'
};
const processReason = reason => REPLY_WORDS[reason] ?? reason;

function processLabel(row, model) {
  const place = row.address == null ? '' : row.space + ' ' + row.address;
  const reading = processValue(model) ?? processReason(row.reason) ?? row.raw_words.join(', ');
  return [row.kind, place, reading, timestamp(row.time.unix_ns)].filter(Boolean).join(' · ');
}

function processBandText(band) {
  return [band.reason, band.kind, band.breaks_series ? 'Break' : 'Informational',
    timestamp(band.from_ns) + ' – ' + timestamp(band.to_ns)].filter(Boolean).join(' · ');
}

// Use the complete logical interface, tag stack and tunnel path when placing
// a coverage band. A missing member applies across the input.
function processApplies(band, device) {
  const a = band.scope;
  const b = device.scope;
  return band.input === device.input && (!a ||
    (a.section === b.section && a.interface === b.interface && a.link_interface === b.link_interface &&
     JSON.stringify(a.vlans) === JSON.stringify(b.vlans) &&
     JSON.stringify(a.tunnel_path) === JSON.stringify(b.tunnel_path)));
}

function processChunks(entries, size, draw) {
  const groups = [];
  for (let i = 0; i < entries.length; i += size) groups.push(entries.slice(i, i + size));
  return transactionPages(groups, draw, 1);
}

// The observations that each kind of series plots.
const PLOTTED = {read: 'value_reported', write: 'write_requested',
  candidate_read: 'value_candidate', candidate_write: 'write_requested'};
const SERIES = {read: 'Reported', write: 'Requested', candidate_read: 'Possibly reported', candidate_write: 'Possibly requested'};
const DOUBTS = {
  candidate_read: 'Packets are missing, or a request got no reply or two. So each value could be from another address.',
  candidate_write: 'Part of the connection was not captured, so each could be the middle of another message.'
};
const CANDIDATES = ['value_candidate', 'write_reply_candidate', 'change_candidate'];

function processPlot(series, ctx, ids) {
  const values = ids.map(id => {
    const row = ctx.rows.get(id);
    const model = ctx.models.get(id);
    if (row?.time.unix_ns == null || model?.status !== 'interpreted' || model.value == null ||
        model.map_sha256 !== series.map_sha256 || model.unit !== series.unit ||
        row.kind !== PLOTTED[series.operation] || (row.framing === 'candidate') !== (series.operation in DOUBTS)) {
      throw Error('Invalid timeline point');
    }
    // Display coordinates may round. Labels retain the producer's exact value.
    const [top, bottom = '1'] = model.value.split('/');
    const y = Number(top) / Number(bottom);
    if (!Number.isFinite(y)) throw Error('Invalid plot value');
    return {id, row, model, y, time: BigInt(row.time.unix_ns)};
  });
  const start = values[0].time;
  const end = values.at(-1).time;
  const x = t => start === end ? 360 : 18 + Number((t - start) * 684000n / (end - start)) / 1000;
  let lo = Math.min(...values.map(v => v.y));
  let hi = Math.max(...values.map(v => v.y));
  const norm = Math.max(Math.abs(lo), Math.abs(hi), 1);
  const axis = el('div', {class: 'pt-axis'}, el('span', {}, timestamp(start)), el('span', {}, timestamp(end)));
  const bands = ctx.data.bands.filter(b => processApplies(b, series.device) &&
    b.from_ns != null && b.to_ns != null && BigInt(b.from_ns) <= end && BigInt(b.to_ns) >= start);
  const draw = shown => {
    const svg = processSvg('svg', {class: 'pt-chart', viewBox: '0 0 720 132', role: 'group',
      'aria-label': series.operation.replaceAll('_', ' ') + ' markers in ' + series.unit});
    for (const b of shown) {
      const from = x(BigInt(b.from_ns) < start ? start : BigInt(b.from_ns));
      const to = x(BigInt(b.to_ns) > end ? end : BigInt(b.to_ns));
      const rect = processSvg('rect', {class: b.breaks_series ? 'pt-gap' : 'pt-note', 'data-band': b.id,
        x: from, width: Math.max(3, to - from), y: 4, height: 124});
      rect.append(processSvg('title', {}, processBandText(b)));
      svg.append(rect);
    }
    for (const v of values) {
      const label = processLabel(v.row, v.model);
      const y = hi === lo ? 66 : 118 - 104 * (v.y / norm - lo / norm) / (hi / norm - lo / norm);
      const mark = processSvg('circle', {cx: x(v.time), cy: y, r: 5, tabindex: 0, role: 'button',
        'aria-label': label, 'data-point': v.id});
      mark.append(processSvg('title', {}, label));
      mark.addEventListener('click', () => safe(() => ctx.show(v.id)));
      mark.addEventListener('keydown', event => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          return safe(() => ctx.show(v.id));
        }
      });
      svg.append(mark);
    }
    return el('div', {}, svg, shown.length ? el('small', {class: 'pt-legend'},
      [...new Set(shown.map(b => b.reason))].join(' · ')) : null);
  };
  return el('div', {}, el('div', {class: 'pt-axis'}, el('span', {}, 'High ', hi, ' ', series.unit),
    el('span', {}, 'Low ', lo, ' ', series.unit)),
    bands.length > 48 ? el('small', {}, 'Coverage bands · 48 per page') : null,
    bands.length ? processChunks(bands, 48, draw) : draw([]), axis);
}

function processSeries(series, ctx) {
  const bin = item => {
    const links = ['first', 'min', 'max', 'last'].map(k =>
      button(k + ' · ' + processValue(ctx.models.get(item[k])), () => ctx.show(item[k]), {'data-link': item[k]}));
    return el('details', {}, el('summary', {}, timestamp(item.start_ns), ' · ', item.count, ' observations'),
      el('div', {class: 'ws-actions'}, links), transactionPages(item.rows, id => ctx.link(id), 6));
  };
  return el('section', {class: 'pt-series', 'data-series': series.id, 'data-operation': series.operation},
    el('h4', {}, SERIES[series.operation], ' · ', series.space, ' ', series.address,
      ' · ', ctx.models.get(series.points[0])?.name, ' (', series.unit, ')'),
    el('small', {}, processLocation(series.device), ' · ', series.map_id, ' v', series.version),
    DOUBTS[series.operation] && el('small', {class: 'tx-caution'}, DOUBTS[series.operation]),
    el('small', {}, series.points.length, ' points', series.points.length > 96 ? ' · 96 per chart page' : ''),
    processChunks(series.points, 96, ids => processPlot(series, ctx, ids)),
    el('details', {}, el('summary', {}, 'Time bins · ', series.bins.length), transactionPages(series.bins, bin, 4)));
}

function processWitnesses(bundle, row, model) {
  const {resolve, witnesses} = witnessIndex(bundle);
  const ids = [...row.references];
  if (model) ids.push(model.reference, ...model.field_references);
  for (const id of ids) resolve(id);
  const selected = new Set(ids);
  const fields = bundle.fields.filter(f => selected.has(f.reference) &&
    ['register_u16', 'wire_value', 'exception_code'].includes(f.name));
  const spans = new Set(fields.flatMap(f => f.witnesses));
  if (row.kind === 'undecoded') {
    for (const r of bundle.undecoded) {
      if (selected.has(r.reference)) {
        for (const id of resolve(r.reference).inputs) if (resolve(id).type === 'span') spans.add(id);
      }
    }
  }
  const conflict = row.reason === 'conflicting_capture_bytes';
  return el('div', {}, el('strong', {}, 'Original packet witnesses'),
    spans.size ? witnesses([...spans], conflict ? 'conflicting' : 'observed')
      : el('p', {}, 'This observation has no captured value span.'),
    el('details', {}, el('summary', {}, 'Bound references · ', selected.size),
      transactionPages([...selected], id => el('code', {class: 'pt-ref'}, id))));
}

function processDetail(row, model, ctx) {
  const detail = el('section', {class: 'pt-selection', 'data-selected': row.id});
  const bytesView = el('div', {'aria-live': 'polite'});
  const edge = ctx.data.edges?.[row.session];
  const clock = row.time.raw;
  const location = {Device: processLocation(row.device), 'Packet scope': JSON.stringify(row.scope),
    'Wire words': (model?.raw_words ?? row.raw_words).join(' · ') || 'Undecoded',
    Function: row.source_function, Pairing: row.pairing_status, 'Reply match': row.association,
    'Start of message': row.framing, 'Pairing reason': row.pairing_reason, Reason: processReason(row.reason) ?? 'None',
    'Response basis': row.basis, 'Exception code': row.exception_code,
    'Time basis': row.time.basis, 'Unix ns': row.time.unix_ns,
    Ticks: clock?.ticks, 'Resolution code': clock?.resolution_code, 'Offset seconds': clock?.offset_seconds};
  if (!row.basis) delete location['Response basis'];
  if (row.exception_code == null) delete location['Exception code'];
  if (model) Object.assign(location, {'Interpretation': processValue(model), 'Map': model.map_id,
    'Version': model.version, 'Response version': model.response_version, 'Map SHA-256': model.map_sha256,
    'Matched scope': model.matched_scope, 'Physical effect verified': 'No'});
  if (edge && edge.snapshot === ctx.data.snapshot) location['Graph edge'] = edge.edge;
  const peers = el('div', {'aria-live': 'polite'});
  let page = 0;
  async function showEdge(offset = 0) {
    ctx.guard();
    const serial = ++page;
    const guard = () => {
      ctx.guard();
      if (serial !== page) throw new StaleResponse();
    };
    peers.textContent = 'Opening contributing sessions…';
    try {
      const result = await ctx.request('topology', {snapshot: ctx.data.snapshot, edge, offset}, guard);
      guard();
      if (result.snapshot !== ctx.data.snapshot) throw Error('snapshot_mismatch');
      peers.replaceChildren(el('h4', {}, 'Contributing sessions'),
        ...result.sessions.map(({link}) => button(link.session, () => {
          guard();
          return ctx.openSession(link);
        })));
      if (result.next_offset != null) peers.append(button('More sessions', () => showEdge(result.next_offset)));
    } catch (error) {
      guard();
      peers.textContent = error.message;
    }
  }
  // A point of a connection that is too long for one replay belongs to a part of it.
  const place = {session: row.session, ...row.part && {part: row.part}};
  async function load() {
    ctx.guard();
    const version = ++ctx.witness;
    const guard = () => {
      ctx.guard();
      if (version !== ctx.witness) throw new StaleResponse();
    };
    bytesView.textContent = 'Checking the saved replay…';
    try {
      const result = await ctx.request('open-job',
        {snapshot: ctx.data.snapshot, key: row.analysis_key, ...place}, guard);
      guard();
      const bundle = result.bundles?.find(b => b.bundle_sha256 === row.bundle_sha256);
      if (result.snapshot !== ctx.data.snapshot || result.key !== row.analysis_key ||
          result.inputs?.session !== row.session || bundle?.snapshot_sha256 !== row.analysis_key) {
        throw Error('The replay does not match this timeline point.');
      }
      bytesView.replaceChildren(processWitnesses(bundle, row, model));
    } catch (error) {
      guard();
      bytesView.textContent = error.message;
    }
  }
  detail.append(el('h4', {}, processLabel(row, model)), facts(location),
    el('details', {}, el('summary', {}, 'Point identity and evidence'),
      facts({Row: row.id, Session: row.session, 'Analysis key': row.analysis_key, Bundle: row.bundle_sha256}),
      transactionPages(row.references, id => el('code', {class: 'pt-ref'}, id))),
    el('div', {class: 'ws-actions'}, button('Show cited bytes', load),
      button('Inspect session', () => {
        ctx.guard();
        return ctx.openSession({snapshot: ctx.data.snapshot, input: row.input, ...place});
      }), edge?.snapshot === ctx.data.snapshot ? button('Show graph edge', () => showEdge()) : null),
    bytesView, peers);
  if (row.before) detail.append(el('strong', {}, 'Previous report'),
    ctx.link(row.previous, row.before.row, row.before.interpretation));
  if (row.intervals.length) detail.append(transactionPages(row.intervals, id => ctx.band(id)));
  return detail;
}

function processReport(data, access) {
  const rows = new Map(data.rows.map(r => [r.id, r]));
  const models = new Map(data.interpretations.map(m => [m.row_id, m]));
  const bands = new Map(data.bands.map(b => [b.id, b]));
  const selected = el('div', {'aria-live': 'polite'});
  const ctx = {...access, rows, models, data, witness: 0,
    show(id, row = rows.get(id), model = models.get(id)) {
      access.guard();
      ctx.witness++;
      selected.replaceChildren(processDetail(row, model, ctx));
      selected.scrollIntoView?.({block: 'nearest'});
    },
    link(id, row = rows.get(id), model = models.get(id)) {
      return button(processLabel(row, model), () => ctx.show(id, row, model), {class: 'pt-row', 'data-row': id});
    },
    band(id) {
      const b = bands.get(id);
      return el('div', {class: 'pt-band', 'data-break': String(b.breaks_series)}, processBandText(b),
        b.row_id ? ctx.link(b.row_id) : null,
        b.quality_row_sha256 ? el('code', {class: 'pt-ref'}, b.quality_row_sha256) : null);
    }
  };
  const writes = item => el('details', {}, el('summary', {}, processLabel(rows.get(item.write), models.get(item.write)),
    ' · ', item.events.at(-1).status), item.events.map(event =>
    el('div', {class: 'pt-event'}, el('strong', {}, event.status),
      event.elapsed_ns != null ? el('span', {}, ' · ', event.elapsed_ns, ' ns after request') : null,
      ctx.link(event.row), transactionPages(event.intervals, id => ctx.band(id), 4))));
  const raw = data.rows.filter(r => r.kind === 'undecoded' || r.kind === 'raw_value' || models.get(r.id)?.reason);
  const changes = data.rows.filter(r => r.kind === 'change_observed');
  const candidates = data.rows.filter(r => CANDIDATES.includes(r.kind));
  const lane = (title, entries, draw, open = false) => el('details', {class: 'pt-lane', open},
    el('summary', {}, title, ' · ', entries.length), transactionPages(entries, draw, 6));
  const leftOut = (title, reason) => {
    const sessions = data.omitted.filter(item => item.reason === reason);
    return sessions.length ? lane(title, sessions, item => button(item.session, () => {
      access.guard();
      return access.openSession({snapshot: data.snapshot, input: item.input, session: item.session});
    })) : null;
  };
  return el('div', {class: 'pt-report'},
    lane('Snapshot and quality views', data.inputs, item => facts({Input: item.input, 'Quality view': item.view_sha256, ...item.limit && {'Only of these connections, because of': item.limit}})),
    el('small', {}, 'Markers show observed values only. Amber marks a break in coverage. Blue marks an informational boundary.'),
    data.inputs.some(item => item.limit) ? el('p', {}, 'There is no quality view of a whole input here, because it is too ' +
      'large for one. The coverage intervals are those of the connections in this timeline and of missing files.') : null,
    selected,
    data.series.length ? transactionPages(data.series, series => processSeries(series, ctx), 3)
      : el('p', {}, 'No mapped points with exact times. Inspect the observations below.'),
    lane('Unknown time', data.unknown_time, id => ctx.link(id), data.unknown_time.length > 0),
    lane('Raw and undecoded', raw, row => ctx.link(row.id)),
    lane('Coverage intervals', data.bands, b => ctx.band(b.id)),
    leftOut('Connections of DNP3 or IEC 104, by their messages or their ports. A timeline has no values of them', 'not_modbus'),
    leftOut('Long connections without a sign of Modbus, not read', 'no_modbus_sign'),
    lane('Configuration history', data.history, writes),
    lane('Changes in reported values', changes, r => ctx.link(r.id)),
    lane('Values and replies that are not verified', candidates, r => ctx.link(r.id)),
    lane('All observations', data.rows, r => ctx.link(r.id)),
    el('details', {}, el('summary', {}, 'Timeline identity'),
      facts({Snapshot: data.snapshot, Timeline: data.key, Builder: data.projection.builder_sha256})));
}

export function timelinePanel({request, current, openSession}) {
  const root = el('div', {id: 'ws-timeline'});
  let sequence = 0;
  function adopt(snapshot, inputs) {
    const adopted = ++sequence;
    root.replaceChildren();
    if (!snapshot || !inputs.length) return;
    const progress = el('span', {role: 'status'});
    const output = el('div');
    const controls = el('div', {class: 'ws-grid'});
    let version = 0;
    function change() {
      version++;
      output.replaceChildren();
      progress.textContent = '';
    }
    function control(key, title, options, hint = 'Any') {
      const attrs = {id: 'pt-' + key, onChange: change};
      const input = options ? el('select', attrs, options.map(([value, label]) => el('option', {value}, label)))
        : el('input', {...attrs, onInput: change, placeholder: hint});
      controls.append(el('label', {}, title, input));
      return input;
    }
    const source = control('input', 'Input', [['', 'All inputs'], ...inputs.map(item => {
      const point = item.capture_point;
      return [item.input, (typeof point === 'string' ? point : point?.key ?? 'Capture') + ' · ' + item.input.slice(0, 12)];
    })]);
    const device = control('device', 'Device · IP address, port 502 unless given', null, '192.0.2.10');
    const space = control('space', 'Register space', [['', 'All spaces'], ['holding_register', 'Holding'], ['input_register', 'Input'], ['coil', 'Coil']]);
    const address = control('address', 'Address · zero-based');
    const unit = control('unit', 'Unit ID');
    const fn = control('function', 'Function', [['', 'All functions'], ...[3, 4, 6, 16, 23].map(n => [n, 'FC' + n])]);
    const width = control('bin', 'Time bin', [[1000000000, '1 second'], [1000000, '1 millisecond'], [60000000000, '1 minute']]);
    const candidates = control('candidates', 'Values not verified', [['', 'Show apart'], ['compare', 'Show apart and compare']]);
    const start = control('start', 'From · UTC', null, '2024-01-31 08:00:00');
    const end = control('end', 'Until · UTC, not included', null, '2024-01-31 09:00:00');
    function mounted() {
      current();
      if (adopted !== sequence) throw new StaleResponse();
    }
    async function load() {
      mounted();
      change();
      const mine = version;
      const guard = () => {
        mounted();
        if (version !== mine) throw new StaleResponse();
      };
      try {
        const selector = {};
        if (source.value) selector.input = source.value;
        if (device.value.trim()) selector.server = serverEndpoint(device.value);
        if (space.value) selector.space = space.value;
        for (const [key, input, max] of [['address', address, 65535], ['unit_id', unit, 255]]) {
          const text = input.value.trim();
          if (!text) continue;
          if (!/^\d+$/.test(text) || Number(text) > max) throw Error('Invalid ' + key);
          selector[key] = Number(text);
        }
        const {time_ns} = utcPeriod(start.value, end.value);
        if (time_ns) selector.time_ns = time_ns;
        const body = {snapshot, selector, bin_ns: Number(width.value)};
        if (fn.value) body.filters = {functions: [Number(fn.value)]};
        if (candidates.value) body.candidates = true;
        progress.textContent = 'Preparing observations…';
        const data = await request('timeline', body, guard);
        guard();
        if (data.snapshot !== snapshot) throw Error('snapshot_mismatch');
        if (!/^pcap-evidence\.process-timeline\.v[12]$/.test(data.schema)) throw Error('Unexpected timeline schema.');
        output.replaceChildren(...[damageNote(data), processReport(data, {guard, request, openSession})].filter(Boolean));
        progress.textContent = data.rows.length + ' observations · ' + data.series.length + ' series';
      } catch (error) {
        guard();
        progress.textContent = '';
        output.replaceChildren(...qualityFailure(error));
      }
    }
    root.append(el('details', {class: 'ws-section'},
      el('summary', {}, 'Process and configuration timeline'),
      el('p', {}, 'Inspect reported registers and write requests under the snapshot’s map. ',
        'A matching echo cannot verify a physical effect. ',
        'A value is not verified if part of its connection was not captured, or if a request with the same transaction ID got no reply or two. ',
        'It is never compared with a verified one.'), controls,
      el('div', {class: 'ws-actions'}, button('Show timeline', load), progress), output));
  }
  return {root, adopt};
}

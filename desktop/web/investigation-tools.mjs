import {endpoint} from './packets.mjs';
import {sessionWhen} from './session-explorer.mjs';
import {StaleResponse} from './state.mjs';
import {button, el, facts, jsonPreview} from './ui.mjs';
import {transactionPages} from './witnesses.mjs';

const taskGrid = (...nodes) => el('div', {class: 'ws-grid'}, ...nodes);
const taskLine = (...nodes) => el('div', {class: 'ws-actions'}, ...nodes);
const taskHint = text => el('p', {class: 'tx-note'}, text);
const taskDetails = (label, data) => el('details', {class: 'ws-detail'},
  el('summary', {}, label), jsonPreview(data));

function taskInput(label, options = {}) {
  const field = options.choices
    ? el('select', {}, options.choices.map(([value, name]) => el('option', {value}, name)))
    : el(options.rows ? 'textarea' : 'input', {autocomplete: 'off', ...options});
  return {field, label: el('label', {}, label, field), read: () => field.value.trim()};
}

function taskJSON(field, fallback) {
  const value = field.read();
  if (!value) return fallback;
  try {
    return JSON.parse(value, (_key, item) => {
      if (typeof item === 'number' && !Number.isSafeInteger(item)) {
        throw Error('Use safe integers and quote nanosecond timestamps.');
      }
      return item;
    });
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    throw Error('Check the JSON in ' + field.field.id + '.');
  }
}

function taskPanel({current, request, openSession}, id, name, build) {
  const root = el('details', {class: 'ws-section ws-tool', id}, el('summary', {}, name));
  const container = el('div');
  root.append(container);
  let epoch = 0;
  function adopt(snapshot, inputList) {
    const version = ++epoch;
    const guard = () => {
      current();
      if (version !== epoch) throw new StaleResponse();
    };
    container.replaceChildren();
    if (!snapshot) {
      container.append(taskHint('Refresh the snapshot to use this tool.'));
      return;
    }
    const status = el('div', {role: 'status'});
    const cancel = button('Cancel task', () => {
      guard();
      if (!cancelRequest) return;
      const interrupt = cancelRequest;
      activate(null);
      status.textContent = 'Cancellation requested…';
      return interrupt();
    });
    let cancelRequest;
    function activate(interrupt) {
      cancelRequest = interrupt;
      cancel.hidden = !interrupt;
    }
    activate(null);
    const form = el('fieldset');
    const output = el('div');
    const send = async (op, args) => {
      guard();
      const result = await request(op, args, guard, activate);
      guard();
      return result;
    };
    function action(label, run, primary = false) {
      return button(label, async () => {
        guard();
        if (form.disabled) return;
        form.disabled = true;
        status.textContent = 'Working…';
        try {
          await run();
          guard();
          status.textContent = '';
        } catch (error) {
          guard();
          status.replaceChildren(el('span', {class: 'ws-error', role: 'alert'}, error.message));
        } finally {
          activate(null);
          form.disabled = false;
        }
      }, {class: primary ? 'primary' : ''});
    }
    const inputs = inputList.filter(row => row.capture_point);
    const session = (label, link) => button(label, () => {
      guard();
      return openSession(link);
    });
    build({snapshot, inputs, form, output, send, action, session});
    form.append(output);
    container.append(taskLine(status, cancel), form);
  }
  return {root, adopt};
}

export function sensorPanel(context) {
  return taskPanel(context, 'ws-sensors', 'Compare capture points', ({snapshot, inputs, form, output, send, action, session}) => {
    const points = inputs.map(row => [row.input, row.capture_point + ' · ' + row.input.slice(0, 10)]);
    const a = taskInput('Reference point', {choices: points});
    const b = taskInput('Comparison point', {choices: points});
    b.field.value = inputs.find(row => row.capture_point !== inputs[0]?.capture_point)?.input ?? '';
    const basis = taskInput('Compare by', {choices: [['session', 'Session'], ['ip_packet_exact', 'IP packet'],
      ['transport_segment', 'Transport segment'], ['transaction', 'Modbus transaction']]});
    const window = taskInput('Time tolerance · ns', {value: '0'});
    const clocks = taskInput('Clock models · JSON array', {rows: 3, id: 'ws-clocks', placeholder: '[]'});
    const version = taskInput('Saved comparison · SHA-256');
    function display(data) {
      if (data.snapshot !== snapshot) throw Error('snapshot_mismatch');
      version.field.value = data.version;
      output.replaceChildren(facts({'Version': data.version, 'Groups': data.groups.length,
        'Comparisons': data.comparisons}), taskDetails('Applied profile, clocks and inputs',
        {profile: data.profile, clocks: data.clocks, inputs: data.inputs}),
        transactionPages(data.groups, group => el('article', {class: 'ws-detail'},
          el('strong', {}, group.status), ' · ', group.basis, ' · ', Object.keys(group.counts).join(' / '),
          group.visibility && taskHint(group.visibility),
          group.more ? taskHint('Additional matches exceeded the candidate limit.') : null,
          transactionPages(group.members, member => taskLine(
            session('Open session at ' + member.capture_point, member.link),
            el('code', {}, member.link.session.slice(0, 14)), member.time_status ?? 'Clock model applied')),
          taskDetails('Packet origins, time bounds and matching evidence', group))));
    }
    async function compare() {
      const reference = inputs.find(row => row.input === a.read())?.capture_point;
      if (!reference || !b.read() || reference === inputs.find(row => row.input === b.read())?.capture_point) {
        throw Error('Choose two different named capture points.');
      }
      const profile = {schema: 'pcap-evidence.correlation-profile.v1', inputs: [a.read(), b.read()],
        reference, basis: basis.read(), window_ns: window.read(), candidates: 16, scope_equivalences: []};
      display(await send('correlate-sensors', {snapshot, profile, clocks: taskJSON(clocks, [])}));
    }
    form.append(taskHint('Compare two named inputs with identical network scope. Without explicit clock models, timing remains unknown.'),
      taskGrid(a.label, b.label, basis.label, window.label), clocks.label,
      taskLine(action('Compare points', compare, true)), taskGrid(version.label),
      taskLine(action('Open comparison', async () => {
        const result = await send('sensor-correlation', {version: version.read()});
        if (result.version !== version.read()) throw Error('Comparison version mismatch');
        display(result);
      })));
  });
}

export function observationPanel(context) {
  return taskPanel(context, 'ws-observations', 'Saved observations and evidence exports', ({snapshot, inputs, form, output, send, action, session}) => {
    const source = taskInput('Saved format', {choices: [['zeek/1/conn', 'Zeek connections · JSON lines'],
      ['zeek/1/modbus', 'Zeek Modbus · JSON lines'], ['arkime/7/sessions', 'Arkime sessions · JSON']]});
    const path = taskInput('Path under capture directory', {placeholder: 'saved/conn.ndjson'});
    const sensor = taskInput('External sensor name', {placeholder: 'Name in the saved records'});
    const point = taskInput('Local capture point', {choices: [['', 'Leave unmapped'],
      ...[...new Set(inputs.map(row => row.capture_point))].map(name => [name, name])]});
    const format = taskInput('Evidence format', {choices: [['ndjson', 'NDJSON'], ['json', 'JSON'],
      ['csv', 'CSV · session fields only']]});
    const saved = taskInput('Saved export · SHA-256');
    const receipt = el('div');
    function renderExport(data) {
      if (data.snapshot !== snapshot) throw Error('snapshot_mismatch');
      receipt.replaceChildren(facts({'Export digest': saved.read(), 'Rows verified': data.row_count}),
        taskDetails('Selection and row digest', {query: data.query, sha256: data.rows_sha256}),
        transactionPages(data.rows, (row, i) => taskDetails('Row ' + (i + 1) + ' · ' + (row.kind ?? 'session'), row)));
    }
    async function publish(selection) {
      const args = {snapshot, ...selection, format: format.read()};
      if (args.format === 'csv') {
        args.kinds = ['session'];
        args.fields = ['identity', 'transport', 'first_timestamp_ns', 'last_timestamp_ns'];
      }
      const result = await send('evidence-export', args);
      saved.field.value = result.sha256;
      receipt.replaceChildren(facts({'Workspace file': result.file, 'Rows written': result.row_count, 'SHA-256': result.sha256}));
    }
    function candidate(row) {
      const detail = el('div');
      const {input, session: identity, link} = row;
      const resolve = action('Check candidate', async () => {
        const data = await send('resolve-evidence-link', {snapshot, link});
        if (data.link.id !== link.id || data.session.identity !== identity || data.link.input !== input) {
          throw Error('Evidence link mismatch');
        }
        detail.replaceChildren(taskDetails('Verified export manifest', data.export),
          taskLine(session('Open local session', {snapshot, input, session: identity}),
            action('Export this session', () => publish({input, sessions: [identity]}))));
      });
      return el('section', {class: 'ws-detail'}, el('code', {}, identity), taskLine(resolve), detail);
    }
    const observations = el('div');
    async function ingest() {
      const [system, version, log] = source.read().split('/');
      if (point.read() && !sensor.read()) throw Error('Enter the external sensor name to bind a capture point.');
      const bindings = point.read() ? {[sensor.read()]: {capture_point: point.read()}} : {};
      const args = {snapshot, system, version, log, path: path.read(),
        sensor_map: {schema: 'pcap-evidence.sensor-map.v1', bindings}};
      if (sensor.read()) args.sensor = sensor.read();
      const result = await send('import-observations', args);
      observations.replaceChildren(facts({'Observations': result.observations.length, 'Saved file': result.file}),
        transactionPages(result.observations, item => el('article', {class: 'ws-detail'},
          el('strong', {}, 'Record ', item.origin.position, ' · ', item.status), ' · ', item.reason ?? '',
          taskDetails('External claim and match basis', item),
          transactionPages(item.candidates, candidate))));
    }
    form.append(taskHint('External records suggest local evidence. Unmapped sensors cannot establish links.'),
      taskGrid(path.label, source.label, sensor.label, point.label),
      taskLine(action('Import observations', ingest, true)), observations,
      taskHint('Exports stay in this workspace. Structured formats include coverage and evidence links.'),
      taskGrid(format.label, saved.label), taskLine(
        action('Read saved export', async () => renderExport(await send('read-evidence-export',
          {sha256: saved.read(), format: format.read()}))),
        action('Export snapshot evidence', () => publish({}), true)), receipt);
  });
}

// Bins are exact, so a time stays an integer count of nanoseconds.
function utcNanoseconds(text) {
  if (/^(0|-?[1-9]\d*)$/.test(text)) return BigInt(text);
  const parts = /^(\d{4}-\d\d-\d\d)(?:[ T](\d\d:\d\d)(?::(\d\d)(?:\.(\d{1,9}))?)?)?\s*(?:Z|UTC)?$/.exec(text);
  const date = parts && new Date(`${parts[1]}T${parts[2] ?? '00:00'}:${parts[3] ?? '00'}Z`);
  if (!date || Number.isNaN(date.getTime()) || !date.toISOString().startsWith(parts[1])) {
    throw Error('Enter a UTC time such as 2023-11-14 22:13:00, or Unix nanoseconds.');
  }
  return BigInt(date.getTime()) * 1000000n + BigInt((parts[4] ?? '').padEnd(9, '0'));
}

// Values are exact fractions. One without a finite decimal form stays a fraction.
function decimal(value) {
  const [top, bottom = '1'] = value.split('/').map(BigInt);
  const divisor = BigInt(bottom);
  for (let places = 0; places < 19; places++) {
    if (10n ** BigInt(places) % divisor) continue;
    const digits = String((top < 0n ? -top : top) * 10n ** BigInt(places) / divisor).padStart(places + 1, '0');
    const at = digits.length - places;
    return (top < 0n ? '-' : '') + digits.slice(0, at) + (places ? '.' + digits.slice(at) : '');
  }
  return value;
}

const modbusEnd = ({address, port}) => endpoint(address, port);

function baselineSubject(key) {
  if (!key.server) return 'No matching request at ' + key.capture_point;
  return [key.client && 'Client ' + key.client, key.function !== undefined && 'Function ' + key.function,
    key.model && `${key.model.name} (${key.space.replace('_', ' ')} ${key.address})`,
    'Server ' + modbusEnd(key.server), 'Unit ' + key.unit_id,
    key.scope.vlans.length > 0 && 'VLAN ' + key.scope.vlans.join('/')].filter(Boolean).join(' · ');
}

function baselineValues({rule, feature_key: key, observed, baseline}) {
  if (rule.feature === 'process_range') {
    const range = row => row ? [...new Set([row.minimum, row.maximum].map(decimal))].join(' to ') + ' ' + key.model.unit : 'no value';
    return `Observed ${range(observed)}; baseline ${range(baseline)}`;
  }
  const [noun, before] = rule.feature === 'write_rate'
    ? ['Writes', 'most in one baseline bin'] : ['Requests', 'in the baseline'];
  return `${noun} in this bin: ${observed ?? 'unknown'}; ${before}: ${baseline ?? 'unknown'}`;
}

function baselineWitness({time_ns: time, client, server, function: code, read, write, written, value, outcome, exception_code: exception}) {
  const part = (name, range) => range && `${name} ${range.start}${range.quantity > 1 ? '–' + (range.start + range.quantity - 1) : ''}`;
  return [sessionWhen(time), modbusEnd(client) + ' → ' + modbusEnd(server), 'function ' + code, part('read', read),
    part('write', write) && part('write', write) + (written.length ? ' = ' + written.join(', ') : ''),
    value !== null && 'value ' + decimal(value), outcome + (exception ? ' ' + exception : '')].filter(Boolean).join(' · ');
}

// Everything the run could not use, next to what it did use.
function baselineSources(data) {
  const span = row => sessionWhen(row.first_ns) + ' to ' + sessionWhen(row.last_ns);
  const lines = [
    ...data.captures.map(row => `Captured at ${row.capture_point}: ${row.files.join(', ')} · ${span(row)}` +
      Object.entries(row.unassigned).map(([reason, frames]) => ` · frames in no connection: ${frames} (${reason})`).join('')),
    ...data.missing_files.map(row => `No captured time at ${row.capture_point} from ${row.file} · ${row.reason}`),
    ...data.overlaps.map(row => `Two files overlap at ${row.capture_point}: ${span(row)}`),
    ...data.not_evaluated.map(row =>
      `Not evaluated: ${modbusEnd(row.initiator)} → ${modbusEnd(row.responder)} · ${span(row)} · ${row.reason}`),
    ...data.skipped.map(row => `Skipped by ${row.rule}: ${row.count} · ${row.reason}`)
  ];
  const incomplete = lines.length > data.captures.length;
  return el('details', {class: 'ws-detail', open: incomplete},
    el('summary', {}, incomplete ? 'Captured times and omissions' : 'Captured times'), transactionPages(lines, taskHint));
}

function baselineCoverage(row) {
  const gaps = Object.values(row.coverage).flatMap(window => window.uncovered);
  const shown = gaps.slice(0, 3).map(gap =>
    `${sessionWhen(gap.start_ns)} to ${sessionWhen(gap.end_ns)} (${gap.reasons.join(', ')})`);
  return `${row.denominator} of ${row.baseline_bins} baseline bins covered` + (shown.length ? '. Not covered: ' + shown.join('; ') : '') +
    (gaps.length > 3 ? `; and ${gaps.length - 3} more` : '');
}

function baselineReview(row, run, {snapshot, send, action, session}) {
  const manifest = taskInput('Citing case · manifest SHA-256');
  const label = taskInput('Review label', {choices: [['unknown', 'Unknown'], ['useful', 'Useful'],
    ['benign', 'Benign'], ['dismissed', 'Dismissed']]});
  const note = el('div');
  const consent = el('input', {type: 'checkbox'});
  async function create() {
    if (!consent.checked) throw Error('Confirm that the case may include captured bytes.');
    const witness = row.evidence[0];
    const {link} = witness;
    const opened = await send('open', {snapshot, link});
    const matches = opened.bundles.filter(item =>
      Number(item.flow) === witness.flow && Number(item.transaction) === witness.transaction);
    if (matches.length !== 1) throw Error('Cannot identify a unique transaction.');
    const selection = {baseline: {run, alert: row.alert}, link, bundle_sha256: matches[0].bundle_sha256};
    const result = await send('case-export', {snapshot, selections: [selection], include_raw_bytes: true});
    manifest.field.value = result.manifest_sha256;
    consent.checked = false;
    note.replaceChildren(facts({'Case saved': result.file, 'Pinned': result.pin}));
  }
  async function review() {
    const result = await send('baseline-review', {manifest_sha256: manifest.read(), alert: row.alert, label: label.read()});
    note.replaceChildren(facts({'Review saved': label.read(), 'New case revision': result.file, 'Previous': manifest.read()}));
    manifest.field.value = result.manifest_sha256;
  }
  return el('div', {}, taskHint(`${row.evidence.length} of ${row.evidence_count} contributing transactions. Clients: ` +
    row.clients.map(client => `${client.address} (${client.count})`).join(', ')),
  transactionPages(row.evidence, e => taskLine(session(baselineWitness(e), e.link)), 3),
  el('details', {}, el('summary', {}, 'Review this alert in a case'),
    taskHint('Save a case citing the first contributing transaction, or supply an existing case that cites this alert. A review creates a new revision and adds one line below its note.'),
    taskLine(el('label', {}, consent, ' Include sensitive packet bytes in this local case'),
      action('Save alert case', create)),
    taskGrid(manifest.label, label.label), taskLine(action('Save review', review)), note));
}

export function baselinePanel(context) {
  return taskPanel(context, 'ws-baselines', 'Compare Modbus behavior', task => {
    const {snapshot, inputs, form, output, send, action} = task;
    const points = [...new Set(inputs.map(row => row.capture_point))];
    const point = taskInput('Capture point', {choices: points.map(name => [name, name])});
    const windows = ['Baseline start', 'Baseline end', 'Comparison start', 'Comparison end'].map(name =>
      taskInput(name + ' · UTC', {placeholder: '2023-11-14 22:13:00'}));
    const width = taskInput('Bin width · seconds', {value: '60'});
    const minimum = taskInput('Baseline bins that must be covered', {choices: [['3/4', 'Three quarters'], ['1/1', 'All'], ['1/2', 'Half']]});
    const custom = taskInput('Override all fields with a versioned rules document · JSON', {id: 'ws-rules', rows: 4});
    const old = taskInput('Earlier run · SHA-256');
    const latest = taskInput('Selected run · SHA-256');
    function rules() {
      if (custom.read()) return taskJSON(custom);
      if (!point.read()) throw Error('Import a capture with a named point.');
      const bounds = windows.map(field => utcNanoseconds(field.read()));
      const size = Math.round(Number(width.read()) * 1e9);
      if (!Number.isSafeInteger(size) || size < 1) throw Error('Enter a positive bin width in seconds.');
      if (bounds.some(time => time % BigInt(size))) throw Error('Start and end each window on a whole bin, counted from 1970-01-01 00:00 UTC.');
      const [numerator, denominator] = minimum.read().split('/').map(Number);
      const thresholds = {new_peer: 'absent', new_function_code: 'absent',
        write_rate: {numerator: 2, denominator: 1}, process_range: 'outside_range'};
      return {schema: 'pcap-evidence.baseline-rules.v1',
        rules: Object.entries(thresholds).map(([feature, threshold]) => ({
          id: feature, feature, threshold, version: 1, exclusions: [],
          scope: {capture_point: point.read(), protocol: 'modbus'}, denominator: 'covered_bins',
          baseline: bounds.slice(0, 2).map(String), held_out: bounds.slice(2).map(String), bin_ns: size,
          minimum_coverage: {numerator, denominator}
        }))};
    }
    function display(data) {
      if (data.basis.snapshot !== snapshot) throw Error('snapshot_mismatch');
      if (latest.read() && latest.read() !== data.run) old.field.value = latest.read();
      latest.field.value = data.run;
      const all = data.results.flatMap(({bins, ...basis}) => bins.map(bin => ({...basis, ...bin})));
      const alerts = all.filter(r => r.alert);
      const rows = [...alerts, ...all.filter(r => !r.alert)];
      output.replaceChildren(facts({'Run': data.run, 'Alerts': alerts.length, 'Compared bins': rows.length}),
        baselineSources(data), taskDetails('Applied rules and inputs', {rules: data.rules, basis: data.basis}),
        transactionPages(rows, row => el('article', {class: 'ws-detail'},
          el('strong', {class: row.alert ? 'tx-caution' : ''}, row.outcome), ' · ', row.rule.id, ' · ', el('span', {}, row.reason),
          el('p', {}, baselineSubject(row.feature_key)), el('p', {}, baselineValues(row)),
          taskHint('Bin starts at ' + sessionWhen(row.start_ns) + ' · ' + baselineCoverage(row)),
          taskDetails('Counts, exclusions and evidence', row),
          row.alert ? baselineReview(row, data.run, task) : null)));
    }
    async function compare() {
      const data = await send('baseline-diff', {old: old.read(), new: latest.read()});
      if (data.old !== old.read() || data.new !== latest.read()) throw Error('Comparison mismatch');
      output.replaceChildren(facts({'Earlier': data.old, 'Selected': data.new,
        'Changed inputs': data.changed_inputs.join(', ') || 'None', 'Changes': data.changes.length}),
        transactionPages(data.changes, item => {
          const side = row => row ? `${row.outcome} (${row.reason}), ${row.denominator} of ${row.baseline_bins} baseline bins covered` : 'bin or key not present';
          return el('article', {class: 'ws-detail'}, el('strong', {}, item.change), ' · ', item.rule,
            el('p', {}, baselineSubject(item.feature_key)), taskHint('Bin starts at ' + sessionWhen(item.start_ns)),
            taskHint('Earlier: ' + side(item.old)), taskHint('Selected: ' + side(item.new)), taskDetails('Values', item));
        }));
    }
    form.append(taskHint('Compare two times at one capture point. Checks for new clients, new functions, more than twice the earlier peak of writes, and values outside their earlier range.'),
      taskGrid(point.label, ...windows.map(field => field.label), width.label, minimum.label),
      el('details', {}, el('summary', {}, 'Custom rules'), custom.label),
      taskLine(action('Run baseline', async () => display(await send('baseline-run', {snapshot, rules: rules()})), true)),
      taskGrid(old.label, latest.label), taskLine(action('Open selected run', async () => {
        const result = await send('baseline-open', {run: latest.read()});
        if (result.run !== latest.read()) throw Error('Run mismatch');
        display(result);
      }), action('Compare runs', compare)));
  });
}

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
    ? el('select', {id: options.id ?? null}, options.choices.map(([value, name]) => el('option', {value}, name)))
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

/** An input imported without a name has its stored object as its capture point. */
const pointName = point => typeof point === 'string' ? point : 'Unnamed · ' + point.key;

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
    const source = taskInput('Written by', {choices: [['zeek', 'Zeek · a log with connection columns'],
      ['arkime', 'Arkime · a saved session list']]});
    const path = taskInput('Path under capture directory', {id: 'ws-observed', placeholder: 'saved/conn.log'});
    const points = [...new Map(inputs.map(row => [JSON.stringify(row.capture_point), row.capture_point])).values()];
    const point = taskInput('Local capture point', {id: 'ws-observed-point', choices: [['', 'Not known · suggest only'],
      ...points.map((value, i) => [String(i), pointName(value)])]});
    const node = taskInput('Only this Arkime node', {id: 'ws-observed-node', placeholder: 'All nodes'});
    const tolerance = taskInput('Clock tolerance · ns', {value: '0'});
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
    const difference = item => el('li', {}, item.field + ': ' + JSON.stringify(item.external) + ' there, ' +
      JSON.stringify(item.local) + ' here');
    function observation(item, current) {
      const group = item.group_records > 1 ? ' · one of ' + item.group_records + ' records for the same sessions' : '';
      return el('article', {class: 'ws-detail'},
        el('strong', {}, 'Record ' + item.position + ' · ' + item.status),
        [item.reason, item.field].filter(Boolean).map(text => ' · ' + text), group,
        item.differences.length ? el('ul', {}, item.differences.map(difference)) : null,
        taskDetails('Record and claim', item),
        transactionPages(item.candidates, row => current && row.link ? candidate(row)
          : taskHint('Local session ' + row.session + ' at ' + pointName(row.capture_point))));
    }
    function showObservations(page, shown = {}) {
      const current = page.snapshot === snapshot;
      const {sha256} = page;
      const open = more => async () => {
        const selection = {...shown, ...more};
        showObservations(await send('read-observations', {sha256, ...selection}), selection);
      };
      const states = Object.entries(page.counts);
      observations.replaceChildren(facts({'File': page.source.path, 'Records': page.records,
        'Capture point': page.capture_point === null ? 'Not known' : pointName(page.capture_point), 'Saved as': sha256}),
      ...(current ? [] : [taskHint('Made under another snapshot. Import the file again to open its sessions.')]),
      taskLine(...states.map(([status, total]) => action(total + ' ' + status, open({status, offset: 0})))),
      transactionPages(page.observations, item => observation(item, current)),
      ...(page.next_offset === null ? [] : [action('More records', open({offset: page.next_offset}))]));
    }
    async function ingest() {
      observations.replaceChildren();
      const args = {snapshot, system: source.read(), path: path.read(), tolerance_ns: Number(tolerance.read())};
      if (point.read()) args.capture_point = points[Number(point.read())];
      if (node.read()) args.node = node.read();
      showObservations(await send('import-observations', args));
    }
    async function listObservations() {
      observations.replaceChildren();
      const {saved: files} = await send('list-observations', {});
      observations.replaceChildren(files.length ? transactionPages(files, file => el('article', {class: 'ws-detail'},
        el('strong', {}, file.source.path), ' · ', file.records + ' records · ',
        file.snapshot === snapshot ? 'this snapshot' : 'another snapshot',
        taskLine(action('Open import', async () => showObservations(
          await send('read-observations', {sha256: file.sha256})))))) : taskHint('No saved imports.'));
    }
    form.append(taskHint('Match what Zeek or Arkime recorded to local sessions. Name the capture point which saw the same traffic.'),
      taskGrid(path.label, source.label, point.label, node.label, tolerance.label),
      taskLine(action('Import observations', ingest, true), action('List saved imports', listObservations)), observations,
      taskHint('Exports stay in this workspace. Structured formats include coverage and evidence links.'),
      taskGrid(format.label, saved.label), taskLine(
        action('Read saved export', async () => renderExport(await send('read-evidence-export',
          {sha256: saved.read(), format: format.read()}))),
        action('Export snapshot evidence', () => publish({}), true)), receipt);
  });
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
  return el('div', {}, transactionPages(row.evidence, e =>
    taskLine(session('Inspect transaction ' + e.transaction + ' · ' + e.pairing_status, e.link))),
  el('details', {}, el('summary', {}, 'Review this alert in a case'),
    taskHint('Save a case citing the first contributing transaction, or supply an existing case that cites this alert. Reviews create new revisions.'),
    taskLine(el('label', {}, consent, ' Include sensitive packet bytes in this local case'),
      action('Save alert case', create)),
    taskGrid(manifest.label, label.label), taskLine(action('Save review', review)), note));
}

export function baselinePanel(context) {
  return taskPanel(context, 'ws-baselines', 'Compare Modbus behavior', task => {
    const {snapshot, inputs, form, output, send, action} = task;
    const points = [...new Set(inputs.map(row => row.capture_point))];
    const point = taskInput('Capture point', {choices: points.map(name => [name, name])});
    const start = taskInput('Baseline start · Unix ns');
    const split = taskInput('Comparison start · Unix ns');
    const end = taskInput('Exclusive end · Unix ns');
    const width = taskInput('Bin width · ns', {value: '1000000000'});
    const custom = taskInput('Override all fields with a versioned rules document · JSON', {id: 'ws-rules', rows: 4});
    const old = taskInput('Earlier run · SHA-256');
    const latest = taskInput('Selected run · SHA-256');
    function rules() {
      if (custom.read()) return taskJSON(custom);
      if (!point.read()) throw Error('Import a capture with a named point.');
      const bounds = [start.read(), split.read(), end.read()];
      const validBound = /^(0|-?[1-9]\d*)$/;
      if (!bounds.every(v => validBound.test(v)) || !/^[1-9]\d*$/.test(width.read()) ||
          !Number.isSafeInteger(Number(width.read()))) throw Error('Enter integer nanosecond bounds and a positive bin width.');
      const thresholds = {new_peer: 'absent', new_function_code: 'absent',
        write_rate: {numerator: 2, denominator: 1}, process_range: 'outside_range'};
      return {schema: 'pcap-evidence.baseline-rules.v1',
        rules: Object.entries(thresholds).map(([feature, threshold]) => ({
          id: feature, feature, threshold, version: 1, exclusions: [],
          scope: {capture_point: point.read(), protocol: 'modbus'}, denominator: 'covered_bins',
          baseline: bounds.slice(0, 2), held_out: bounds.slice(1), bin_ns: Number(width.read())
        }))};
    }
    function display(data) {
      if (data.basis.snapshot !== snapshot) throw Error('snapshot_mismatch');
      if (latest.read() && latest.read() !== data.run) old.field.value = latest.read();
      latest.field.value = data.run;
      const alerts = data.results.filter(r => r.alert);
      const rows = [...alerts, ...data.results.filter(r => !r.alert)];
      output.replaceChildren(facts({'Run': data.run, 'Alerts': alerts.length, 'Results': rows.length}),
        taskDetails('Applied rules and inputs', {rules: data.rules, basis: data.basis}),
        transactionPages(rows, row => el('article', {class: 'ws-detail'},
          el('strong', {class: row.alert ? 'tx-caution' : ''}, row.outcome), ' · ', row.rule.id, ' · ', el('span', {}, row.reason),
          taskHint('Bin starts at ' + row.start_ns + ' ns · ' + row.denominator + ' covered baseline bins'),
          taskDetails('Counts, exclusions and evidence', row),
          row.alert ? baselineReview(row, data.run, task) : null)));
    }
    async function compare() {
      const data = await send('baseline-diff', {old: old.read(), new: latest.read()});
      if (data.old !== old.read() || data.new !== latest.read()) throw Error('Comparison mismatch');
      output.replaceChildren(facts({'Earlier': data.old, 'Selected': data.new,
        'Changed inputs': data.changed_inputs.join(', ') || 'None', 'Changes': data.changes.length}),
        transactionPages(data.changes, item => taskDetails(item.outcome, item)));
    }
    form.append(taskHint('Compare adjacent, whole bins. Check for new peers, new functions, writes above twice the earlier peak and changes outside mapped ranges.'),
      taskGrid(point.label, start.label, split.label, end.label, width.label),
      el('details', {}, el('summary', {}, 'Custom rules'), custom.label),
      taskLine(action('Run baseline', async () => display(await send('baseline-run', {snapshot, rules: rules()})), true)),
      taskGrid(old.label, latest.label), taskLine(action('Open selected run', async () => {
        const result = await send('baseline-open', {run: latest.read()});
        if (result.run !== latest.read()) throw Error('Run mismatch');
        display(result);
      }), action('Compare runs', compare)));
  });
}

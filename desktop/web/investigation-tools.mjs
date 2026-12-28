import {caseSaver} from './case-form.mjs';
import {damageNote} from './damage.mjs';
import {utcPeriod} from './model.mjs';
import {endpoint} from './packets.mjs';
import {pointName, sessionWhen} from './session-explorer.mjs';
import {StaleResponse} from './state.mjs';
import {button, el, facts, jsonPreview} from './ui.mjs';
import {transactionPages} from './witnesses.mjs';

export const taskGrid = (...nodes) => el('div', {class: 'ws-grid'}, ...nodes);
export const taskLine = (...nodes) => el('div', {class: 'ws-actions'}, ...nodes);
export const taskHint = text => el('p', {class: 'tx-note'}, text);
export const taskDetails = (label, data) => el('details', {class: 'ws-detail'},
  el('summary', {}, label), jsonPreview(data));

export function taskInput(label, options = {}) {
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

// Only a name given at import can be stated in a comparison.
const withNames = inputs => inputs.filter(row => typeof row.capture_point === 'string');
const namingHint = (all, named) => named.length === all.length ? []
  : [taskHint((all.length - named.length) + ' without a capture point name cannot be compared. Give the name at import.')];

export function taskPanel({current, request, openSession}, id, name, build) {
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

const VISIBILITY = {
  not_observed_in_covered_interval: name => `${name} recorded this time and does not show it.`,
  interval_partly_covered: name => `${name} recorded this time only in part, so it may have missed it.`,
  interval_not_covered: name => `It is unknown whether ${name} recorded this time.`
};
const LIMITS = {
  outside_capture: 'Part of the interval lies outside its files or its clock model.',
  uncompared_packets: 'It has packets here which could not be compared.',
  session_not_replayed: 'Its session could not be replayed.',
  other_copy_recorded: 'It holds other bytes, or a copy from another time, in the same place.',
  nothing_matched_in_conversation: 'Nothing in this conversation matched. Check the clocks.',
  endpoints_in_other_scope: 'It shows the same endpoints on another interface, VLAN or tunnel.',
  drops_reported: 'It reported dropped packets.',
  clock_unknown: 'A clock model is missing for this time.',
  time_unresolved: 'The packet has no exact time.'
};
const counted = data => Object.entries(data).map(([name, n]) => `${name} ${n}`).join(' · ');

// Names the sensor without a match and everything that limits what its silence means.
function sensorAbsence(group) {
  const name = group.missing_at;
  if (!name) return null;
  return taskHint([`No match at ${name}.`, VISIBILITY[group.visibility](name),
    ...group.visibility_reasons.map(reason => LIMITS[reason])].join(' '));
}

function sensorTime(member) {
  if (!member.normalized) return 'Reference time unknown' + (member.time_status ? ' · ' + member.time_status : '');
  const {start_ns: start, end_ns: end} = member.normalized;
  return `Reference time ${start} to ${end} ns`;
}

// A case needs one exchange of the cited session. Packets name theirs through the bundle.
async function sensorBundle(send, snapshot, link, member) {
  const opened = await send('open', {snapshot, link});
  const frames = member.packets.map(packet => packet.member + ':' + packet.frame);
  const found = member.flow === undefined
    ? opened.transactions.find(item => item.packets.some(packet => frames.includes(packet.member + ':' + packet.frame)))
    : opened.transactions.find(item => item.flow === member.flow && item.transaction === member.transaction);
  if (!found) throw Error('No Modbus exchange in this session holds the packet, so a case cannot cite it.');
  return found.bundle_sha256;
}

function sensorCase(group, data, links, {snapshot, send}) {
  const correlation = {version: data.version, page: data.page, group: group.id};
  return group.members.slice(0, 2).map((member, i) => el('details', {},
    el('summary', {}, 'Save as a case with the packets of ' + member.capture_point),
    caseSaver({snapshot, send, cites: true, select: async () =>
      ({link: links[i], bundle_sha256: await sensorBundle(send, snapshot, links[i], member), correlation})})));
}

function sensorInputs(data) {
  return Object.entries(data.inputs).map(([name, input]) => el('div', {class: 'ws-detail'},
    el('strong', {}, name), ` · ${input.observations} compared`,
    input.coverage.length ? '' : ' · no covered time',
    Object.keys(input.excluded).length ? taskHint('Not compared: ' + counted(input.excluded)) : null,
    input.unreplayed_sessions.length
      ? taskHint(`${input.unreplayed_sessions.length} sessions could not be replayed: ` +
          [...new Set(input.unreplayed_sessions.map(row => row.reason))].join(', ')) : null,
    input.drops_reported ? taskHint('This sensor reported dropped packets.') : null));
}

export function sensorPanel(context) {
  return taskPanel(context, 'ws-sensors', 'Compare capture points', task => {
    const {snapshot, form, output, send, action, session} = task;
    const inputs = withNames(task.inputs);
    const points = inputs.map(row => [row.input, row.capture_point + ' · ' + row.input.slice(0, 10)]);
    const a = taskInput('Reference point', {choices: points});
    const b = taskInput('Comparison point', {choices: points});
    b.field.value = inputs.find(row => row.capture_point !== inputs[0]?.capture_point)?.input ?? '';
    const basis = taskInput('Compare by', {choices: [['session', 'Session'], ['ip_packet_exact', 'IP packet'],
      ['transport_segment', 'Transport segment'], ['modbus_message', 'Modbus message']]});
    const window = taskInput('Time tolerance · ns', {value: '0'});
    const ends = taskInput('Only one conversation', {placeholder: '192.0.2.1:41000 192.0.2.2:502'});
    const from = taskInput('From · reference time in ns');
    const until = taskInput('Before · reference time in ns');
    const clocks = taskInput('Clock models · JSON array', {rows: 3, id: 'ws-clocks', placeholder: '[]'});
    const version = taskInput('Saved comparison · SHA-256');
    const saved = el('div');
    let mapped = [];
    const named = field => inputs.find(row => row.input === field.read())?.capture_point;

    function selected() {
      const selection = {};
      if (ends.read()) selection.tuple = ends.read().split(/[\s,]+/);
      if (from.read() || until.read()) selection.time_ns = [from.read(), until.read()];
      return Object.keys(selection).length ? {selection} : {};
    }
    // Reopening a comparison restores its settings, so that running it again repeats it.
    function restore({profile, clocks: models}) {
      mapped = profile.scope_equivalences;
      basis.field.value = profile.basis;
      window.field.value = profile.window_ns;
      ends.field.value = profile.selection?.tuple?.join(' ') ?? '';
      [from.field.value, until.field.value] = profile.selection?.time_ns ?? ['', ''];
      clocks.field.value = models.length ? JSON.stringify(models, null, 1) : '';
      if (profile.inputs.length !== 2) return;
      a.field.value = inputs.find(row => row.capture_point === profile.reference
        && profile.inputs.includes(row.input))?.input ?? a.read();
      b.field.value = profile.inputs.find(input => input !== a.read());
    }
    const turn = (label, data, page) => action(label, async () =>
      display(await send('sensor-correlation', {version: data.version, page})));
    function scopes(data) {
      const names = Object.keys(data.inputs);
      const keys = names.map(name => data.inputs[name].scopes.map(row => JSON.stringify(row.scope)));
      if (names.length !== 2 || !mapped.length && keys[0].join() === keys[1].join()) return null;
      const text = scope => `interface ${scope.interface} · VLAN ${scope.vlans.join(', ') || 'none'}` +
        (scope.tunnel_path.length ? ' · tunnel ' + scope.tunnel_path.join(' / ') : '');
      const picks = names.map((name, i) => taskInput('Network at ' + name,
        {choices: keys[i].map(key => [key, text(JSON.parse(key))])}));
      return el('details', {class: 'ws-detail'},
        el('summary', {}, `Same network at both points · ${mapped.length} declared`),
        taskHint('Sensors can see one network on different interfaces or VLANs. Declare it only if you know it.'),
        taskGrid(...picks.map(pick => pick.label)), taskLine(
          action('Treat as the same network', async () => {
            const pair = Object.fromEntries(names.map((name, i) => [name, JSON.parse(picks[i].read())]));
            await compare([...mapped, pair]);
          }),
          action('Forget declared networks', () => compare([]))));
    }
    function sender(data, group) {
      const {capture_point: name, session: identity} = group.members[0];
      const end = data.sessions[name][identity].endpoints[group.direction];
      return end ? `from ${end.address} port ${end.port} · ` : '';
    }
    function draw(data, group) {
      const links = group.members.map(member => ({snapshot, session: member.session,
        input: data.inputs[member.capture_point].input}));
      return el('article', {class: 'ws-detail'},
        el('strong', {class: group.status === 'candidate' ? '' : 'tx-caution'}, group.status),
        ' · ', counted(group.counts), ' · ', sender(data, group), counted(group.key),
        sensorAbsence(group),
        group.order === 'order_unknown' ? null : taskHint(`${group.order.before} before ${group.order.after}`),
        group.more ? taskHint('Only the first observations are shown. The counts include all of them.') : null,
        transactionPages(group.members, (member, i) => taskLine(
          session('Open session at ' + member.capture_point, links[i]),
          el('code', {}, 'frame ' + member.packets[0].frame), sensorTime(member))),
        sensorCase(group, data, links, task),
        taskDetails('Packets, time bounds and matching evidence', group));
    }
    function display(data) {
      if (data.snapshot !== snapshot) throw Error('snapshot_mismatch');
      version.field.value = data.version;
      restore(data);
      const total = data.pages.length;
      const jumps = Object.entries(data.statuses).map(([status, n]) =>
        turn(`${status} ${n}`, data, data.pages.findIndex(page => page.status === status) + 1));
      output.replaceChildren(el('div', {}, facts({'Version': data.version,
        'Groups': data.pages.reduce((sum, page) => sum + page.groups, 0)}),
        ...sensorInputs(data), scopes(data),
        taskDetails('Applied profile, clocks and inputs',
          {profile: data.profile, clocks: data.clocks, inputs: data.inputs}),
        taskLine(...jumps), total ? taskLine(
          data.page > 1 ? turn('Previous page', data, data.page - 1) : null,
          el('small', {}, `Page ${data.page} of ${total} · ${data.status}`),
          data.page < total ? turn('Next page', data, data.page + 1) : null)
          : taskHint('Nothing in this selection could be compared.'),
        transactionPages(data.groups, group => draw(data, group))));
    }
    async function compare(networks = mapped) {
      const reference = named(a);
      if (!reference || !named(b) || reference === named(b)) {
        throw Error('Choose two different named capture points.');
      }
      const profile = {schema: 'pcap-evidence.correlation-profile.v1', inputs: [a.read(), b.read()],
        reference, basis: basis.read(), window_ns: window.read(), candidates: 16,
        scope_equivalences: networks, ...selected()};
      try {
        display(await send('correlate-sensors', {snapshot, profile, clocks: taskJSON(clocks, [])}));
      } catch (error) {
        if (!error.message.startsWith('correlation_limit')) throw error;
        throw Error('Too much to compare at once. Choose one conversation or a shorter time. ' + error.message);
      }
    }
    // The empty fields are for the user to state. The workspace refuses them as they are.
    function template() {
      clocks.field.value = JSON.stringify([...new Set([named(a), named(b)])].map(point => ({
        schema: 'pcap-evidence.clock-model.v1', capture_point: point, reference: named(a),
        intervals: [{start_ns: '0', end_ns: '9000000000000000000', offset_ns: '0', uncertainty_ns: '', basis: ''}]
      })), null, 1);
    }
    async function list() {
      const found = await send('sensor-correlations', {snapshot});
      const others = found.other_snapshots;
      saved.replaceChildren(taskHint(`${found.total} saved for this snapshot` +
        (others ? ` · ${others} for other snapshots` : '')),
      transactionPages(found.correlations, row => taskLine(
        turn('Open ' + row.version.slice(0, 10), row, 1),
        el('span', {}, `${row.capture_points.join(' / ')} · ${row.profile.basis} · ${counted(row.statuses)}`))));
    }
    form.append(taskHint('Compare what named inputs recorded. Without a clock model for each point, timing stays unknown.'),
      ...namingHint(task.inputs, inputs),
      taskGrid(a.label, b.label, basis.label, window.label), taskGrid(ends.label, from.label, until.label),
      clocks.label, taskLine(action('Fill in a clock template', template), action('Compare points', () => compare(), true)),
      taskGrid(version.label), taskLine(
        action('Open comparison', async () => {
          const result = await send('sensor-correlation', {version: version.read()});
          if (result.version !== version.read()) throw Error('Comparison version mismatch');
          display(result);
        }), action('List saved comparisons', list)), saved);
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
    const [start, end] = ['from', 'until'].map(name => taskInput('Evidence ' + name + ' · UTC',
      {id: 'ws-evidence-' + name, placeholder: '2023-11-14 22:13:00'}));
    const saved = taskInput('Saved export · SHA-256');
    const receipt = el('div');
    // Rows alone do not show that a connection has none because nobody decoded it.
    const pending = ({decoding}) => ({
      ...decoding?.pending_modbus && {'Modbus connections not decoded': decoding.pending_modbus},
      ...decoding?.partial && {'Connections decoded in part': decoding.partial},
      ...decoding?.incomplete && {'Connections with lost or unknown bytes': decoding.incomplete}});
    function renderExport(data) {
      if (data.snapshot !== snapshot) throw Error('snapshot_mismatch');
      receipt.replaceChildren(...[damageNote(data)].filter(Boolean), facts({'Export digest': saved.read(),
        'Rows verified': data.row_count, ...pending(data)}),
        taskDetails('Selection and row digest', {query: data.query, sha256: data.rows_sha256}),
        transactionPages(data.rows, (row, i) => taskDetails('Row ' + (i + 1) + ' · ' + (row.kind ?? 'session'), row)));
    }
    async function publish(selection) {
      const {time_ns} = utcPeriod(start.read(), end.read());
      const args = {snapshot, ...selection, ...time_ns && {time_ns}, format: format.read()};
      if (args.format === 'csv') {
        args.kinds = ['session'];
        args.fields = ['identity', 'transport', 'first_timestamp_ns', 'last_timestamp_ns'];
      }
      const result = await send('evidence-export', args);
      saved.field.value = result.sha256;
      receipt.replaceChildren(...[damageNote(result)].filter(Boolean), facts({'Workspace file': result.file, 'Rows written': result.row_count,
        ...pending(result), 'SHA-256': result.sha256}));
    }
    function candidate(row) {
      const detail = el('div');
      const {input, session: identity, link} = row;
      const resolve = action('Check candidate', async () => {
        const data = await send('resolve-evidence-link', {snapshot, link});
        if (data.link.id !== link.id || data.session.identity !== identity || data.link.input !== input) {
          throw Error('Evidence link mismatch');
        }
        detail.replaceChildren(...[damageNote(data)].filter(Boolean), taskDetails('Verified export manifest', data.export),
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
      taskHint('A time keeps the connections that have packets in it, and only those parts of long ones.'),
      taskGrid(start.label, end.label), taskGrid(format.label, saved.label), taskLine(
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

function baselineWitness({time_ns: time, client, server, function: code, read, write, written, value, outcome, reply, exception_code: exception}) {
  const part = (name, range) => range && `${name} ${range.start}${range.quantity > 1 ? '–' + (range.start + range.quantity - 1) : ''}`;
  return [sessionWhen(time), modbusEnd(client) + ' → ' + modbusEnd(server), 'function ' + code, part('read', read),
    part('write', write) && part('write', write) + (written.length ? ' = ' + written.join(', ') : ''),
    value !== null && 'value ' + decimal(value),
    (outcome === 'candidate' ? 'possibly ' + reply : outcome.replaceAll('_', ' ')) + (exception ? ' ' + exception : '')].filter(Boolean).join(' · ');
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

// An alert is one only if all that it rests on was read from the packets a second time.
function baselineChecked({checked, rule}) {
  if (!checked) return 'An earlier version made this run. Nobody read its connections a second time.';
  const {connections, of} = checked;
  const all = connections === of;
  return `${all ? 'All' : `${connections} of`} ${of} connections or parts that it rests on were read again from the packets.` +
    (rule.certainty === 'candidate' ? ' Its rule also uses messages that are not verified, so it could be wrong.'
      : all ? '' : ' So it is only a candidate. Open its transactions, or compare fewer devices or a shorter time.');
}

function baselineReview(row, run, {snapshot, send, action, session}) {
  const manifest = taskInput('Citing case · manifest SHA-256');
  const label = taskInput('Review label', {choices: [['unknown', 'Unknown'], ['useful', 'Useful'],
    ['benign', 'Benign'], ['dismissed', 'Dismissed']]});
  const note = el('div');
  async function select() {
    const witness = row.evidence[0];
    const {link} = witness;
    const opened = await send('open', {snapshot, link});
    const matches = opened.transactions.filter(item =>
      Number(item.flow) === witness.flow && Number(item.transaction) === witness.transaction);
    if (matches.length !== 1) throw Error('Cannot identify a unique transaction.');
    return {baseline: {run, alert: row.alert}, link, bundle_sha256: matches[0].bundle_sha256};
  }
  async function review() {
    const result = await send('baseline-review', {manifest_sha256: manifest.read(), alert: row.alert, label: label.read()});
    note.replaceChildren(facts({'Review saved': label.read(), 'New case revision': result.file, 'Previous': manifest.read()}));
    manifest.field.value = result.manifest_sha256;
  }
  return el('div', {}, taskHint(baselineChecked(row)), taskHint(`${row.evidence.length} of ${row.evidence_count} contributing transactions. Clients: ` +
    row.clients.map(client => `${client.address} (${client.count})`).join(', ')),
  transactionPages(row.evidence, e => taskLine(session(baselineWitness(e), e.link)), 3),
  el('details', {}, el('summary', {}, 'Review this alert in a case'),
    taskHint('Save a case citing the first contributing transaction, or supply an existing case that cites this alert. A review creates a new revision and adds one line below its note.'),
    caseSaver({snapshot, send, select, cites: true, saved: result => { manifest.field.value = result.manifest_sha256; }}),
    taskGrid(manifest.label, label.label), taskLine(action('Save review', review)), note));
}

export function baselinePanel(context) {
  return taskPanel(context, 'ws-baselines', 'Compare Modbus behavior', task => {
    const {snapshot, form, output, send, action} = task;
    const inputs = withNames(task.inputs);
    const points = [...new Set(inputs.map(row => row.capture_point))];
    const point = taskInput('Capture point', {choices: points.map(name => [name, name])});
    const windows = ['Baseline start', 'Baseline end', 'Comparison start', 'Comparison end'].map(name =>
      taskInput(name + ' · UTC', {placeholder: '2023-11-14 22:13:00'}));
    const width = taskInput('Bin width · seconds', {value: '60'});
    const minimum = taskInput('Baseline bins that must be covered', {choices: [['3/4', 'Three quarters'], ['1/1', 'All'], ['1/2', 'Half']]});
    const certainty = taskInput('Connections with missing packets', {choices: [['', 'Leave out what is not verified'],
      ['candidate', 'Use it, for candidate alerts']]});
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
          minimum_coverage: {numerator, denominator},
          ...(certainty.read() && {certainty: certainty.read()})
        }))};
    }
    function display(data) {
      if (data.basis.snapshot !== snapshot) throw Error('snapshot_mismatch');
      if (latest.read() && latest.read() !== data.run) old.field.value = latest.read();
      latest.field.value = data.run;
      const all = data.results.flatMap(({bins, ...basis}) => bins.map(bin => ({...basis, ...bin})));
      const alerts = all.filter(r => r.alert);
      const rows = [...alerts, ...all.filter(r => !r.alert)];
      const sure = alerts.filter(r => r.outcome === 'alert').length;
      output.replaceChildren(facts({'Run': data.run, 'Alerts': sure,
        'Candidate alerts': alerts.length - sure, 'Compared bins': rows.length}),
        ...(alerts.length > sure ? [taskHint('A candidate alert could be wrong: packets of a connection are missing, or not all that it rests on was read a second time. Each one says why.')] : []),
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
      ...namingHint(task.inputs, inputs),
      taskGrid(point.label, ...windows.map(field => field.label), width.label, minimum.label, certainty.label),
      el('details', {}, el('summary', {}, 'Custom rules'), custom.label),
      taskLine(action('Run baseline', async () => display(await send('baseline-run', {snapshot, rules: rules()})), true)),
      taskGrid(old.label, latest.label), taskLine(action('Open selected run', async () => {
        const result = await send('baseline-open', {run: latest.read()});
        if (result.run !== latest.read()) throw Error('Run mismatch');
        display(result);
      }), action('Compare runs', compare)));
  });
}

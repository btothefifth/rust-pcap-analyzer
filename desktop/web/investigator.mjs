import {observationPanel, sensorPanel, baselinePanel} from './investigation-tools.mjs';
import {questionPanel} from './questions.mjs';
import {caseForm, casePanel} from './cases.mjs';
import {explorerRows, sessionFilters} from './session-explorer.mjs';
import {packetPage} from './session-packets.mjs';
import {timelinePanel} from './timeline.mjs';
// A workspace query and all of its continuations use one explicit snapshot.
// Only Refresh adopts a new snapshot while this view is open.
import {boundApi} from './api.mjs';
import {utcPeriod, utcText} from './model.mjs';
import {StaleResponse, beginInspection, requireBinding} from './state.mjs';
import {$, button, el, facts, jsonPreview, panel} from './ui.mjs';
import {transactionList} from './transactions.mjs';
import {transactionPages} from './witnesses.mjs';
import {qualityPanel} from './quality.mjs';
import {devicePanel, topologyPanel} from './topology.mjs';
import {registerPanel} from './register-search.mjs';
import {pointPanel} from './point-search.mjs';
import {recorderPanel} from './recorders.mjs';
import {damageNote, damagePanel, damageRefusal} from './damage.mjs';

function investigationInput(key, label, placeholder, attrs = {}) {
  const input = el('input', {id: 'ws-' + key, placeholder, autocomplete: 'off', ...attrs});
  return {input, control: el('label', {}, label, input)};
}

function investigationNumber(text, maximum = 4294967295) {
  if (!/^\d+$/.test(text) || Number(text) > maximum) throw Error('Invalid number: ' + text);
  return Number(text);
}

function searchControls() {
  const grid = el('div', {class: 'ws-grid'});
  const extra = el('div', {class: 'ws-grid'});
  function entry(parent, key, label, example) {
    const {input, control} = investigationInput(key, label, example);
    parent.append(control);
    return () => input.value.trim();
  }
  const a = entry(grid, 'a', 'Endpoint A', '192.0.2.1:41000');
  const b = entry(grid, 'b', 'Endpoint B', '192.0.2.2:502');
  const start = entry(grid, 'start', 'Start · Unix ns, inclusive', 'Any start');
  const end = entry(grid, 'end', 'End · Unix ns, exclusive', 'Any end');
  const logical = entry(grid, 'interface', 'Logical interface', 'Any scope');
  const transport = el('select', {id: 'ws-transport'},
    ['', 'tcp', 'udp', 'sctp', 'icmp', 'icmpv6'].map(value =>
      el('option', {value}, value.toUpperCase() || 'All transports')));
  grid.append(el('label', {}, 'Transport', transport));
  const section = entry(extra, 'section', 'Section', '0');
  const link = entry(extra, 'link', 'Link interface', 'Absent');
  const vlans = entry(extra, 'vlans', 'VLANs in order', 'Untagged');
  const tunnels = entry(extra, 'tunnels', 'Tunnel path · JSON array', '[]');
  const controls = el('div', {}, grid,
    el('details', {}, el('summary', {}, 'Exact scope · section, link, VLANs and tunnels'),
      el('small', {}, 'Enter a logical interface to match the complete scope. Separate VLANs with commas.'), extra));
  function read() {
    const query = {};
    if (a() || b()) {
      if (!a() || !b()) throw Error('Enter both endpoints with their ports.');
      query.tuple = [a(), b()];
    }
    if (start() || end()) {
      if (!start() || !end()) throw Error('Enter both time bounds in Unix nanoseconds.');
      query.time_ns = [start(), end()];
    }
    if (transport.value) query.transport = transport.value;
    if (logical() || section() || link() || vlans() || tunnels()) {
      if (!logical()) throw Error('Enter a logical interface for this scope.');
      let path;
      try {
        path = JSON.parse(tunnels() || '[]');
      } catch {
        throw Error('Use a JSON array of tunnel labels.');
      }
      if (!Array.isArray(path) || path.some(v => typeof v !== 'string')) {
        throw Error('Use a JSON array of tunnel labels.');
      }
      query.scope = {
        section: investigationNumber(section() || '0'),
        interface: investigationNumber(logical()),
        link_interface: link() ? investigationNumber(link()) : null,
        vlans: vlans() ? vlans().split(',').map(v => investigationNumber(v.trim(), 65535)) : [],
        tunnel_path: path
      };
    }
    return query;
  }
  return {controls, read};
}

function workspaceDigest(value) {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
}

function verifyWorkspaceLink(link, snapshot, input, session) {
  if (!link || link.snapshot !== snapshot || link.input !== input || link.session !== session ||
      !workspaceDigest(input) || !workspaceDigest(session)) throw Error('snapshot_mismatch');
}

// The errors of a whole session with more packets or evidence than one view holds.
const TOO_LONG = /^(limit_exceeded|document_bytes|document_structure|native_timeout)\b/;
// The parts of such a session in one answer, and why there can be none.
const PARTS = 100;
const NOT_DIVIDED = {
  no_protocol_sign: 'This session is too long to show at once. It shows no sign of Modbus, DNP3 or IEC 104. ' +
    'If you expect one of them, enter its port and choose Refresh snapshot.',
  not_tcp: 'This session is too long to show at once. Only TCP sessions can be divided.'
};

// During a request, the job, render, snapshot or selected session can change.
// Refuse stale errors as well as stale successes, including reference checks.
let workspaceTail = Promise.resolve();
function workspaceRequest(binding, operation, args, guard, onActive) {
  const send = async () => {
    guard?.();
    let cancellation;
    onActive?.(() => cancellation ??= workspaceResponse(binding, 'cancel', {}, guard));
    try {
      return await workspaceResponse(binding, operation, args, guard);
    } finally {
      onActive?.(null);
      // Cancellation is global to the local service. Finish it before admitting another task.
      if (cancellation) await cancellation.catch(() => {});
    }
  };
  const next = workspaceTail.then(send);
  workspaceTail = next.catch(() => {});
  return next;
}

async function workspaceResponse(binding, operation, args, guard) {
  let result;
  try {
    result = await boundApi(binding, 'workspace/' + operation, args, true, false, guard);
  } catch (error) {
    if (error instanceof StaleResponse) throw error;
    const artifact = typeof error.artifact === 'string' ? error.artifact : JSON.stringify(error.artifact);
    const failure = Error(error.damagedInputs?.length ? damageRefusal(error.damagedInputs)
      : [error.message, artifact, error.action].filter(Boolean).join(' · '));
    if (operation === 'search-sessions' && error.action === 'publish_sessions') {
      failure.pendingProvider = error.provider;
    }
    throw failure;
  }
  const responsePin = operation === 'baseline-run' ? result.basis.snapshot : result.snapshot;
  // Naming a device answers with the snapshot that holds the new name.
  if (args.snapshot && operation !== 'annotate' && responsePin !== args.snapshot) throw Error('snapshot_mismatch');
  return result;
}

/** The ports in these inputs, by protocol. An empty one means the usual port. */
function devicePorts(inputs) {
  const given = inputs.map(({name, input}) => [name,
    input.value.split(/[\s,]+/).filter(Boolean).map(port => investigationNumber(port, 65535))]);
  return Object.fromEntries(given.filter(([, own]) => own.length));
}

const changedPorts = inputs => inputs.filter(own => own.input.value.trim() !== own.kept);

/** Show the ports that the workspace has now, but keep what somebody typed. */
function showPorts(inputs, ports) {
  const changed = changedPorts(inputs);
  for (const own of ports ? inputs : []) {
    own.kept = (ports[own.name] ?? []).join(', ');
    if (!changed.includes(own)) own.input.value = own.kept;
  }
}

export async function investigator(main, binding) {
  const workspace = el('div', {id: 'investigator'});
  main.append(workspace);
  const inspector = $('#inspector');
  const source = investigationInput('path', 'Capture, chain or live directory', 'folder/chain.json', {list: 'captures'});
  const point = investigationInput('point', 'Capture point · file or live directory', 'Optional name');
  const map = investigationInput('map', 'Register map · on refresh', 'Keep current map');
  const gaps = investigationInput('gaps', 'Commit gaps · member numbers', 'None');
  // The port of a device says which protocol it speaks.
  const ports = Object.entries({modbus: 'Modbus', dnp3: 'DNP3', iec104: 'IEC 104'}).map(([name, title]) =>
    ({name, kept: '', ...investigationInput(`${name}-ports`, `${title} ports · on refresh`, 'The usual port')}));
  const inputs = el('div');
  const message = el('p', {class: 'ws-message', role: 'status'});
  const pin = el('div', {class: 'ws-pin'});
  const results = el('div');
  const selected = el('div');
  const unassigned = el('div');
  const scope = searchControls();
  const explorer = sessionFilters();
  let filters = explorer;
  let snapshot = null;
  let catalogInputs = [];
  let page = 0;
  let subject = 0;
  let cancelImport;
  const current = () => requireBinding(binding);

  // Snapshot panels share the workspace queue and evidence inspector. Rebind
  // them only when adopting a snapshot, never on import or session paging.
  const snapshotPanels = [registerPanel, pointPanel, questionPanel, devicePanel, qualityPanel, topologyPanel, timelinePanel, observationPanel, sensorPanel, baselinePanel, casePanel].map(create => create({
    current,
    adopt,
    openTransaction,
    request: (op, args, guard, active) => workspaceRequest(binding, op, args, guard, active),
    openSession(link) {
      current();
      verifyWorkspaceLink(link, snapshot, link.input, link.session);
      return openSession({identity: link.session, input: link.input, link}, current);
    }
  }));

  const recorders = recorderPanel({
    current,
    request: (op, args) => workspaceRequest(binding, op, args),
    pinned: () => snapshot,
    async adopt(digest) {
      try {
        showCatalog(await workspaceRequest(binding, 'status', {}));
        await adopt(digest);
      } catch (error) {
        current();
        message.replaceChildren(workspaceFailure(error));
      }
    }
  });

  const damage = damagePanel({
    current,
    request: (op, args) => workspaceRequest(binding, op, args),
    async repaired() {
      const data = await workspaceRequest(binding, 'status', {});
      current();
      showCatalog(data);
      // What is on screen can have been made without it.
      await adopt(snapshot, snapshot === data.snapshot ? data.snapshot_inputs : undefined);
    }
  });

  function clearSelection() {
    subject++;
    beginInspection();
    selected.replaceChildren();
    inspector.replaceChildren(el('div', {id: 'investigator-inspector'},
      panel('Evidence inspector', 'SESSION'),
      el('p', {class: 'empty'}, 'Open a session, then select a decoded field to inspect its original bytes.')));
  }

  function resetResults() {
    page++;
    results.replaceChildren();
    clearSelection();
  }

  // The packets of a session, whatever is in it and however many it has. `place` says where the page begins.
  async function showPackets(row, pageGuard, query, place = {}) {
    pageGuard();
    clearSelection();
    const request = subject;
    const guard = () => {
      pageGuard();
      if (request !== subject) throw new StaleResponse();
    };
    const {part, ...link} = row.link;
    const ask = async where => {
      const data = await workspaceRequest(binding, 'session-packets', {snapshot, link, ...where}, guard);
      guard();
      verifyWorkspaceLink(data.link, snapshot, row.input, row.identity);
      if (data.verification !== 'record_verified') throw Error('Unexpected verification scope');
      return data;
    };
    const back = button(part ? 'Transactions of this part' : 'Transactions of the session',
      () => openSession(row, pageGuard, query));
    selected.textContent = 'Reading packets…';
    try {
      const data = await ask(place);
      selected.replaceChildren(...[damageNote(data)].filter(Boolean), ...packetPage(data, {
        go: at => showPackets(row, pageGuard, query, at),
        load: async packet => (await ask({packet})).packets[0],
        back: [back]
      }));
    } catch (error) {
      guard();
      clearSelection();
      selected.append(workspaceFailure(error), el('div', {class: 'ws-actions'},
        button('Try again', () => showPackets(row, pageGuard, query, place)), back));
    }
  }

  // The parts of a session that is too long to open whole. `place` says where the page begins, and
  // `failure` why it did not open.
  async function showParts(row, pageGuard, query, place = {}, failure = null) {
    pageGuard();
    clearSelection();
    const request = subject;
    const guard = () => {
      pageGuard();
      if (request !== subject) throw new StaleResponse();
    };
    const {part, ...link} = row.link;
    const packets = button('Packets of the session', () => showPackets({...row, link}, pageGuard, query));
    selected.textContent = 'Dividing the session…';
    try {
      const data = await workspaceRequest(binding, 'session-parts', {snapshot, link, ...place}, guard);
      guard();
      for (const {link: one} of [data, ...data.parts]) verifyWorkspaceLink(one, snapshot, row.input, row.identity);
      if (data.total < 2) {
        selected.replaceChildren(...failure ? [workspaceFailure(failure)] : [], el('p', {class: 'empty'}, NOT_DIVIDED[data.reason] ??
          'This session is too long to show at once, and it cannot be divided.'), el('div', {class: 'ws-actions'}, packets));
        return;
      }
      const go = at => showParts(row, pageGuard, query, at);
      const time = investigationInput('parts-time', 'Begin at · UTC', '2024-01-31 08:00:00');
      const known = at => at == null ? 'unknown' : utcText(at);
      selected.replaceChildren(...[panel('Parts of the session', `${data.total} parts`), damageNote(data)].filter(Boolean),
        el('p', {class: 'tx-note'}, `This session has ${data.packets} packets and is too long to show at once. ` +
          'Each part shows the transactions of some of them.'),
        el('div', {class: 'ws-actions'}, time.control, button('Show parts', () => {
          const {start} = utcPeriod(time.input.value);
          return go(start ? {from_ns: start} : {});
        }),
        data.offset ? button('Earlier parts', () => go({offset: Math.max(0, data.offset - PARTS)})) : null,
        data.next_offset ? button('Later parts', () => go({offset: data.next_offset})) : null, packets),
        el('p', {class: 'tx-note'}, data.parts.length
          ? `${data.offset + 1} to ${data.offset + data.parts.length} of ${data.total}` : 'The session has nothing at that time or later.'),
        ...data.parts.map(one => el('div', {class: 'ws-result'},
          el('div', {}, el('strong', {}, known(one.first_timestamp_ns), ' – ', known(one.last_timestamp_ns)),
            el('small', {}, `Packets ${one.link.part.first} to ${one.link.part.last}`)),
          button('Open part', () => openSession({...row, link: one.link, place: {offset: data.offset}}, pageGuard, query)))));
    } catch (error) {
      guard();
      clearSelection();
      selected.append(...failure ? [workspaceFailure(failure)] : [], workspaceFailure(error), el('div', {class: 'ws-actions'},
        button('Try again', () => showParts(row, pageGuard, query, place, failure)), packets));
    }
  }

  // A session can hold more transactions than one response. `starts` has the first of each page so far,
  // and `query` the search that showed the session, if one did.
  async function openSession(row, pageGuard, query, starts = []) {
    pageGuard();
    clearSelection();
    const request = subject;
    const guard = () => {
      pageGuard();
      if (request !== subject) throw new StaleResponse();
    };
    const link = row.link;
    // Of a part, the page begins with its first packet.
    const other = () => el('div', {class: 'ws-actions'},
      link.part ? button('Parts of the session', () => showParts(row, pageGuard, query, row.place)) : null,
      button('Packets of the session', () => showPackets(row, pageGuard, query, link.part ? {offset: Number(link.part.first) - 1} : {})));
    selected.textContent = 'Opening session…';
    try {
      const page = starts.length ? {offset: starts.at(-1)} : {};
      const data = await workspaceRequest(binding, 'open', {snapshot, link, ...page}, guard);
      guard();
      verifyWorkspaceLink(data.link, snapshot, row.input, row.identity);
      if (data.verification !== 'record_verified') throw Error('Unexpected verification scope');
      if (data.bundles.some(b => b.snapshot_sha256 !== snapshot)) throw Error('snapshot_mismatch');
      selected.replaceChildren(panel('Session evidence', data.verification),
        el('div', {class: 'ws-selection'}, facts({'Snapshot': snapshot, 'Session': row.identity,
          ...link.part && {'Packets of this session': `${link.part.first} to ${link.part.last}`}}),
          el('small', {}, 'Selected source records checked. No whole-object audit asserted.')));
      selected.append(...[damageNote(data)].filter(Boolean), other());
      if (data.boundaries?.length) selected.append(el('details', {class: 'ws-section', open: true},
        el('summary', {}, 'Reconstruction boundaries'), jsonPreview(data.boundaries)));
      if (!data.bundles.length) {
        selected.append(el('p', {class: 'empty'}, 'No supported transaction evidence for this session.'));
        return;
      }
      const first = starts.at(-1) ?? 0;
      if (first || data.next_offset) {
        selected.append(el('div', {class: 'ws-actions'},
          el('span', {}, `Transactions ${first + 1} to ${first + data.bundles.length} of ${data.transactions.length}`),
          first ? button('Earlier transactions', () => openSession(row, pageGuard, query, starts.slice(0, -1))) : null,
          data.next_offset ? button('Later transactions', () =>
            openSession(row, pageGuard, query, [...starts, data.next_offset])) : null));
      }
      showTransactions(data, link, guard, query);
    } catch (error) {
      guard();
      if (TOO_LONG.test(error.message) && !link.part) return showParts(row, pageGuard, query, {}, error);
      clearSelection();
      selected.append(workspaceFailure(error), other());
    }
  }

  function showTransactions(data, link, guard, query, pins = {}) {
    // The replay already applied its register map, if the workspace had one.
    const [applied] = data.bundles.flatMap(b => b.interpretations);
    transactionList(selected, binding, data.bundles, {
      payload_bytes_omitted: false, register_map_sha256: applied?.map_sha256
    }, {
      link, verification: data.verification, guard,
      below: ({bundle_sha256}) => caseForm({snapshot, link, bundle_sha256, query, ...pins, send: async (op, args) => {
        const saved = await workspaceRequest(binding, op, args, guard);
        guard();
        return saved;
      }}),
      check: (inspection, body, checkGuard) =>
        workspaceRequest(inspection, 'evidence', {snapshot, link, ...pins, ...body}, () => {
          guard();
          checkGuard();
        })
    });
    selected.scrollIntoView?.({block: 'start'});
  }

  // Open the one transaction behind a search row or an answer. Its session may be too
  // large to show whole.
  async function openTransaction({analysis_key, bundle_sha256, session, part}, query) {
    current();
    clearSelection();
    const request = subject;
    const guard = () => {
      current();
      if (request !== subject) throw new StaleResponse();
    };
    selected.textContent = 'Opening evidence…';
    try {
      const data = await workspaceRequest(binding, 'open-job',
        {snapshot, key: analysis_key, session, ...part && {part}, bundle_sha256}, guard);
      guard();
      const [bundle] = data.bundles ?? [];
      verifyWorkspaceLink(data.link, snapshot, data.link?.input, session);
      if (data.key !== analysis_key || bundle?.bundle_sha256 !== bundle_sha256 ||
          bundle.snapshot_sha256 !== analysis_key) throw Error('snapshot_mismatch');
      selected.replaceChildren(panel('Transaction evidence', data.verification),
        el('div', {class: 'ws-actions'}, button(data.link.part ? 'Open this part of the session' : 'Open the whole session', () =>
          openSession({identity: session, input: data.link.input, link: data.link}, current, query))),
        ...[damageNote(data)].filter(Boolean));
      showTransactions(data, data.link, guard, query, {analysis_key});
    } catch (error) {
      guard();
      clearSelection();
      selected.append(workspaceFailure(error));
    }
  }

  function scopeRows(sessions, guard, query) {
    return sessions.map(row => {
      verifyWorkspaceLink(row.link, snapshot, row.input, row.identity);
      return el('div', {class: 'ws-result'},
        el('div', {}, el('code', {title: row.identity}, row.identity.slice(0, 20) + '…'),
          el('small', {}, 'Members ', row.members.join(', '), ' · ', row.frame_count, ' frames'),
          el('small', {}, row.first_timestamp_ns ?? 'Unknown', ' – ', row.last_timestamp_ns ?? 'Unknown', ' ns')),
        button('Open session', () => openSession(row, guard, query), {'data-session': row.identity}));
    });
  }

  async function search(selectors, cursors = [], parent = null) {
    current();
    resetResults();
    const request = page;
    const guard = () => {
      current();
      if (request !== page) throw new StaleResponse();
    };
    results.textContent = 'Searching sessions…';
    try {
      const args = {snapshot, ...selectors};
      if (cursors.length) args.cursor = cursors.at(-1);
      const indexed = filters === explorer;
      const operation = indexed ? 'search-sessions' : 'query';
      const query = {operation, snapshot, ...selectors};
      const data = await workspaceRequest(binding, operation, args, guard);
      guard();
      const drill = (value, name) => {
        guard();
        return search({where: {and: [selectors.where, {[selectors.group_by]: value}]},
          limit: selectors.limit, sort: {field: 'first_ns', direction: 'desc'},
          ...selectors.time_ns && {time_ns: selectors.time_ns},
          ...selectors.within && {within: selectors.within}}, [],
          {name, selectors, cursors});
      };
      if (indexed && !data.group_by) {
        for (const row of data.rows) verifyWorkspaceLink(row.link, snapshot, row.input, row.session);
      }
      const rows = indexed
        ? explorerRows(data, row => openSession({...row, identity: row.session}, guard, query), drill, selectors)
        : scopeRows(data.sessions, guard, query);
      const paging = el('div', {class: 'ws-actions'});
      if (parent) paging.append(button('← Back to groups', () => {
        guard();
        return search(parent.selectors, parent.cursors);
      }));
      if (cursors.length) paging.append(button('Previous page', () => {
        guard();
        return search(selectors, cursors.slice(0, -1), parent);
      }));
      if (data.next_cursor) paging.append(button('Next page', () => {
        guard();
        return search(selectors, [...cursors, data.next_cursor], parent);
      }));
      const title = parent ? 'Sessions · ' + parent.name : data.group_by ? 'Session groups' : 'Sessions';
      results.replaceChildren(panel(title, 'Page ' + (cursors.length + 1)), ...rows, paging);
      const lost = damageNote(data);
      if (lost) results.append(lost);
      if (!(indexed ? data.rows : rows).length) results.append(el('p', {class: 'tx-note'}, 'No matching sessions on this page.'));
      if (data.pending?.length) results.append(el('details', {class: 'ws-section tx-caution', open: true},
        el('summary', {}, 'Pending projections · incomplete results'), jsonPreview(data.pending)));
    } catch (error) {
      guard();
      if (!error.pendingProvider) {
        results.replaceChildren(workspaceFailure(error));
        if (error.message.endsWith('choose_period')) results.append(el('p', {class: 'empty'},
          'There are too many sessions to list at once. Enter a shorter period, or choose a capture point or network.'));
        return;
      }
      const publish = button('Publish session view', async () => {
        guard();
        publish.disabled = true;
        try {
          await workspaceRequest(binding, 'publish-sessions', {snapshot}, guard);
          guard();
          return search(selectors, cursors, parent);
        } catch (failure) {
          guard();
          results.replaceChildren(workspaceFailure(failure));
        }
      });
      results.replaceChildren(el('p', {}, 'This snapshot has no session view in ',
        el('strong', {}, error.pendingProvider), '. Publish session summaries there or use Exact capture scope.'),
        publish);
    }
  }

  async function showUnassigned() {
    const requested = snapshot;
    const guard = () => {
      current();
      if (requested !== snapshot) throw new StaleResponse();
    };
    unassigned.textContent = 'Checking unassigned frames…';
    try {
      const data = await workspaceRequest(binding, 'unassigned', {snapshot}, guard);
      guard();
      unassigned.replaceChildren(panel('Unassigned frames', data.rows.length + ' shown'),
        transactionPages(data.rows, row => el('details', {class: 'ws-section'},
          el('summary', {}, 'Member ', row.member, ' · Frame ', row.frame, ' · ', row.reason), jsonPreview(row))));
      if (!data.rows.length) unassigned.append(el('p', {class: 'tx-note'}, 'No unassigned frames returned.'));
      const lost = damageNote(data);
      if (lost) unassigned.append(lost);
      if (data.truncated || data.next_cursor) unassigned.append(el('p', {class: 'tx-note tx-caution'},
        'This list is limited. Additional unassigned frames exist.'));
    } catch (error) {
      guard();
      unassigned.replaceChildren(workspaceFailure(error));
    }
  }

  function showCatalog(data) {
    catalogInputs = data.inputs.filter(item => workspaceDigest(item.input));
    inputs.replaceChildren(el('details', {},
      el('summary', {}, 'Imported inputs · ', data.inputs.length), jsonPreview(data.inputs)));
    damage.show(data);
  }

  async function adopt(digest, held) {
    current();
    if (digest !== null && !workspaceDigest(digest)) throw Error('Invalid investigation snapshot');
    snapshot = digest;
    // A new snapshot holds every input, and an older one can lack the last imports.
    const inputs = held ? catalogInputs.filter(row => held.includes(row.input)) : catalogInputs;
    for (const view of snapshotPanels) view.adopt(snapshot, inputs);
    explorer.adopt(inputs);
    resetResults();
    unassigned.replaceChildren();
    pin.replaceChildren(snapshot ? el('code', {}, snapshot)
      : el('span', {}, 'Import a capture and refresh to start searching.'));
    submit.disabled = clear.disabled = !snapshot;
    if (snapshot) {
      await submitQuery();
      current();
      await showUnassigned();
    }
  }

  async function submitQuery() {
    current();
    if (!snapshot) return;
    let selectors;
    try {
      selectors = filters.read();
    } catch (error) {
      resetResults();
      results.append(workspaceFailure(error));
      return;
    }
    try {
      await search(selectors);
    } catch (error) {
      if (!(error instanceof StaleResponse)) throw error;
    }
  }

  async function change(op) {
    current();
    if (ingest.disabled) return;
    ingest.disabled = refresh.disabled = true;
    const importing = op === 'import';
    message.textContent = importing ? 'Importing and indexing…' : 'Creating snapshot…';
    let sent = [];
    try {
      const args = {};
      if (importing) {
        args.path = source.input.value;
        if (!args.path.trim()) throw Error('Enter a path relative to the capture directory.');
        if (point.input.value.trim()) args.capture_point = point.input.value.trim();
        if (gaps.input.value.trim()) args.gaps = gaps.input.value.split(',').map(v => investigationNumber(v.trim()));
      } else {
        if (map.input.value.trim()) args.register_map = map.input.value.trim();
        if (changedPorts(ports).length) {
          devicePorts(ports);
          // All are sent together, and those that nobody changed here can have been changed elsewhere.
          showPorts(ports, (await workspaceRequest(binding, 'status', {})).ports);
          current();
          args.ports = devicePorts(ports);
          sent = ports.map(own => own.input.value.trim());
        }
      }
      const data = await workspaceRequest(binding, op, args, current, active => {
        cancelImport = importing && active;
        cancel.disabled = !cancelImport;
      });
      current();
      if (importing) {
        cancel.disabled = true;
        gaps.input.value = point.input.value = '';
        message.textContent = 'Import verified. Refresh to include committed changes in a snapshot.';
        const data = await workspaceRequest(binding, 'status', {});
        showCatalog(data);
        showPorts(ports, data.ports);
      } else {
        map.input.value = '';
        // Somebody can have typed another one since.
        sent.forEach((text, n) => { ports[n].kept = text; });
        message.textContent = 'Snapshot ready.';
        await adopt(data.snapshot);
      }
    } catch (error) {
      current();
      message.replaceChildren(workspaceFailure(error));
    } finally {
      cancelImport = null;
      cancel.disabled = true;
      ingest.disabled = refresh.disabled = false;
    }
  }

  const ingest = button('Import', () => change('import'));
  const refresh = button('Refresh snapshot', () => change('refresh'), {class: 'primary'});
  const cancel = button('Cancel import', async () => {
    current();
    if (!cancelImport || cancel.disabled) return;
    cancel.disabled = true;
    try {
      await cancelImport();
    } catch (error) {
      current();
      if (cancelImport) message.replaceChildren(workspaceFailure(error));
    }
  });
  const submit = button('Search sessions', submitQuery, {class: 'primary'});
  const filterArea = el('div');
  const browse = button('Session explorer', () => switchMode(explorer));
  const exact = button('Exact capture scope', () => switchMode(scope));
  const clear = button('Reset filters', () => {
    current();
    explorer.reset();
    return submitQuery();
  });
  function displayMode() {
    const indexed = filters === explorer;
    browse.setAttribute('aria-pressed', String(indexed));
    exact.setAttribute('aria-pressed', String(!indexed));
    filterArea.replaceChildren(filters.controls, el('div', {class: 'ws-actions'},
      indexed ? clear : null, submit));
  }
  function switchMode(mode) {
    current();
    if (mode === filters) return;
    filters = mode;
    displayMode();
    return submitQuery();
  }
  displayMode();
  filterArea.addEventListener('input', () => {
    if (document.querySelector('#investigator') === workspace) resetResults();
  });
  filterArea.addEventListener('keydown', event => {
    if (event.key === 'Enter' && event.target.tagName === 'INPUT') {
      event.preventDefault();
      return submitQuery();
    }
  });
  ingest.disabled = refresh.disabled = submit.disabled = cancel.disabled = true;
  workspace.append(recorders.root, damage.root, panel('Local inputs', 'OFFLINE'),
    el('section', {class: 'ws-section'},
      el('div', {class: 'ws-grid'}, source.control, point.control, gaps.control, map.control, ...ports.map(own => own.control)),
      el('div', {class: 'ws-actions'}, ingest, cancel, refresh), message, inputs),
    panel('Investigation snapshot', 'SHA-256'), pin,
    ...snapshotPanels.map(view => view.root),
    el('section', {class: 'ws-section', id: 'ws-explorer'},
      el('div', {class: 'explorer-modes', role: 'group', 'aria-label': 'Session search mode'}, browse, exact), filterArea),
    results, selected, unassigned);
  clearSelection();
  try {
    const data = await workspaceRequest(binding, 'status', {});
    current();
    showCatalog(data);
    showPorts(ports, data.ports);
    await adopt(data.snapshot, data.snapshot_inputs);
    ingest.disabled = refresh.disabled = false;
    await recorders.look();
  } catch (error) {
    current();
    message.replaceChildren(workspaceFailure(error));
  }
}

function workspaceFailure(error) {
  return el('span', {class: 'ws-error', role: 'alert'}, error.message);
}

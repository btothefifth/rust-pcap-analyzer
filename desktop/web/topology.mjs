// Communication observed in one investigation. Layout is a display choice only.
import {damageNote} from './damage.mjs';
import {utcPeriod} from './model.mjs';
import {StaleResponse} from './state.mjs';
import {button, el, facts} from './ui.mjs';
import {taskGrid, taskHint, taskInput, taskLine, taskPanel} from './investigation-tools.mjs';
import {transactionPages} from './witnesses.mjs';

const TOPOLOGY_PAGE = Object.freeze({max_nodes: 24, max_edges: 32, page_size: 12});

function topologyPoint(node) {
  const point = node.capture_point;
  return typeof point === 'string' ? point : point.key + ' · ' + point.version;
}

function topologyScope(node) {
  const tag = node.scope.vlans.length ? 'VLAN ' + node.scope.vlans.join('/') : 'Untagged';
  return topologyPoint(node) + ' · IF ' + node.scope.interface + ' · ' + tag;
}

function topologySvg(tag, attrs, text) {
  const element = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [key, value] of Object.entries(attrs)) element.setAttribute(key, String(value));
  if (text != null) element.textContent = text;
  return element;
}

function topologyDrawing(nodes, edges) {
  // Place neighbors on opposite sides when possible. Each endpoint appears
  // once, even for a cycle or multiple transports between the same endpoints.
  const side = new Map();
  for (const edge of edges) {
    if (!side.has(edge.a)) side.set(edge.a, side.has(edge.b) ? 1 - side.get(edge.b) : 0);
    if (!side.has(edge.b)) side.set(edge.b, 1 - side.get(edge.a));
  }
  const columns = [[], []];
  for (const node of nodes) {
    const next = columns[0].length <= columns[1].length ? 0 : 1;
    columns[side.get(node.id) ?? next].push(node);
  }
  const height = Math.max(1, ...columns.map(list => list.length)) * 62 + 12;
  const svg = topologySvg('svg', {viewBox: '0 0 720 ' + height, role: 'img',
    'aria-label': nodes.length + ' observed endpoints · ' + edges.length + ' communication edges'});
  const coords = new Map();
  columns.forEach((list, col) => list.forEach((node, i) => {
    const y = 6 + Math.round((i + 0.5) * (height - 12) / list.length);
    coords.set(node.id, {x: col ? 488 : 232, y, col});
  }));
  const parallel = new Map();
  for (const edge of edges) {
    const start = coords.get(edge.a), end = coords.get(edge.b);
    const pair = edge.a + '/' + edge.b;
    const lane = parallel.get(pair) ?? 0;
    parallel.set(pair, lane + 1);
    const bend = (start.col ? -1 : 1) * (80 + lane * 8);
    const other = start.col === end.col ? bend : -bend;
    const spread = edge.a === edge.b ? 40 : lane * 12;
    const path = topologySvg('path', {
      d: 'M ' + start.x + ' ' + start.y + ' C ' + (start.x + bend) + ' ' + (start.y - spread) +
        ' ' + (end.x + other) + ' ' + (end.y + spread) + ' ' + end.x + ' ' + end.y,
      'data-edge': edge.id, 'stroke-width': Math.min(5, 1.5 + Math.log2(edge.sessions)),
      stroke: edge.protocol_basis === 'decoded' ? 'var(--green)' : 'var(--accent)', fill: 'none'
    });
    path.append(topologySvg('title', {}, edge.transport.toUpperCase() + ' · ' +
      edge.protocol + ' · ' + edge.sessions + ' sessions'));
    svg.append(path);
  }
  for (const node of nodes) {
    const {x, y, col} = coords.get(node.id);
    const box = topologySvg('g', {'data-endpoint': node.id});
    const tone = node.coverage === 'observed' ? 'var(--accent)' : 'var(--amber)';
    const left = col ? x : 6;
    const caption = topologyScope(node);
    const line = (value, dy, shade, size, max) => topologySvg('text',
      {x: left + 14, y: y + dy, fill: shade, 'font-size': size},
      value.length > max ? value.slice(0, max - 1) + '…' : value);
    box.append(topologySvg('title', {}, node.address + ' · ' + caption + ' · ' + node.coverage),
      topologySvg('rect', {x: left, y: y - 25, rx: 7, width: 226, height: 50,
        fill: 'var(--panel2)', stroke: 'var(--line)'}),
      topologySvg('circle', {cx: x, cy: y, r: 4, fill: tone}),
      line(node.address, -2, 'var(--text)', 13, 24),
      line(caption, 14, tone, 11, 32));
    svg.append(box);
  }
  return svg;
}

function topologyWire(node) {
  const asset = node.kind === 'asset_candidate';
  const label = asset ? node : node.label;
  const details = asset
    ? {'Observed endpoints': node.endpoints.join(' · '),
      'Validity in ns': '[' + node.valid_from_ns + ', ' + node.valid_until_ns + ')'}
    : {'Packet scope': JSON.stringify(node.scope), 'Observation': node.coverage};
  if (label) {
    details['Operator name'] = label.name;
    details.Aliases = label.aliases.join(', ') || 'None';
    details.Roles = label.roles.join(', ') || 'None';
  }
  return el('details', {class: 'topology-identity'},
    el('summary', {}, asset ? 'Asset candidate · ' + label.name :
      node.address + ' · ' + topologyScope(node) + (label ? ' · ' + label.name : '')),
    facts({ID: node.id, ...details}),
    asset ? null : transactionPages(node.services, svc =>
      el('div', {class: 'ws-result'},
        el('strong', {}, svc.transport.toUpperCase(), ' · ', svc.port,
          svc.unit_id == null ? '' : ' · Unit ' + svc.unit_id),
        el('code', {}, svc.id)), 5));
}

function topologyView(data, load, guard) {
  const wires = data.nodes.filter(n => n.kind === 'observed_endpoint');
  const byId = new Map(wires.map(n => [n.id, n]));
  const missing = wires.filter(n => n.coverage !== 'observed');
  const rest = data.overflow;
  const unchecked = Object.values(data.quality ?? {}).includes(null);
  const title = id => byId.get(id).address;
  const device = id => title(id) + ' · ' + topologyScope(byId.get(id));
  function communicationRow(edge) {
    const first = edge.initiator ? title(edge.initiator) : 'Unknown';
    return el('div', {class: 'ws-result'},
      el('div', {}, el('strong', {}, title(edge.a), ' ↔ ', title(edge.b)),
        el('small', {}, topologyScope(byId.get(edge.a)), ' · ', edge.transport.toUpperCase(),
          ' · ', edge.protocol, ' · ', edge.protocol_basis),
        el('small', {}, 'Packets → ', edge.packets.a_to_b, ' · ← ', edge.packets.b_to_a,
          ' · Initiator ', first, ' · ', edge.initiator_basis.replaceAll('_', ' '))),
      button(edge.sessions === 1 ? '1 session' : edge.sessions + ' sessions',
        () => { guard(); return load({edge: edge.link}); }));
  }
  return el('div', {},
    el('div', {class: 'ws-actions'},
      el('strong', {}, wires.length, ' endpoints · ', data.edges.length, ' edges'),
      rest.edges || rest.nodes ? el('span', {class: 'topology-overflow'},
        rest.edges, ' more edges · ', rest.sessions, ' sessions · ', rest.nodes, ' more nodes') : null,
      data.unknown_time ? button('Unknown time · ' + data.unknown_time, () => {
        guard(); return load({list_unknown: true});
      }) : null),
    wires.length ? el('div', {class: 'topology-scroll'}, topologyDrawing(wires, data.edges))
      : el('p', {}, 'No endpoints observed for these filters.'),
    missing.map(n => el('p', {class: 'topology-overflow'}, device(n.id), ' · ', n.coverage)),
    unchecked ? el('p', {class: 'topology-overflow'},
      'A capture here is too large to check for lost packets. Devices can be missing without a note.') : null,
    wires.length ? el('small', {}, 'Green · decoded protocol. Blue · protocol undecided. ',
      'Line weight shows session count. Positions carry no physical meaning.') : null,
    el('details', {class: 'topology-inventory'},
      el('summary', {}, 'Wire identities and operator annotations · ', data.nodes.length),
      transactionPages(data.nodes, topologyWire)),
    transactionPages(data.edges, communicationRow, 6));
}

// Names are operator statements. Saving one publishes a new snapshot over the same captures.
export function devicePanel(context) {
  let listed = null;
  return taskPanel(context, 'ws-devices', 'Device names', ({snapshot, form, output, send, action}) => {
    const address = taskInput('Address', {id: 'ws-device-address', value: listed ?? '', placeholder: 'All addresses'});
    async function show() {
      const wanted = address.read();
      const data = await send('endpoints', {snapshot, ...(wanted && {address: wanted})});
      listed = wanted;
      const labels = data.annotations?.labels ?? [], assets = data.annotations?.assets ?? [];
      const held = new Map(labels.map(label => [label.endpoint, label]));
      const save = async kept => {
        const saved = await send('annotate', {snapshot, labels: kept, assets});
        await context.adopt(saved.snapshot);
      };
      const listedHere = new Set(data.endpoints.map(node => node.endpoint));
      // Every device with a name is listed, unless only one address was asked for.
      const elsewhere = wanted ? [] : labels.filter(label => !listedHere.has(label.endpoint));
      output.replaceChildren(el('div', {},
        data.total > data.endpoints.length ? taskHint(
          `${data.endpoints.length} of ${data.total} endpoints listed. Enter an address to find another.`) : null,
        data.total ? transactionPages(data.endpoints, node => {
          const label = held.get(node.endpoint);
          const name = taskInput('Name', {value: label?.name ?? '', placeholder: 'Not named'});
          const aliases = taskInput('Other names · separate with commas', {value: label?.aliases.join(', ') ?? ''});
          const one = action('Save name', async () => {
            const words = [...new Set(aliases.read().split(',').map(word => word.trim()).filter(Boolean))];
            if (!name.read() && words.length) throw Error('Enter a name as well as the other names.');
            const kept = labels.filter(item => item.endpoint !== node.endpoint);
            if (name.read()) kept.push({endpoint: node.endpoint, name: name.read(), aliases: words, roles: label?.roles ?? []});
            await save(kept);
          });
          return el('div', {class: 'ws-detail', 'data-endpoint': node.endpoint},
            el('strong', {}, node.address), el('small', {}, ' ', topologyScope(node), ' · ',
              node.sessions, node.sessions === 1 ? ' session' : ' sessions',
              node.services.length ? ' · Contacted on TCP ' + node.services.slice(0, 8).join(', ') : ''),
            taskGrid(name.label, aliases.label), taskLine(one));
        }) : taskHint('No session in this snapshot has this address.'),
        elsewhere.length ? el('details', {class: 'ws-section'},
          el('summary', {}, 'Names of devices that are not in these captures · ', elsewhere.length),
          transactionPages(elsewhere, label => el('div', {class: 'ws-detail', 'data-elsewhere': label.endpoint},
            el('strong', {}, label.name),
            taskLine(action('Remove name', () => save(labels.filter(item => item !== label))))))) : null));
    }
    form.append(taskHint('Give an address a name to use in searches and questions. ' +
      'Clear the name to remove it. The capture and its evidence do not change.'),
    taskGrid(address.label), taskLine(action('List devices', show)));
    // Saving a name adopts a new snapshot, which rebuilds this panel. Show the list again.
    if (listed !== null) show().catch(() => {});
  });
}

export function topologyPanel({request, current, openSession}) {
  const root = el('div', {id: 'ws-topology'});
  let instance = 0;
  function adopt(snapshot, inputs) {
    const active = ++instance;
    root.replaceChildren();
    if (!snapshot || !inputs.length) return;
    const protocol = el('select', {id: 'ws-graph-protocol'},
      ['', 'modbus', 'undecided', 'tcp', 'udp', 'sctp', 'icmp', 'icmpv6'].map(value =>
        el('option', {value}, value ? value.toUpperCase() : 'All protocols')));
    const start = el('input', {id: 'ws-graph-start', placeholder: '2024-01-31 08:00:00', autocomplete: 'off'});
    const end = el('input', {id: 'ws-graph-end', placeholder: '2024-01-31 09:00:00', autocomplete: 'off'});
    const chart = el('div'), detail = el('div'), progress = el('span', {role: 'status'});
    let epoch = 0, selection = 0, filters = {};
    function currentView(version) {
      current();
      if (instance !== active || version !== epoch) throw new StaleResponse();
    }
    function clear() {
      epoch++;
      chart.replaceChildren();
      detail.replaceChildren();
      progress.textContent = '';
    }
    for (const control of [start, end, protocol]) control.addEventListener('input', clear);

    function rowEvidence(item, link, guard) {
      const answer = el('small', {role: 'status'});
      async function verify() {
        guard();
        answer.textContent = 'Checking original records…';
        try {
          const result = await request('evidence', {snapshot, link, analysis_key: item.analysis_key,
            bundle_sha256: item.bundle_sha256, references: [item.value_reference],
            bases: ['source_records', 'reproduced_derivation']}, guard);
          guard();
          if (result.snapshot !== snapshot || result.link.session !== link.session ||
              result.link.input !== link.input || result.results.some(r =>
                r.reference !== item.value_reference)) throw Error('snapshot_mismatch');
          answer.textContent = result.results.map(r => r.basis + ' · ' + r.outcome + ' · ' + r.reason).join(' / ');
        } catch (error) {
          guard();
          answer.textContent = error.message;
        }
      }
      return el('div', {class: 'ws-result'},
        el('div', {}, el('strong', {}, item.operation, ' · Unit ', item.unit_id, ' · ', item.space,
          ' ', item.address ?? 'unknown', ' · ', item.value),
        el('small', {}, 'Value reference · ', item.value_reference), answer),
        button('Check value evidence', verify));
    }

    function drill(data, args, load, guard) {
      const offset = args.offset ?? 0;
      const continuation = next => { guard(); return load({...args, offset: next}); };
      const sessions = data.sessions.map(item => {
        const link = item.link;
        if (link.snapshot !== snapshot) throw Error('snapshot_mismatch');
        return el('div', {class: 'ws-result'},
          el('code', {}, link.session),
          el('div', {class: 'ws-actions'},
            args.edge && (item.analysis_key || item.parts) ? button('Transaction rows', () => {
              guard(); return load({edge: args.edge, link});
            }) : null,
            button('Inspect session', () => { guard(); return openSession(link); })));
      });
      const rows = data.rows.map(item => {
        if (item.session !== args.link?.session) throw Error('snapshot_mismatch');
        return rowEvidence(item, {...args.link, ...item.part && {part: item.part}}, guard);
      });
      return el('div', {class: 'topology-detail'},
        el('strong', {}, args.link ? 'Transactions · ' + args.link.session :
          args.list_unknown ? 'Sessions with unknown time' : 'Contributing sessions'),
        args.link && !rows.length ? el('p', {}, 'No projected register items.') : null,
        sessions, rows,
        el('div', {class: 'ws-actions'},
          args.link ? button('Back to sessions', () => { guard(); return load({edge: args.edge}); }) : null,
          offset ? button('Previous page', () => continuation(offset - data.page_size)) : null,
          data.next_offset == null ? null : button('Next page', () => continuation(data.next_offset))));
    }

    async function load(args = null) {
      currentView(epoch);
      if (!args) clear();
      const version = epoch, token = ++selection;
      const guard = () => {
        currentView(version);
        if (selection !== token) throw new StaleResponse();
      };
      const target = args ? detail : chart;
      target.replaceChildren();
      progress.textContent = 'Reading observations…';
      try {
        if (!args) {
          filters = protocol.value ? {protocol: protocol.value} : {};
          const {time_ns} = utcPeriod(start.value, end.value);
          if (time_ns) filters.time_ns = time_ns;
        }
        const data = await request('topology', {snapshot, ...TOPOLOGY_PAGE, ...filters, ...args}, guard);
        guard();
        if (data.snapshot !== snapshot) throw Error('snapshot_mismatch');
        if (!/^pcap-evidence\.topology-export\.v[12]$/.test(data.schema) ||
            data.nodes.length > TOPOLOGY_PAGE.max_nodes || data.edges.length > TOPOLOGY_PAGE.max_edges ||
            data.sessions.length + data.rows.length > TOPOLOGY_PAGE.page_size) throw Error('Invalid topology page');
        target.replaceChildren(...[damageNote(data), args ? drill(data, args, load, guard)
          : topologyView(data, load, () => currentView(version))].filter(Boolean));
        progress.textContent = '';
      } catch (error) {
        guard();
        progress.textContent = '';
        target.replaceChildren(el('p', {class: 'ws-error', role: 'alert'}, error.message));
      }
    }

    root.append(el('details', {class: 'ws-section'},
      el('summary', {}, 'Communication topology'),
      el('p', {}, 'Explore observed sessions. Protocol labels and opening SYN decisions come from decoded sessions.'),
      el('div', {class: 'ws-grid'}, el('label', {}, 'Protocol or transport', protocol),
        el('label', {}, 'From · UTC', start), el('label', {}, 'Until · UTC, not included', end)),
      el('div', {class: 'ws-actions'}, button('Show topology', () => load()), progress),
      chart, detail));
  }
  return {root, adopt};
}

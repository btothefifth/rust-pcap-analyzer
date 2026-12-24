import {S, requireBinding, beginInspection, StaleResponse} from './state.mjs';
import {jobApi} from './api.mjs';
import {el, button, safe} from './ui.mjs';
import {count, secondsText, timestamp} from './model.mjs';
import {frameDetails} from './bytes.mjs';
import {fileSize} from './library.mjs';
import {icon} from './icons.mjs';

export function endpoint(address, port) {
  if (!address) return '—';
  if (port == null) return address;
  return (address.includes(':') ? '[' + address + ']' : address) + ':' + port;
}

function frameSummary(row) {
  const m = row.messages[0];
  if (m) return [
    m.role, m.function == null ? null : 'Function ' + m.function,
    m.transaction == null ? null : 'ID ' + m.transaction,
    row.message_count > 1 ? '+' + (row.message_count - 1) + ' more' : null
  ].filter(Boolean).join('  ·  ') || 'Message #' + m.seq;
  if (row.original > row.size) return 'Truncated · ' + row.original + ' B on wire';
  if (row.network?.session) return 'Session ' + row.network.session;
  return row.network ? 'Unassigned' : 'Link type ' + row.link;
}

function activity(series, pick) {
  const bins = series.buckets;
  const wrap = el('section', {class: 'packet-activity', 'aria-label': 'Capture activity'});
  if (!bins.length) {
    wrap.append(el('small', {}, 'No timestamps available for these frames.'));
    return wrap;
  }
  const peak = Math.max(...bins.map(b => b.count));
  const base = BigInt(bins[0].start_ns);
  const width = bins.length > 1 ? BigInt(bins[1].start_ns) - base : 1n;
  const hint = el('span');
  const scale = width >= 1000000000n ? [1e9, 's'] : width >= 1000000n ? [1e6, 'ms'] :
    width >= 1000n ? [1e3, 'µs'] : [1, 'ns'];
  const duration = (Number(width) / scale[0]).toLocaleString(undefined, {maximumFractionDigits: 2});
  const caption = count(peak) + ' peak · ' + duration + ' ' + scale[1] + ' / bin';
  hint.textContent = caption;
  const bars = el('div', {class: 'activity-bars'});
  bins.forEach((bin, i) => {
    const start = BigInt(bin.start_ns);
    const text = '+' + secondsText(start - base) + ' s  ·  ' + count(bin.count) + ' packets';
    const bar = button(el('span'), () => pick(i, bin.start_ns, String(start + width - 1n)), {
      title: text, 'aria-label': 'Filter at ' + text, disabled: !bin.count, 'aria-pressed': 'false'
    });
    bar.firstElementChild.style.height = Math.max(3, 100 * bin.count / Math.max(peak, 1)) + '%';
    bar.addEventListener('mouseenter', () => { hint.textContent = text; });
    bar.addEventListener('mouseleave', () => { hint.textContent = caption; });
    bars.append(bar);
  });
  const scope = [series.has_more ? 'First ' + count(series.next) + ' frames' : 'All frames',
    series.unknown ? count(series.unknown) + ' untimed' : ''].filter(Boolean).join(' · ');
  wrap.append(el('div', {class: 'activity-label'}, icon('timeline', 17), 'Traffic',
    el('small', {}, scope), hint), bars);
  return wrap;
}

export async function packetExplorer(main, binding, drawView) {
  const root = el('section', {id: 'packet-explorer'});
  main.append(root);
  const state = S.status;
  const title = el('div', {class: 'capture-strip'}, icon('file'), el('h2', {}, state.source_name),
    el('span', {class: 'engine-tag'}, state.mode === 'container' ? 'Container only' : 'Rust engine'),
    el('span', {}, count(state.packets) + ' packets'), el('span', {}, fileSize(state.source_bytes)),
    el('span', {}, count(state.events) + ' events'));
  root.append(title);
  if (['queued', 'running', 'cancelling'].includes(state.state)) {
    root.append(el('div', {class: 'waiting', role: 'status'},
      el('progress', {'aria-label': 'Analyzing capture'}), el('h2', {}, 'Indexing packets…'),
      'Open Packets & events to browse the committed prefix.'));
    return;
  }
  if (state.state !== 'complete') {
    root.append(el('p', {class: 'empty'}, 'Analysis ' + state.state + '. ' +
      (state.error || 'Results are incomplete. Inspect committed observations in Packets & events.')));
    return;
  }
  const history = [];
  let range = {};
  let selectedBin = -1;
  let ticket = 0;
  let cursor = '0';
  let filter = S.savedFilters.packet ?? '';
  const input = el('input', {type: 'search', value: filter, 'aria-label': 'Display filter',
    placeholder: 'Filter packets…   Try tcp, ip:192.0.2.1, port:502 or frame:12', maxlength: '256'});
  const help = el('details', {class: 'filter-help'}, el('summary', {}, 'Syntax'),
    el('div', {}, el('b', {}, 'Display filters'),
      el('p', {}, 'Combine terms with spaces. Address and port match the same endpoint.'),
      ...['modbus', 'tcp port:502', 'session:1', 'frame:4', 'src:192.0.2.1', 'dst:192.0.2.2'].map(
        term => button(term, () => { input.value = term; help.open = false; input.focus(); }))));
  const clear = button(icon('close', 16), () => apply(''), {title: 'Clear filters', 'aria-label': 'Clear filters'});
  const slice = button(['Clear time', icon('close', 12)], () => apply(filter), {class: 'time-chip', hidden: true});
  const form = el('form', {class: 'display-filter', onSubmit: e => {
    e.preventDefault();
    safe(() => apply(input.value.trim(), selectedBin, range));
  }}, icon('filter', 17), input, slice, clear, help,
  el('button', {class: 'primary', type: 'submit'}, 'Apply', icon('arrow', 15)));
  const error = el('div', {class: 'filter-error', role: 'alert', hidden: true});
  const grid = el('div', {class: 'frame-grid'});
  const dock = el('div', {class: 'wire-dock'});
  const block = el('div', {class: 'frame-table'});
  const series = await jobApi(binding, 'timeline');
  const chart = activity(series, (i, start_ns, end_ns) =>
    i === selectedBin ? apply(filter) : apply(filter, i, {start_ns, end_ns}));
  const pos = el('span');
  const frameCount = el('strong');
  const previous = button(icon('back', 14), () => page(history.at(-1), 'back'), {'aria-label': 'Previous packet page'});
  const next = button(icon('chevron', 14), () => page(cursor, 'next'), {'aria-label': 'Next packet page'});
  const pager = el('div', {class: 'frame-pager'}, frameCount, pos, previous, next);
  block.append(grid, pager);
  root.append(chart, form, error, block, dock);

  function apply(term, bin = -1, bounds = {}) {
    return page('0', 'new', term, bin, bounds);
  }
  function related(frame) {
    requireBinding(binding);
    S.view = 'Packets & events';
    S.savedFilters[S.view] = {frame};
    S.after = '0';
    S.history = [];
    return drawView();
  }
  async function page(after, action, term = filter, bin = selectedBin, bounds = range) {
    requireBinding(binding);
    const request = ++ticket;
    let batch;
    try {
      batch = await jobApi(binding, 'frames', {after, filter: term, ...bounds});
    } catch (err) {
      if (request !== ticket || err instanceof StaleResponse) return;
      error.hidden = false;
      error.textContent = 'Filter could not be applied. ' + err.message;
      return;
    }
    if (request !== ticket) return;
    requireBinding(binding);
    error.hidden = true;
    if (action === 'back') history.pop();
    if (action === 'new') {
      history.length = 0;
      S.savedFilters.packet = filter = input.value = term;
      slice.hidden = bin < 0;
      range = bounds;
      selectedBin = bin;
      chart.querySelectorAll('button').forEach((b, i) => b.setAttribute('aria-pressed', String(i === bin)));
    }
    if (action === 'next') history.push(cursorBefore);
    cursorBefore = after;
    cursor = batch.next;
    previous.disabled = !history.length;
    next.disabled = !batch.has_more;
    frameCount.textContent = count(batch.rows.length) + ' shown';
    pos.textContent = 'Through frame ' + count(cursor) + ' of ' + count(state.packets);
    grid.replaceChildren();
    dock.replaceChildren();
    beginInspection();
    if (!batch.rows.length) {
      grid.append(el('p', {class: 'empty'}, batch.has_more ?
        'No matches in this block. Continue to the next page to search later frames.' :
        'No matching packets on this page.', button('Clear filters', () => apply(''))));
      return;
    }
    const rows = el('tbody');
    const headers = ['No.', 'Time (s)', 'Source', 'Destination', 'Protocol', 'Length', 'Info'];
    const table = el('table', {'aria-label': 'Capture packets'},
      el('thead', {}, el('tr', {}, headers.map(name => el('th', {}, name)))), rows);
    grid.append(table);
    grid.scrollTop = 0;
    let current;
    function select(line, row) {
      requireBinding(binding);
      if (current) {
        current.setAttribute('aria-selected', 'false');
        current.tabIndex = -1;
      }
      current = line;
      line.setAttribute('aria-selected', 'true');
      line.tabIndex = 0;
      return frameDetails(dock, row, binding, session => apply('session:' + session), related);
    }
    for (const row of batch.rows) {
      const net = row.network;
      const protocol = row.messages[0]?.protocol ?? net?.transport ?? net?.protocol ?? 'Frame';
      const label = el('b', {class: 'proto', 'data-protocol': protocol}, protocol);
      const time = row.ns == null ? '—' : secondsText(BigInt(row.ns) - BigInt(batch.first_ns));
      const line = el('tr', {tabindex: -1, 'data-frame': row.frame, 'aria-selected': 'false',
        onClick: () => safe(() => select(line, row)),
        onKeydown: e => {
          const index = line.sectionRowIndex;
          const i = {ArrowUp: index - 1, ArrowDown: index + 1, Home: 0,
            End: batch.rows.length - 1, Enter: index}[e.key];
          if (!Number.isInteger(i) || !batch.rows[i]) return;
          e.preventDefault();
          rows.children[i].focus();
          safe(() => select(rows.children[i], batch.rows[i]));
        }},
      el('td', {}, row.frame), el('td', {title: timestamp(row.ns)}, time),
      el('td', {}, endpoint(net?.source_ip, net?.source_port)),
      el('td', {}, endpoint(net?.destination_ip, net?.destination_port)),
      el('td', {}, label), el('td', {}, row.size), el('td', {}, frameSummary(row)));
      for (const cell of line.children) if (!cell.title) cell.title = cell.textContent;
      rows.append(line);
    }
    await select(rows.firstElementChild, batch.rows[0]);
  }
  let cursorBefore = '0';
  await page('0', 'new');
}

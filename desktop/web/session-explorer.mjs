import {button, el} from './ui.mjs';
import {timestamp, utcPeriod} from './model.mjs';

export function sessionFilters() {
  const controls = el('div', {class: 'ws-grid explorer-filters'});
  const field = (key, title, placeholder, choices) => {
    const id = 'ws-' + key;
    const input = choices
      ? el('select', {id}, choices.map(([value, name]) => el('option', {value}, name)))
      : el('input', {id, placeholder, autocomplete: 'off', inputmode: ['port', 'minimum'].includes(key) ? 'numeric' : 'text'});
    controls.append(el('label', {}, title, input));
    return input;
  };
  const address = field('address', 'Endpoint IP', 'Either direction');
  const port = field('port', 'Port', 'Any');
  const transport = field('protocol', 'Transport', null, [
    ['', 'All'], ...['tcp', 'udp', 'sctp', 'icmp', 'icmpv6'].map(t => [t, t.toUpperCase()])
  ]);
  const minimum = field('minimum', 'Min. frames', '0');
  const from = field('from', 'Active from · UTC', '2024-01-31 08:00:00');
  const until = field('until', 'Active until · UTC, not included', '2024-01-31 09:00:00');
  const order = field('order', 'Order by', null, [
    ['first_ns', 'Newest start'], ['last_ns', 'Latest activity'], ['frame_count', 'Most frames'],
    ['payload_bytes', 'Most payload']
  ]);
  const group = field('group', 'Group by', null, [
    ['', 'No grouping'], ['transport', 'Transport'], ['responder_port', 'Responder port'],
    ['initiator_ip', 'Initiator IP'], ['responder_ip', 'Responder IP'], ['tcp_closed', 'TCP close']
  ]);
  function toggleSort() { order.disabled = Boolean(group.value); }
  group.addEventListener('change', toggleSort);
  function reset() {
    for (const input of [address, port, minimum, from, until, transport, group]) input.value = '';
    order.value = 'first_ns';
    toggleSort();
  }
  function read() {
    const ip = address.value.trim(), service = port.value.trim(), frames = minimum.value.trim();
    if (service && (!/^\d+$/.test(service) || Number(service) > 65535)) {
      throw Error('Enter a port from 0 through 65535.');
    }
    if (frames && (!/^\d{1,20}$/.test(frames) || BigInt(frames) >= 2n ** 64n)) {
      throw Error('Enter a whole frame count from 0 through 18446744073709551615.');
    }
    const where = {};
    if (ip || service) where.or = ['initiator', 'responder'].map(side => ({
      ...(ip && {[side + '_ip']: ip}), ...(service && {[side + '_port']: Number(service)})
    }));
    if (transport.value) where.transport = transport.value;
    if (frames) where.frame_count_ge = BigInt(frames).toString();
    const {time_ns} = utcPeriod(from.value, until.value);
    const query = {where, limit: 25, ...time_ns && {time_ns}};
    if (group.value) query.group_by = group.value;
    else query.sort = {field: order.value, direction: 'desc'};
    return query;
  }
  return {controls, read, reset};
}

function endpointLabel(ip, port) {
  if (port == null) return ip;
  return (ip.includes(':') ? '[' + ip + ']' : ip) + ':' + port;
}

export function sessionWhen(ns) {
  if (ns == null) return 'Time unknown';
  const n = BigInt(ns);
  const date = new Date(Number((n < 0n ? n - 999999n : n) / 1000000n));
  return Number.isNaN(date.getTime()) ? timestamp(ns) : date.toISOString().replace('T', ' ').replace('Z', ' UTC');
}

function groupName(key, value) {
  if (key === 'tcp_closed') return value === null ? 'No TCP state' : value ? 'Close observed' : 'No close observed';
  return key === 'transport' ? value.toUpperCase() : String(value);
}

export function explorerRows(data, open, drill, period) {
  const {coverage, rows, group_by: group} = data;
  const noun = group ? 'group' : 'session';
  const summary = el('div', {class: 'explorer-coverage', role: 'status'},
    el('strong', {}, rows.length, ' ', noun, rows.length === 1 ? ' on page' : 's on page'),
    el('span', {}, coverage.sessions, period ? ' in this period' : ' in snapshot'),
    el('span', {}, coverage.untimed, ' without start time'));
  if (coverage.gaps.length) {
    summary.append(el('details', {class: 'explorer-gap'},
      el('summary', {}, coverage.gaps.length, coverage.gaps.length === 1 ? ' recording gap' : ' recording gaps', ' · results may be incomplete'),
      coverage.gaps.map(gap => el('small', {}, 'Member ', gap.member, ' · input ', gap.input))));
  }
  const list = el('div', {class: 'explorer-list'});
  if (group) {
    for (const row of rows) {
      const name = groupName(group, row.value);
      const item = button('', () => drill(row.value, name), {class: 'explorer-group'});
      list.append(item);
      item.append(el('code', {}, name),
        el('meter', {max: coverage.sessions, value: row.sessions, 'aria-label': 'Share of these sessions'}),
        el('b', {}, row.sessions, row.sessions === 1 ? ' session' : ' sessions'), el('span', {'aria-hidden': 'true'}, '→'));
    }
  } else {
    for (const row of rows) {
      const start = endpointLabel(row.initiator_ip, row.initiator_port);
      const end = endpointLabel(row.responder_ip, row.responder_port);
      const time = timestamp(row.first_ns) + ' – ' + timestamp(row.last_ns);
      list.append(el('div', {class: 'explorer-session'},
        el('b', {class: 'explorer-transport'}, row.transport.toUpperCase()),
        el('div', {class: 'explorer-path'},
          el('code', {}, start, el('span', {}, ' → '), end),
          el('small', {title: time}, sessionWhen(row.first_ns), ' · ',
            el('span', {title: row.input}, 'Input ', row.input.slice(0, 8)), ' · ',
            el('span', {title: row.session}, 'Session ', row.session.slice(0, 8)))),
        el('div', {class: 'explorer-counts'}, el('strong', {}, row.frame_count, row.frame_count === '1' ? ' frame' : ' frames'),
          el('small', {}, row.payload_bytes, ' B payload')),
        button('Open session', () => open(row), {'data-session': row.session, title: start + ' → ' + end})));
    }
  }
  return [summary, list];
}

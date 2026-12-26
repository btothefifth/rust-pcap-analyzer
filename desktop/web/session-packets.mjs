// The packets of one session, a page at a time. It can have more of them than a browser could show.
import {bytes, count, utcPeriod, utcText} from './model.mjs';
import {endpoint} from './packets.mjs';
import {button, el, panel} from './ui.mjs';

// The most in one answer.
const PACKET_PAGE = 100;
const TCP_FLAGS = ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG', 'ECE', 'CWR'];

/** The bytes of a packet, in one text. A large packet would otherwise need very many elements. */
function byteDump(hex) {
  const values = bytes(hex);
  const lines = [];
  for (let i = 0; i < values.length; i += 16) {
    const some = values.slice(i, i + 16);
    lines.push(i.toString(16).padStart(8, '0') + '  ' +
      some.map(value => value.toString(16).padStart(2, '0')).join(' ').padEnd(49) +
      some.map(value => value > 31 && value < 127 ? String.fromCharCode(value) : '.').join(''));
  }
  return el('pre', {class: 'hex', tabindex: 0, 'aria-label': 'Packet bytes'}, lines.join('\n') || 'No bytes were captured.');
}

const IP_NAMES = {1: 'ICMP', 58: 'ICMPv6'};

const packetEnds = row => row.source
  ? `${endpoint(row.source.address, row.source.port)} → ${endpoint(row.destination.address, row.destination.port)}`
  : 'Not an IP packet that can be read';

function packetWords(row) {
  const flags = row.tcp ? TCP_FLAGS.filter((_, bit) => row.tcp.flags & 1 << bit).join(', ') || 'no flags' : null;
  return [
    row.fragment ? 'part of a larger IP packet' : row.transport?.toUpperCase() ??
      (row.ip_protocol === null ? null : IP_NAMES[row.ip_protocol] ?? `IP protocol ${row.ip_protocol}`), flags,
    row.payload_bytes === null ? null : `${count(row.payload_bytes)} bytes of data`,
    row.tcp ? `sequence ${row.tcp.sequence}` : null,
    row.original_bytes > row.captured_bytes ? `captured ${count(row.captured_bytes)} of ${count(row.original_bytes)} bytes` : null
  ].filter(Boolean).join(' · ');
}

/**
 * Show one page. `go` shows another one, from a place or a time. `load` gets one packet with its bytes, and
 * `back` are the buttons that lead to other views of the session.
 */
export function packetPage(data, {go, load, back}) {
  const time = el('input', {id: 'ws-packets-time', placeholder: '2024-01-31 08:00:00', autocomplete: 'off'});
  const shown = data.packets.length;
  const rows = data.packets.map(row => {
    const below = el('div');
    let loading = false;
    const open = button('Show bytes', async () => {
      if (below.children.length) {
        below.replaceChildren();
        open.textContent = 'Show bytes';
        return;
      }
      // A second click while the bytes are on their way.
      if (loading) return;
      loading = true;
      let whole;
      try {
        whole = await load(row.packet);
      } finally {
        loading = false;
      }
      if (!whole || whole.record_sha256 !== row.record_sha256) throw Error('identity_mismatch');
      const missing = whole.captured_bytes - whole.data_hex.length / 2;
      below.replaceChildren(byteDump(whole.data_hex),
        ...missing ? [el('small', {}, `${count(missing)} more bytes are not shown.`)] : []);
      open.textContent = 'Hide bytes';
    });
    return el('div', {}, el('div', {class: 'ws-result'},
      el('div', {}, el('strong', {}, utcText(row.timestamp_ns)), el('small', {}, packetEnds(row)),
        el('small', {}, packetWords(row)),
        el('small', {}, `Packet ${row.packet + 1} · ${row.member ? `Member ${row.member} · ` : ''}Frame ${row.frame}`)),
      open), below);
  });
  return [
    panel('Packets of the session', `${count(data.total)} packets`),
    el('div', {class: 'ws-actions'}, el('label', {}, 'Begin at · UTC', time),
      button('Show packets', () => {
        const {start} = utcPeriod(time.value);
        return go(start ? {from_ns: start} : {});
      }),
      data.offset ? button('Earlier packets', () => go({offset: Math.max(0, data.offset - PACKET_PAGE)})) : null,
      data.next_offset === null ? null : button('Later packets', () => go({offset: data.next_offset})),
      ...back),
    el('p', {class: 'tx-note'}, shown ? `${data.offset + 1} to ${data.offset + shown} of ${data.total}`
      : 'The session has no packet at that time or later.'),
    ...rows
  ];
}

import {$, el, button, panel, facts, jsonPreview} from './ui.mjs';
import {S, jobBinding, beginInspection, requireBinding} from './state.mjs';
import {jobApi} from './api.mjs';

export async function nativePreview(main, binding, redrawPreview) {
  const status = S.status;
  const info = status.preview;
  if (!info) {
    main.append(panel('Native packet index', status.state), el('p', {class: 'empty'},
      status.error ?? 'Reading packet ranges and assigning sessions…'));
    return;
  }
  const snapshot = info.snapshot;
  const load = (key, action) => jobApi(key, 'quick', {snapshot, ...action});
  const navigate = async (after, back = false) => {
    requireBinding(binding);
    if (back) S.history.pop();
    else S.history.push(S.after);
    S.after = after;
    await redrawPreview();
  };
  const summary = panel('Native packet index', info.packets + ' PACKETS · ' + info.sessions + ' SESSIONS');
  const choose = (list = false, session = null, unassigned = false) => {
    requireBinding(binding);
    S.nativeList = list;
    S.nativeSession = session;
    S.unassigned = unassigned;
    S.after = '0';
    S.history = [];
    return redrawPreview();
  };
  const controls = el('div', {class: 'pager'},
    button(S.nativeList ? 'All packets' : 'Sessions', () => choose(!S.nativeList)),
    button(S.unassigned || S.nativeSession ? 'All packets' : 'Unassigned (' + info.unassigned + ')',
      () => choose(false, null, !S.unassigned && !S.nativeSession)));
  if (Number(status.events)) {
    controls.append(button('Decoded packets', () => {
      S.decoded = true;
      return choose();
    }));
  }
  if (status.layout === 'progressive' && status.state === 'running') {
    controls.append(button(status.paused ? 'Resume decoding' : 'Pause decoding', async () => {
      await jobApi(binding, 'pause', {paused: !status.paused}, true);
    }));
  }
  main.append(summary, controls);
  const data = await load(binding, {
    after: S.after, view: S.nativeList ? 'sessions' : 'packets',
    unassigned: S.unassigned ? '1' : '0', ...(S.nativeSession ? {session: S.nativeSession} : {})
  });
  const body = el('tbody');
  const heading = [...(S.nativeList ? ['First frame', 'Packets'] : ['Frame', 'Bytes']), 'Transport', 'Initiator', 'Responder', 'Native session'];
  const table = el('table', {class: 'data-table'},
    el('thead', {}, el('tr', {}, heading.map(name => el('th', {}, name)))), body);
  const previewEndpoint = item => item ? item.address + (item.port == null ? '' : ' · ' + item.port) : '—';
  async function showNativePacket(frame, start = 0) {
    requireBinding(binding);
    beginInspection();
    const key = jobBinding(S.inspection, binding.render);
    const [row] = (await load(key, {frame, start: String(start)})).rows;
    const side = $('#inspector');
    side.replaceChildren(panel('Frame ' + frame, 'ORIGINAL RECORD VERIFIED'),
      facts({'Source offset': row.source_start, 'Captured bytes': row.bytes, 'Session': row.session}),
      el('pre', {class: 'json'}, (row.hex.match(/.{1,32}/g) ?? []).join('\n')),
      button('Earlier bytes', () => showNativePacket(frame, start - 256), {disabled: !start}),
      button('Later bytes', () => showNativePacket(frame, start + 256), {disabled: start + 256 >= row.bytes}));
    if (!row.session) return;
    const result = el('section');
    const decode = button('Decode this session', async () => {
      decode.disabled = true;
      try {
        const value = await jobApi(key, 'decode', {snapshot, session: row.session}, true);
        result.replaceChildren(panel('Session replay', value.packets + ' PACKETS · ' +
          (value.cache_hit ? 'CACHED' : 'DECODED')), jsonPreview(value));
      } finally {
        decode.disabled = false;
      }
    });
    side.append(button('Follow native session', () => choose(false, row.session)), decode, result, panel('Session index', 'PROTOCOL HINTS ONLY'), jsonPreview(row.native));
  }
  for (const row of data.rows) {
    if (S.nativeList) {
      body.append(el('tr', {}, el('td', {}, button(row.first_frame, () => choose(false, row.identity))),
        ...[row.frames.count, row.transport, previewEndpoint(row.initiator),
          previewEndpoint(row.responder), row.identity.slice(0, 12)].map(text => el('td', {}, text))));
      continue;
    }
    body.append(el('tr', {'data-native-frame': row.frame},
      el('td', {}, button(row.frame, () => showNativePacket(row.frame))),
      ...[row.bytes, row.transport ?? '—', previewEndpoint(row.initiator), previewEndpoint(row.responder),
        row.session?.slice(0, 12) ?? 'Unassigned'].map(text => el('td', {}, text))));
  }
  main.append(el('div', {class: 'grid-scroll'}, table),
    el('div', {class: 'pager'}, el('span', {}, 'Protocol hints are unverified until replay.'),
      el('div', {}, button('Previous', () => navigate(S.history.at(-1), true), {disabled: !S.history.length}),
        button('Next', () => navigate(data.next), {disabled: !data.has_more}))));
}

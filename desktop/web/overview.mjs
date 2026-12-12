// Overview: which capture this is, how far the analysis got, and what states the evidence is in.
import {count, timestamp} from './model.mjs';
import {S, requireBinding} from './state.mjs';
import {jobApi} from './api.mjs';
import {badge, button, el, facts, panel} from './ui.mjs';
import {applyFieldFilter, applyProtocolFilter} from './events.mjs';

function protocolLink(row, binding) {
  // The native TCP and UDP events carry data.transport without a protocol tag.
  const name = row.protocol;
  if (row.network && ['tcp', 'udp'].includes(name)) {
    return button(name, () => applyFieldFilter(binding, '', 'transport', name),
      {title: `Show events with transport ${name}`});
  }
  // Detector selections alone have no protocol tag for the filter to match.
  if (!row.messages && !row.network) return name;
  return button(name, () => applyProtocolFilter(binding, name),
    {title: `Show events tagged ${name}`});
}

function protocolStatistics(stats, binding) {
  const section = el('section', {}, panel('Protocol statistics', 'INDEXED EVENTS'));
  const content = el('div', {class: 'panel-body'});
  section.append(content);
  if (stats.partial) {
    content.append(el('p', {class: 'warning'},
      `Partial statistics. The scan stopped after ${count(stats.scanned)} events at a work limit.`));
  }
  if (!stats.rows.length) {
    content.append(el('small', {}, 'No named protocols in the events scanned.'));
    return section;
  }
  const columns = [
    'Protocol', 'Frames', 'Captured bytes', 'Messages', 'Selections', 'Network events',
    'First frame', 'Last frame'
  ];
  const body = el('tbody');
  const table = el('table', {class: 'compare-table', 'aria-label': 'Protocol statistics'},
    el('thead', {}, el('tr', {}, columns.map(name => el('th', {scope: 'col'}, name)))), body);
  for (const row of stats.rows) {
    body.append(el('tr', {}, el('td', {}, protocolLink(row, binding)),
      ...[row.frames, row.captured_bytes, row.messages, row.detections, row.network,
        row.first_frame, row.last_frame].map(n => el('td', {}, n == null ? '—' : count(n)))));
  }
  content.append(
    el('div', {class: 'protocol-stats', tabindex: 0}, table),
    el('small', {}, 'Each protocol counts a linked frame and its captured bytes once. ' +
      'Rows can share frames. Selections include ambiguous matches and port hints. ' +
      'Choose a protocol to see matching events.')
  );
  return section;
}

export async function overview(main, binding) {
  main.append(panel('Capture identity & coverage', 'SOURCE BINDING ≠ AUTHENTICITY'));
  let summary;
  try {
    summary = await jobApi(binding, 'overview');
  } catch (error) {
    requireBinding(binding);
    if (['queued', 'running'].includes(S.status.state)) {
      main.append(
        el(
          'p',
          {class: 'empty'},
          'The isolated worker is opening the capture. Indexed results will appear as they are ' +
            'committed.'
        )
      );
      return;
    }
    throw error;
  }
  main.append(
    el(
      'div',
      {class: 'panel-body'},
      facts({
        'Capture': S.status.source_name,
        'Source SHA-256': S.status.source_sha256 ?? 'Pending successful EOF',
        'First exact timestamp': timestamp(summary.first_ns),
        'Last exact timestamp': timestamp(summary.last_ns),
        'Analysis scope':
          S.status.mode === 'rust'
            ? 'Bounded windows; no unlimited TCP history claim'
            : 'Container framing, bytes and clocks only',
        'Replay verification': 'Not performed by this GUI session'
      })
    )
  );

  if (S.status.mode === 'rust' && summary.protocol_statistics) {
    main.append(protocolStatistics(summary.protocol_statistics, binding));
  }

  main.append(
    overviewTotals(summary),
    el(
      'div',
      {class: 'warning panel-body'},
      'A source hash identifies bytes. It does not prove who captured them, that a parser is ' +
        'correct, or that an attack occurred. Coverage cuts and competing interpretations ' +
        'remain part of the evidence.'
    )
  );
}

function overviewTotals(summary) {
  if (summary.totals_available === false) {
    return el('p', {class: 'warning panel-body'},
      'Full evidence state and protocol counts exceeded the query budget.');
  }
  const grid = el('div', {class: 'mini-grid panel-body'});
  for (const [title, values] of [
    ['Evidence states', summary.states],
    ['Protocol observations', summary.protocols]
  ]) {
    const section = el('section', {}, el('h3', {}, title));
    for (const [k, v] of Object.entries(values)) {
      section.append(el('div', {class: 'metric-row'}, badge(k), count(v)));
    }
    if (!Object.keys(values).length) {
      section.append(el('small', {}, 'No decoded protocol observations in this mode/run.'));
    }
    grid.append(section);
  }
  return grid;
}

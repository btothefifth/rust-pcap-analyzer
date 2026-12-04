// Overview: which capture this is, how far the analysis got, and what states the evidence is in.
import {count, timestamp} from './model.mjs';
import {S, requireBinding} from './state.mjs';
import {jobApi} from './api.mjs';
import {badge, el, facts, panel} from './ui.mjs';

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
  main.append(
    grid,
    el(
      'div',
      {class: 'warning panel-body'},
      'A source hash identifies bytes. It does not prove who captured them, that a parser is ' +
        'correct, or that an attack occurred. Coverage cuts and competing interpretations ' +
        'remain part of the evidence.'
    )
  );
}

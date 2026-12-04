// The event table behind every view that lists indexed observations: packets and events, flows,
// protocols, transactions and issues. Pages are fetched by keyset cursor and only the rows in
// the viewport are drawn.
import {STATES, packetRefs, virtualRange} from './model.mjs';
import {S} from './state.mjs';
import {jobApi} from './api.mjs';
import {badge, button, el, panel, safe} from './ui.mjs';
import {inspect} from './inspector.mjs';
import {render} from './views.mjs';

// Views that open with an event kind already filled in.
const KIND_BY_VIEW = {
  'Flows & sessions': 'flow.start',
  'Protocols': 'protocol.detection',
  'Transactions': 'transaction.candidate'
};

function currentFilters() {
  return {...S.filters, after: S.after, limit: 200};
}

export async function eventTable(main, binding) {
  S.filters = {kind: KIND_BY_VIEW[S.view] ?? '', ...S.savedFilters[S.view]};
  const filters = el('div', {class: 'filterbar'});
  const kind = el('input', {
    value: S.filters.kind,
    placeholder: 'event kind',
    'aria-label': 'Event kind'
  });
  const protocol = el('input', {
    value: S.filters.protocol ?? '',
    placeholder: 'protocol',
    'aria-label': 'Protocol'
  });
  const frame = el('input', {
    value: S.filters.frame ?? '',
    placeholder: 'frame',
    'aria-label': 'Frame'
  });
  const state = el(
    'select',
    {'aria-label': 'Evidence state'},
    el('option', {value: ''}, 'Every state'),
    ...STATES.map(s => el('option', {value: s}, s))
  );
  state.value = S.filters.status ?? (S.view === 'Issues' ? 'incomplete' : '');
  filters.append(
    kind,
    protocol,
    frame,
    state,
    button('Apply', async () => {
      S.savedFilters[S.view] = {
        kind: kind.value,
        protocol: protocol.value,
        frame: frame.value,
        status: state.value
      };
      S.after = '0';
      S.history = [];
      await render();
    })
  );
  main.append(panel(S.view, 'KEYSET PAGINATION • VIRTUALIZED ROWS'), filters);

  S.filters.status = state.value;
  const data = await jobApi(binding, 'query', currentFilters());
  S.rows = data.rows;

  const scroll = el('div', {
    class: 'grid-scroll',
    tabindex: '0',
    'aria-label': 'Evidence observations'
  });
  const table = el(
    'table',
    {class: 'data-table'},
    el(
      'thead',
      {},
      el(
        'tr',
        {},
        ...['ID', 'Observation', 'Evidence state', 'Protocol', 'Source / scope'].map(t =>
          el('th', {}, t)
        )
      )
    )
  );
  const body = el('tbody');
  table.append(body);
  scroll.append(table);
  main.append(scroll);

  // Draw the rows in the viewport, with one spacer row above and one below for the rest.
  function draw() {
    if (binding.job !== S.job || binding.generation !== S.generation) return;
    const v = virtualRange(
      Math.max(0, scroll.scrollTop - 36),
      scroll.clientHeight || 430,
      data.rows.length
    );
    body.replaceChildren();
    const spacer = h => {
      if (h > 0) {
        const td = el('td', {colspan: 5});
        td.style.height = h + 'px';
        td.style.padding = '0';
        body.append(el('tr', {}, td));
      }
    };
    spacer(v.top);
    for (const e of data.rows.slice(v.start, v.end)) {
      const refs = packetRefs(e);
      const src = refs.length
        ? 'frame ' + refs.map(r => r.frame).slice(0, 4).join(', ')
        : e.session
          ? 'session ' + e.session
          : 'capture scope';
      const tr = el(
        'tr',
        {
          'data-seq': e.sequence,
          tabindex: 0,
          class: S.selected === e.sequence ? 'selected' : '',
          onClick: () => safe(() => inspect(e.sequence, binding)),
          onKeydown: event => {
            if (event.key === 'Enter' || event.key === ' ') {
              event.preventDefault();
              safe(() => inspect(e.sequence, binding));
            }
          }
        },
        el('td', {}, e.sequence),
        el('td', {title: e.kind}, e.kind),
        el('td', {}, badge(e.status)),
        el('td', {}, e.protocol ?? '—'),
        el('td', {title: src}, src)
      );
      body.append(tr);
    }
    spacer(v.bottom);
  }
  scroll.addEventListener('scroll', draw, {passive: true});
  requestAnimationFrame(draw);

  const previous = button(
    '← Previous',
    async () => {
      S.after = S.history.pop() ?? '0';
      await render();
    },
    {disabled: !S.history.length}
  );
  const next = button(
    'Next →',
    async () => {
      S.history.push(S.after);
      S.after = data.next;
      await render();
    },
    {disabled: !data.has_more}
  );
  main.append(
    el(
      'div',
      {class: 'pager'},
      el('span', {}, `${data.rows.length} rows in this page · IDs kept as exact integers`),
      el('div', {}, previous, next)
    )
  );
  if (!data.rows.length) {
    main.append(
      el(
        'p',
        {class: 'empty'},
        S.status.mode === 'container'
          ? 'This inspection mode has no stream, protocol, transaction or issue analysis. Use ' +
              'the Rust engine for those views.'
          : 'No indexed observations match this filter. Try another state or event kind.'
      )
    );
  }
}

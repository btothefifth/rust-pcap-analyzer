// The event table behind every view that lists indexed observations: packets and events, flows,
// protocols, transactions and issues. Pages are fetched by keyset cursor and only the rows in
// the viewport are drawn.
import {count, packetRefs, virtualRange} from './model.mjs';
import {S, requireBinding} from './state.mjs';
import {displayControls} from './display.mjs';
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

function showFilteredEvents(binding, filters, view = 'Packets & events') {
  requireBinding(binding);
  S.view = view;
  S.savedFilters[view] = filters;
  S.after = '0';
  S.history = [];
  return render();
}

export function applyProtocolFilter(binding, protocol) {
  return showFilteredEvents(binding, {protocol});
}

export function applyFieldFilter(binding, protocol, field, value) {
  return showFilteredEvents(binding, {protocol: protocol ?? '', field, op: 'eq', value});
}

async function queryEvents(binding, after) {
  // Sequences are contiguous. An exhausted query also ruled out rows skipped by SQL
  // through the prefix published before it began. A later poll could outrun this read.
  const committed = S.status.events;
  const page = await jobApi(binding, 'query', {...S.filters, after, limit: 200});
  const cursor = page.next ?? after;
  const through = S.status.layout === 'progressive' && !page.has_more &&
    BigInt(committed) > BigInt(cursor) ? committed : cursor;
  return {...page, through};
}

export async function eventTable(main, binding, loaded) {
  S.filters = {
    kind: KIND_BY_VIEW[S.view] ?? '',
    status: S.view === 'Issues' ? 'incomplete' : '',
    ...S.savedFilters[S.view]
  };
  const apply = filters => showFilteredEvents(binding, filters, S.view);
  const controls = displayControls(S.filters, apply, () => apply({kind: '', status: ''}));
  main.append(panel(S.view, 'KEYSET PAGINATION · DISPLAY FILTERS'), controls);
  const data = loaded ?? await queryEvents(binding, S.after);
  requireBinding(binding);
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
      Math.max(0, (scroll.scrollTop ?? 0) - 36),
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
      S.after = data.through;
      await render();
    },
    {disabled: !data.has_more}
  );
  main.append(
    el(
      'div',
      {class: 'pager'},
      el('span', {}, data.scanned === undefined
        ? `${data.rows.length} rows in this page · IDs kept as exact integers`
        : `${data.rows.length} matches in ${data.scanned} events scanned · this page`),
      el('div', {}, previous, next)
    )
  );
  const following = S.status.layout === 'progressive' && ['queued', 'running'].includes(S.status.state);
  let advance;
  if ((data.has_more || following) && data.scanned !== undefined) {
    let searching = false;
    advance = button('Find next match', async () => {
      if (searching) {
        searching = false;
        advance.disabled = true;
        return;
      }
      searching = true;
      advance.textContent = 'Stop search';
      const end = performance.now() + 4000;
      let after = data.through;
      let scanned = 0;
      let received;
      try {
        for (let pages = 0; pages < 20 && performance.now() < end; pages++) {
          const page = await queryEvents(binding, after);
          if (!searching) break;
          received = {after, page};
          if (page.rows.length || !page.has_more) break;
          after = page.through;
          scanned += page.scanned;
          advance.textContent = 'Stop search · ' + scanned + ' scanned';
        }
        requireBinding(binding);
        if (!searching || !received) return;
        S.history.push(S.after);
        S.after = received.after;
        main.replaceChildren();
        await eventTable(main, binding, received.page);
      } finally {
        advance.disabled = false;
        searching = false;
        advance.textContent = 'Find next match';
      }
    });
    if (!following) controls.append(advance);
  }
  if (following) {
    const progress = el('small', {role: 'status'});
    controls.append(el('div', {class: 'event-coverage'}, progress, advance));
    let available = data.has_more;
    if (advance) advance.disabled = !available;
    S.updateEventCoverage = () => {
      const newer = BigInt(S.status.events) > BigInt(data.through);
      if (!available && newer) {
        available = true;
        next.disabled = false;
        if (advance) advance.disabled = false;
      }
      const committed = newer ? S.status.events : data.through;
      const message = `Searched through event ${count(data.through)} · ` +
        `at least ${count(committed)} committed · decoding pending` +
        (available ? ' · more events available. Choose Next to continue.' : '');
      if (progress.textContent !== message) progress.textContent = message;
    };
    S.updateEventCoverage();
  }
  if (!data.rows.length) {
    main.append(
      el(
        'p',
        {class: 'empty'},
        data.has_more
          ? 'No matches on this page. Choose Next to check later events.'
          : following
          ? 'No matches on this page. Decoding is still in progress.'
          : S.status.mode === 'container'
          ? 'This inspection mode has no stream, protocol, transaction or issue analysis. Use ' +
              'the Rust engine for those views.'
          : 'No matches on this page. Try another state or event kind.'
      )
    );
  }
}

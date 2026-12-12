// The navigation rail, and the dispatch from the selected view to the module that draws it.
import {S, beginInspection, jobBinding, requireBinding} from './state.mjs';
import {$, button, el, panel} from './ui.mjs';
import {poll} from './jobs.mjs';
import {overview} from './overview.mjs';
import {eventTable} from './events.mjs';
import {timeline} from './timeline.mjs';
import {research} from './research.mjs';
import {catalog} from './catalog.mjs';
import {transactions} from './transactions.mjs';
import {investigator} from './investigator.mjs';

// Views in rail order, each with its icon. A view that `render` does not name is an event
// table; see events.mjs.
const VIEWS = [
  ['Investigator', '⌕'],
  ['Overview', '◈'],
  ['Packets & events', '▤'],
  ['Flows & sessions', '⇄'],
  ['Protocols', '◇'],
  ['Transactions', '⇌'],
  ['Timeline', '▥'],
  ['Issues', '⚑'],
  ['Research', '⌕'],
  ['Case catalog', '▧']
];
const navButtons = new Map(); // view name → its button in the rail

export function buildNav() {
  for (const [name, icon] of VIEWS) {
    const open = async () => {
      S.view = name;
      S.after = '0';
      S.history = [];
      await render();
    };
    const b = button([el('span', {}, icon), name], open, {'data-view': name});
    navButtons.set(name, b);
    $('#nav').append(b);
  }
}

// Take a view the server cannot serve out of the rail.
export function hideView(name) {
  navButtons.get(name)?.remove();
  navButtons.delete(name);
  if (S.view === name) S.view = 'Overview';
}

// Draw the selected view. Each call supersedes the one before it: a reply that was requested
// for an earlier render is dropped.
export async function render() {
  S.renderRequest++;
  const binding = jobBinding(null, S.renderRequest);
  document
    .querySelectorAll('#nav button')
    .forEach(b => b.classList.toggle('active', b.dataset.view === S.view));
  $('#title').textContent = S.view;
  const main = $('#main');
  main.replaceChildren();
  if ($('#transaction-inspection') || $('#investigator-inspector')) {
    beginInspection();
    $('#inspector').replaceChildren();
  }
  if (S.view === 'Investigator') {
    await investigator(main, binding);
    return;
  }
  if (S.view === 'Case catalog') {
    await catalog(main, binding);
    return;
  }
  if (!S.job) {
    main.append(
      panel('Begin an investigation', 'OFFLINE • LOCAL'),
      el(
        'p',
        {class: 'empty'},
        'Open a capture to explore indexed observations, inspect exact source bytes, or ' +
          'compare independently attributed parser interpretations. Build the Rust product ' +
          'for protocol analysis; container-only inspection is available without it.'
      ),
      el(
        'div',
        {class: 'provenance-path'},
        el('b', {}, 'Immutable capture'),
        '→',
        'Packets',
        '→',
        'Reconstruction',
        '→',
        'Messages',
        '→',
        'Transactions'
      )
    );
    return;
  }
  await poll(binding);
  if (S.view === 'Overview') {
    await overview(main, binding);
    return;
  }
  if (S.view === 'Research') {
    await research(main, binding);
    return;
  }
  if (S.view === 'Timeline') {
    await timeline(main, binding);
    return;
  }
  if (S.view === 'Transactions' && S.bundleAvailable && S.status.state === 'complete') {
    const fields = (S.transactionMode ?? (S.status.mode === 'rust' ? 'fields' : 'events')) === 'fields';
    const change = () => {
      requireBinding(binding);
      S.transactionMode = fields ? 'events' : 'fields';
      S.after = '0';
      S.history = [];
      return render();
    };
    const tools = el('div', {class: 'tx-tools'}, el('h2', {}, fields ? 'Field evidence' : 'Indexed events'),
      button(fields ? 'Indexed events' : 'Open field evidence', change));
    main.append(tools);
    if (fields) {
      await transactions(main, binding, tools, render);
      return;
    }
    if (S.status.mode === 'container') {
      main.append(el('p', {class: 'tx-note'}, 'Opening field evidence runs the separate bundle analyzer on this capture.'));
    }
  }
  await eventTable(main, binding);
}

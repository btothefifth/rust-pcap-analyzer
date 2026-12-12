import {S, requireBinding} from './state.mjs';
import {api, guardedRequest} from './api.mjs';
import {$, el, button} from './ui.mjs';
import {icon} from './icons.mjs';
import {count} from './model.mjs';

export function fileSize(n) {
  const amount = Number(n);
  if (amount < 1024) return count(n) + ' B';
  return amount < 1048576 ? (amount / 1024).toFixed(1) + ' KiB' : (amount / 1048576).toFixed(2) + ' MiB';
}

export function setCaptures(page) {
  S.captures = page;
  $('#captures').replaceChildren(...page.files.map(f =>
    el('option', {value: f.path}, fileSize(f.bytes))));
}

export function library(main, binding) {
  const files = el('div', {class: 'files'});
  const filter = el('input', {type: 'search', 'aria-label': 'Filter listed files', placeholder: 'Filter listed files'});
  const total = el('span');
  const prior = S.captureHistory ??= [];
  let after = S.captureAfter ?? '';
  let ticket = 0;
  async function move(offset, back) {
    const id = ++ticket;
    const page = await guardedRequest(() => requireBinding(binding), () => api('captures', {after: offset}));
    if (id !== ticket) return;
    if (back) prior.pop();
    else if (offset) prior.push(after);
    else prior.length = 0;
    S.captureAfter = after = offset;
    setCaptures(page);
    draw();
  }
  const previous = button(icon('back'), () => move(prior.at(-1), true), {'aria-label': 'Previous files'});
  const next = button(icon('chevron'), () => move(S.captures.files.at(-1).path, false), {'aria-label': 'Next files'});
  function draw() {
    const page = S.captures;
    const needle = filter.value.toLowerCase();
    const shown = page.files.filter(f => f.path.toLowerCase().includes(needle));
    total.textContent = count(shown.length) + (page.has_more || after ? ' on this page' : shown.length === 1 ? ' file' : ' files');
    previous.disabled = !prior.length;
    next.disabled = !page.has_more;
    files.replaceChildren();
    for (const f of shown) {
      const select = () => {
        $('#capture').value = f.path;
        markSelection();
      };
      const selected = $('#capture').value === f.path;
      const type = f.path.split('.').at(-1).toUpperCase();
      files.append(el('div', {class: 'file-line' + (selected ? ' chosen' : '')},
        button([icon('file', 20), el('strong', {}, f.path)], select, {'aria-pressed': String(selected)}),
        el('small', {}, type), el('span', {}, fileSize(f.bytes)),
        button(['Analyze', icon('arrow', 15)], () => {
          requireBinding(binding);
          select();
          $('#start').click();
        }, {title: 'Analyze ' + f.path, disabled: $('#start').disabled})));
    }
    if (!shown.length) files.append(el('p', {class: 'empty'}, needle
      ? 'No matching files on this page.'
      : 'No capture files in this folder. Enter a relative path above to open a file in a subfolder.'));
    if (page.listing_limited) files.append(el('p', {class: 'empty'}, 'Directory scan limited to 10,000 entries.'));
  }
  function markSelection() {
    for (const row of files.querySelectorAll('.file-line')) {
      const button = row.querySelector('button');
      const selected = button.querySelector('strong').textContent === $('#capture').value;
      row.classList.toggle('chosen', selected);
      button.setAttribute('aria-pressed', String(selected));
    }
  }
  $('#capture').oninput = markSelection;
  const root = el('section', {id: 'library'},
    el('div', {class: 'lib-heading'}, icon('library', 21), el('h2', {}, S.captureRoot || 'Capture directory'),
      total, el('label', {class: 'find'}, icon('search', 16), filter),
      button(icon('refresh'), () => move('', false), {'aria-label': 'Refresh files'})),
    files,
    el('div', {class: 'lib-foot'}, 'PCAP, PCAPNG and CAP · Files stay on this device', previous, next));
  filter.addEventListener('input', draw);
  main.append(root);
  draw();
}

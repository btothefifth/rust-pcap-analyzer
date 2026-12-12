// DOM construction helpers and the small pieces every view is built from.
import {STATES} from './model.mjs';
import {StaleResponse} from './state.mjs';

export const $ = s => document.querySelector(s);

// Create an element. `class` and `text` set properties, `on…` adds a listener, `true` sets an
// empty attribute, and `null` or `false` leaves the attribute out. Children may be nodes,
// strings, or arrays of either; `null` and `undefined` children are skipped.
export function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') n.className = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'text') n.textContent = v;
    else if (v !== null && v !== false) n.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c !== null && c !== undefined) {
      n.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
  }
  return n;
}

// A button whose handler reports a failure in the notice line instead of throwing.
export const button = (name, fn, attrs = {}) =>
  el('button', {type: 'button', ...attrs, onClick: () => safe(fn)}, name);

export function notice(text, error = false) {
  $('#notice').textContent = text;
  $('#notice').classList.toggle('error', error);
}

// Run an action and show its failure in the notice line. A stale reply is not a failure.
export async function safe(fn) {
  try {
    return await fn();
  } catch (e) {
    if (!(e instanceof StaleResponse)) notice(e.message ?? String(e), true);
  }
}

export function panel(title, subtitle = '') {
  return el('div', {class: 'panel-heading'}, el('h2', {}, title), el('span', {}, subtitle));
}

// An evidence state. A state this page does not know is drawn as a candidate.
export function badge(state) {
  return el('span', {class: 'badge ' + (STATES.includes(state) ? state : 'candidate')}, state);
}

export function facts(data) {
  const n = el('dl', {class: 'facts'});
  for (const [k, v] of Object.entries(data)) {
    n.append(el('dt', {}, k), el('dd', {}, v ?? 'Unknown'));
  }
  return n;
}

export function stat(label, value, sub) {
  return el(
    'div',
    {class: 'stat'},
    el('span', {}, label),
    el('strong', {}, value),
    el('small', {}, sub)
  );
}

export function jsonPreview(value) {
  const full = JSON.stringify(value, null, 2);
  return el(
    'pre',
    {class: 'json'},
    full.length > 20000
      ? full.slice(0, 20000) +
          '\n… Preview limited to 20,000 characters; original structured record remains in ' +
          'the workspace.'
      : full
  );
}

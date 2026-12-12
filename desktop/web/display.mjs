import {STATES} from './model.mjs';
import {button, el, safe} from './ui.mjs';

const DISPLAY_OPS = [
  ['exists', 'Is present'], ['eq', 'Equals'], ['ne', 'Does not equal'],
  ['contains', 'Contains text'], ['lt', 'Integer <'], ['le', 'Integer ≤'],
  ['gt', 'Integer >'], ['ge', 'Integer ≥']
];

export function displayControls(filters, apply, reset) {
  const input = (name, label, placeholder = label) => el('input', {
    'aria-label': label, placeholder, value: filters[name] ?? '', maxlength: 128,
    spellcheck: 'false', autocomplete: 'off'
  });
  const kind = input('kind', 'Event kind');
  const protocol = input('protocol', 'Protocol');
  const frame = input('frame', 'Frame');
  const status = el('select', {'aria-label': 'Evidence state'},
    el('option', {value: ''}, 'Every state'), ...STATES.map(s => el('option', {value: s}, s)));
  status.value = filters.status ?? '';
  const field = input('field', 'Field path', 'e.g. fields.command');
  const op = el('select', {'aria-label': 'Field comparison'},
    ...DISPLAY_OPS.map(([id, label]) => el('option', {value: id}, label)));
  op.value = filters.op ?? 'exists';
  const value = input('value', 'Field value', 'Exact text or integer');
  const update = () => {
    value.disabled = op.value === 'exists';
    field.required = !value.disabled;
  };
  update();
  op.addEventListener('change', update);
  const scope = {
    session: input('session', 'Session ID'), ip: input('ip', 'Endpoint IP'),
    port: input('port', 'Endpoint port'), start_ns: input('start_ns', 'From · Unix ns'),
    end_ns: input('end_ns', 'Through · Unix ns')
  };
  const narrowed = Object.keys(scope).some(k => filters[k]);
  const extended = el('details', {class: 'display-refine', open: !!filters.field || narrowed},
    el('summary', {}, 'Decoded field, endpoint & time'),
    el('div', {class: 'display-predicate'}, field, op, value),
    el('small', {}, 'Start at event data. Use dots for nested names and array positions, such as questions.0.name.'),
    el('div', {class: 'display-scope'}, ...Object.values(scope)),
    el('small', {}, 'IP and port match one endpoint. Time bounds include either edge.'));
  const submit = () => {
    const query = {kind: kind.value, protocol: protocol.value, frame: frame.value, status: status.value};
    for (const [name, control] of Object.entries(scope)) {
      if (control.value) query[name] = control.value.trim();
    }
    const path = field.value.trim();
    if (path) {
      query.field = path;
      query.op = op.value;
      if (op.value !== 'exists') query.value = value.value;
    } else if (op.value !== 'exists') {
      extended.open = true;
      throw new Error('Enter a field path or choose Is present.');
    }
    return apply(query);
  };
  const form = el('form', {class: 'display-form', onSubmit: event => {
    event.preventDefault();
    return safe(submit);
  }}, el('div', {class: 'filterbar'}, kind, protocol, frame, status,
    el('button', {type: 'submit', class: 'primary'}, 'Apply'), button('Clear', reset)), extended);
  return form;
}

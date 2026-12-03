// Case catalog: the registered research cases and the specifications each one cites. The
// catalog is optional: app.js hides this view when the server has none.
import {S, beginInspection, requireBinding} from './state.mjs';
import {boundApi} from './api.mjs';
import {$, el, jsonPreview, panel, safe} from './ui.mjs';

export async function catalog(main, binding) {
  main.append(
    panel('Specification & adversarial case ledger', 'REGISTERED CASES ≠ QUALIFICATION')
  );
  const audit = await boundApi(binding, 'audit');
  main.append(
    el(
      'div',
      {class: 'panel-body'},
      el(
        'p',
        {class: 'warning'},
        `${audit.family_count} research subjects · ${audit.case_count} registered cases. ` +
          `Maintenance: ${audit.maintenance_status}. ` +
          `Qualification: ${audit.qualification_status}. ` +
          'No sustained fuzzing or all-family semantic correctness is implied.'
      )
    )
  );
  const data = S.catalog ?? await boundApi(binding, 'catalog');
  requireBinding(binding);
  S.catalog = data;

  const input = el('input', {
    placeholder: 'Filter protocol, case or layer',
    'aria-label': 'Case filter'
  });
  const list = el('div', {class: 'case-list'});
  const draw = () => {
    requireBinding(binding);
    list.replaceChildren();
    const q = input.value.toLowerCase();
    const matching = data.cases.filter(c =>
      (c.id + ' ' + c.layer + ' ' + c.kind).toLowerCase().includes(q)
    );
    for (const c of matching.slice(0, 200)) {
      const row = el(
        'div',
        {class: 'case', tabindex: 0},
        el('strong', {}, c.id),
        el('span', {class: 'badge'}, c.kind),
        el('p', {}, c.layer + ' · ' + c.rationale)
      );
      // Opening a case takes over the inspector, so replies for an inspected event go stale.
      const open = () => {
        requireBinding(binding);
        beginInspection();
        const n = $('#inspector');
        n.replaceChildren(
          panel('Research case', c.id),
          el('div', {class: 'block'}, jsonPreview(c)),
          el(
            'div',
            {class: 'block'},
            el('h3', {}, 'Specification references'),
            jsonPreview(c.specifications.map(id => data.specifications[id]))
          )
        );
      };
      row.addEventListener('click', () => safe(open));
      row.addEventListener('keydown', e => {
        if (e.key === 'Enter') safe(open);
      });
      list.append(row);
    }
  };
  input.addEventListener('input', () => safe(draw));
  main.append(el('div', {class: 'filterbar'}, input), list);
  draw();
}

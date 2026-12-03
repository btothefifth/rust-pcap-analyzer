// Research: compare separately produced interpretations of one capture field by field, and
// export the pair for adjudication. No interpretation is presumed correct.
import {shortValue} from './model.mjs';
import {S, StaleResponse, requireBinding} from './state.mjs';
import {jobApi} from './api.mjs';
import {badge, button, el, facts, jsonPreview, notice, panel, safe} from './ui.mjs';
import {inspect} from './inspector.mjs';
import {render} from './views.mjs';

// Comparison adapters the server can run, each with the label of the button that runs it.
const ADAPTERS = [
  ['container', 'Run independent container'],
  ['product', 'Run Rust comparison'],
  ['tshark', 'Run TShark']
];

export async function research(main, binding) {
  main.append(panel('Parser differential research', 'ATTRIBUTED VIEWS · NEVER VOTING'));
  const controls = el(
    'div',
    {class: 'research-controls'},
    el(
      'p',
      {class: 'warning'},
      'Compare separately produced interpretations of the same immutable capture. The first ' +
        'visible disagreement is not automatically the first possible disagreement: missing ' +
        'adapter coverage remains explicit.'
    )
  );
  const row = el('div', {class: 'row'});
  for (const [k, label] of ADAPTERS) {
    row.append(
      button(label, async () => {
        notice('Running bounded local comparison adapter.');
        const r = await jobApi(binding, 'research/run', {adapter: k}, true);
        notice(r.status);
        await render();
      })
    );
  }
  controls.append(row);

  const importInput = el('input', {
    type: 'file',
    accept: '.json',
    'aria-label': 'Import attributed interpretation'
  });
  importInput.addEventListener('change', () =>
    safe(async () => {
      const file = importInput.files[0];
      if (!file) return;
      if (file.size > 8 * 1024 * 1024) throw Error('Interpretation exceeds 8 MiB.');
      const value = JSON.parse(await file.text());
      await jobApi(binding, 'research/import', {interpretation: value}, true);
      await render();
    })
  );
  controls.append(
    el('label', {}, 'Import separately attributed normalized JSON (not trusted)', importInput)
  );

  // Changing either selection makes a comparison in flight stale, even if it is changed back.
  let compareRequest = 0;
  const left = el('select', {id: 'left-view', 'aria-label': 'Left interpretation'});
  const right = el('select', {id: 'right-view', 'aria-label': 'Right interpretation'});
  for (const select of [left, right]) {
    select.addEventListener('change', () => {
      compareRequest++;
    });
  }
  const compare = async () => {
    if (!left.value || !right.value) throw Error('Select two readable interpretations.');
    const pair = Object.freeze({left: left.value, right: right.value});
    const request = ++compareRequest;
    const check = () => {
      if (request !== compareRequest || left.value !== pair.left || right.value !== pair.right) {
        throw new StaleResponse();
      }
    };
    const report = await jobApi(binding, 'research/compare', pair, true, false, check);
    S.report = report;
    drawReport(results, binding, report, pair);
  };
  controls.append(
    el(
      'div',
      {class: 'row'},
      el('label', {}, 'Interpretation A', left),
      el('label', {}, 'Interpretation B', right),
      button('Compare fields', compare)
    )
  );
  const listing = el('div', {id: 'research-listing'});
  const results = el('div', {id: 'comparison-results'});
  main.append(controls, listing, results);

  // Receipts are listed one page at a time. A selection made on another page stays selected:
  // it is kept as an extra option when the page shown does not contain it.
  let cursor = '';
  let pageHistory = [];
  let pageRequest = 0;
  async function loadPage(after, initial = false, nextHistory = pageHistory) {
    const request = ++pageRequest;
    const data = await jobApi(binding, 'research/list', {after, limit: 100}, false, false, () => {
      if (request !== pageRequest) throw new StaleResponse();
    });
    cursor = after;
    pageHistory = nextHistory;
    for (const select of [left, right]) {
      const retained = select.value;
      const label = select.options[select.selectedIndex]?.textContent;
      const rows = data.interpretations.filter(i => i.producer);
      select.replaceChildren(
        ...rows.map(i =>
          el(
            'option',
            {value: i.id},
            i.producer.id + ' · ' + i.producer.version + ' · ' + i.id.slice(0, 6)
          )
        )
      );
      if (retained && !rows.some(i => i.id === retained)) {
        select.append(el('option', {value: retained}, label));
      }
      if (retained) select.value = retained;
    }
    if (initial && right.options.length > 1) right.selectedIndex = 1;
    listing.replaceChildren(
      el(
        'div',
        {class: 'pager'},
        el(
          'span',
          {},
          `${data.examined} receipts examined · ${data.interpretations.length} readable · ` +
            `${data.errors.length} errors · ` +
            `${data.has_more ? 'More receipts available' : 'End of listing'}`
        ),
        el(
          'div',
          {},
          button(
            '← Previous receipts',
            async () => {
              await loadPage(pageHistory.at(-1) ?? '', false, pageHistory.slice(0, -1));
            },
            {disabled: !pageHistory.length}
          ),
          button(
            'Next receipts →',
            async () => {
              await loadPage(data.next, false, [...pageHistory, cursor]);
            },
            {disabled: !data.has_more}
          )
        )
      )
    );
    for (const error of data.errors) {
      listing.append(
        el(
          'div',
          {class: 'block error'},
          el('strong', {}, 'Unreadable research receipt'),
          jsonPreview(error)
        )
      );
    }
    for (const i of data.interpretations.filter(i => !i.producer)) {
      listing.append(el('div', {class: 'block'}, badge(i.status), jsonPreview(i)));
    }
  }
  await loadPage('', true);
}

// Draw one comparison: the pair compared, the first divergence, the compared fields, and the
// export control. `pair` is the pair the report was computed for, which is not necessarily
// what the two selections show by now.
function drawReport(results, binding, report, pair) {
  requireBinding(binding);
  results.replaceChildren(
    el(
      'div',
      {class: 'block'},
      facts({'Compared interpretation A': pair.left, 'Compared interpretation B': pair.right})
    )
  );
  results.append(divergence(report.first_semantic_divergence, binding));
  results.append(fieldTable(report));
  if (report.rows.length > 500) {
    results.append(
      el(
        'p',
        {class: 'block'},
        'Showing the first 500 fields. The full differential is retained in the export.'
      )
    );
  }
  results.append(exportControl(binding, pair));
}

// The first field on which the two interpretations differ, or the statement that none does.
function divergence(first, binding) {
  const head = el(
    'div',
    {class: 'block'},
    el(
      'h3',
      {},
      first ? 'First observed semantic divergence' : 'No differences within compared fields'
    )
  );
  if (first) {
    head.append(
      facts({
        'Layer': first.layer,
        'Anchor': first.key,
        'Field': first.field,
        'Earlier unresolved layers': first.earlier_unresolved_layers.join(', ') || 'None declared',
        'Earlier uncomparable observations': String(
          first.earlier_unresolved_observations?.length ?? 'Not recorded by v1'
        ),
        'Current layer fully covered':
          first.current_layer_coverage_complete === true
            ? 'Declared complete'
            : first.current_layer_coverage_complete === false
              ? 'Partial / uncovered'
              : 'Not recorded by v1',
        'Comparison claim': first.claim ?? 'Legacy first-observed comparison',
        'Correct implementation': 'Unresolved — specification adjudication required'
      })
    );
    const frames = [
      ...(first.left_evidence?.frames ?? []),
      ...(first.right_evidence?.frames ?? [])
    ];
    if (frames.length) {
      head.append(
        button('Jump to source witness', async () => {
          const r = await jobApi(binding, 'query', {
            frame: frames[0],
            kind: 'packet.observed',
            limit: 1
          });
          if (r.rows.length) await inspect(r.rows[0].sequence, binding);
          else notice('Packet is not yet indexed in this workspace.', true);
        })
      );
    }
  } else {
    head.append(
      el(
        'p',
        {},
        'Agreement is not proof of correctness. Review all uncollected and non-comparable fields.'
      )
    );
  }
  return head;
}

// The first 500 compared fields, one row each.
function fieldTable(report) {
  const scroll = el('div', {class: 'case-list'});
  const t = el(
    'table',
    {class: 'compare-table'},
    el(
      'thead',
      {},
      el('tr', {}, ...['Layer / field', 'Result', 'A', 'B'].map(v => el('th', {}, v)))
    )
  );
  const body = el('tbody');
  for (const row of report.rows.slice(0, 500)) {
    body.append(
      el(
        'tr',
        {class: row.result},
        el('td', {}, row.layer + ' ' + row.key + ' ' + row.field),
        el('td', {}, row.result),
        el('td', {}, shortValue(row.left)),
        el('td', {}, shortValue(row.right))
      )
    );
  }
  t.append(body);
  scroll.append(t);
  return scroll;
}

// Export the compared pair as a local ZIP. The bundle contains the original capture bytes, so
// the user has to acknowledge that first.
function exportControl(binding, pair) {
  const acknowledge = el('input', {type: 'checkbox', id: 'raw-ack'});
  const block = el(
    'div',
    {class: 'block'},
    el(
      'label',
      {class: 'row'},
      acknowledge,
      'Include original captured bytes in a local research ZIP. This may contain secrets.'
    )
  );
  block.append(
    button('Export adjudication bundle', async () => {
      if (!acknowledge.checked) {
        throw Error('Acknowledge the original-byte disclosure before export.');
      }
      const result = await jobApi(
        binding,
        'research/export',
        {...pair, include_raw_capture: true},
        true
      );
      const blob = await jobApi(binding, 'research/download', {name: result.name}, false, true);
      const url = URL.createObjectURL(blob);
      const a = el('a', {href: url, download: 'pcap-research-' + result.name});
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      notice('Research bundle saved locally. Adjudication remains unresolved.');
    })
  );
  return block;
}

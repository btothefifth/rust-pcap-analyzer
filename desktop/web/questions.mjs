// Optional offline adapter. No operation runs when the snapshot changes.
import {StaleResponse} from './state.mjs';
import {button, el, facts, jsonPreview} from './ui.mjs';
import {transactionPages} from './witnesses.mjs';

function questionAnswer(data) {
  const result = el('div');
  const counts = data.coverage?.counts;
  result.append(el('p', {class: data.partial ? 'tx-note tx-caution' : 'tx-note'},
    data.partial ? 'Partial answer' : 'Complete search', ' · ',
    data.coverage?.coverage ?? 'No query result', ' · ', data.reasons.join(', ')));
  if (counts) {
    result.append(facts(counts), el('small', {}, data.coverage.reasons.join(', ')));
    if (!counts.matched) result.append(el('p', {}, 'No matching writes in evaluated data.'));
  }
  if (data.query) result.append(el('details', {}, el('summary', {}, 'Query as run'), jsonPreview(data.query)));
  const byRow = new Map(data.evidence.map(item => [item.row, item]));
  result.append(transactionPages(data.claims, claim => {
    const row = byRow.get(claim.citation?.row);
    return el('section', {class: 'ws-section'},
      el('p', {}, claim.text, ' ', el('strong', {class: 'question-label'}, claim.label)),
      el('details', {}, el('summary', {}, row ? 'Evidence and original spans' : 'Claim check'),
        jsonPreview({claim, evidence: row})));
  }));
  result.append(el('details', {}, el('summary', {}, 'Tool decisions'), jsonPreview(data.calls)));
  return result;
}

export function questionPanel({current, request}) {
  const control = (id, placeholder) => el('input', {id: 'ws-question-' + id,
    placeholder, autocomplete: 'off', onInput: reset});
  const text = control('text', 'Writes to the pressure controller before the shutdown');
  const before = control('time', '1700000015000000000');
  const unit = control('unit', 'Optional');
  const output = el('div', {'aria-live': 'polite'});
  const preview = button('Preview offline context', () => submit(true));
  const answer = button('Run fake provider', () => submit(false));
  let snapshot = null;
  let generation = 0;
  let approved = null;
  function reset() {
    generation++;
    approved = null;
    preview.disabled = !snapshot;
    answer.disabled = true;
    output.replaceChildren();
  }
  async function submit(show) {
    current();
    if (!snapshot || (show ? preview : answer).disabled) return;
    const args = {snapshot, provider: 'fake', question: text.value.trim(), shutdown_ns: before.value.trim()};
    if (!args.question || !/^(0|-?[1-9]\d{0,38})$/.test(args.shutdown_ns)) {
      throw Error('Enter a question and a shutdown time in Unix nanoseconds.');
    }
    if (unit.value.trim()) {
      if (!/^\d{1,3}$/.test(unit.value.trim()) || Number(unit.value) > 255) throw Error('Invalid unit ID');
      args.unit_id = Number(unit.value);
    }
    const token = ++generation;
    const guard = () => {
      current();
      if (token !== generation) throw new StaleResponse();
    };
    preview.disabled = answer.disabled = true;
    output.textContent = 'Reading committed evidence…';
    try {
      const data = await request(show ? 'question-preview' : 'question', args, guard);
      guard();
      if (data.snapshot !== snapshot) throw Error('snapshot_mismatch');
      output.replaceChildren(el('p', {class: 'tx-note tx-caution'}, data.warning));
      if (show) {
        approved = data.context_sha256;
        if (approved) {
          output.append(el('details', {}, el('summary', {}, 'Exact context · ', approved),
            el('pre', {class: 'json'}, data.context)));
          answer.disabled = false;
        } else {
          output.append(el('p', {}, data.reasons.join(', ')));
        }
      } else if (!approved || approved !== data.context_sha256) {
        output.append(el('p', {}, 'Context changed. Preview again. ', data.reasons.join(', ')));
      } else {
        output.append(questionAnswer(data));
      }
    } catch (error) {
      guard();
      output.replaceChildren(el('span', {role: 'alert', class: 'ws-error'}, error.message));
    } finally {
      if (token === generation) preview.disabled = !snapshot;
    }
  }
  const root = el('details', {class: 'ws-section', id: 'ws-questions'},
    el('summary', {}, 'Offline write questions · optional'),
    el('p', {}, 'Uses a scripted provider and committed replays. No network or model. Use the form “Writes to the [alias] before the shutdown”.'),
    el('label', {}, 'Question', text),
    el('div', {class: 'ws-grid'}, el('label', {}, 'Shutdown · Unix ns, exclusive', before),
      el('label', {}, 'Modbus unit ID', unit)),
    el('div', {class: 'ws-actions'}, preview, answer), output);
  reset();
  return {root, adopt(pin) { snapshot = pin; reset(); }};
}

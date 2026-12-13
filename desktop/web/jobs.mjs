// The selected job: choosing it, listing the others, and reading its status.
import {count} from './model.mjs';
import {S, beginInspection, jobBinding, requireBinding} from './state.mjs';
import {api, guardedRequest, jobApi} from './api.mjs';
import {$, el, notice, stat} from './ui.mjs';

// Make `job` the selected job and clear everything that described the previous one.
export function selectJob(job) {
  S.job = job;
  S.generation++;
  beginInspection();
  S.after = '0';
  S.history = [];
  S.status = null;
  S.updateEventCoverage = null;
  S.unassigned = false;
  S.nativeSession = null;
  S.nativeList = false;
  S.decoded = false;
  S.report = null;
  S.transactionIndex = 0;
  S.applyMap = false;
  S.transactionMode = null;
  S.rows = [];
  S.filters = {};
  S.savedFilters = {};
  $('#inspector').replaceChildren();
  $('#stats').replaceChildren();
  $('#footer-source').textContent = '';
  $('#binding').textContent = 'Provisional / incomplete';
}

export async function refreshJobs() {
  const data = await api('jobs');
  const select = $('#jobs');
  select.replaceChildren(el('option', {value: ''}, 'Saved runs'));
  for (const j of data.jobs) {
    select.append(el('option', {value: j.id}, `${j.source_name} · ${j.state}`));
  }
  select.value = S.job;
}

// Read the status of the bound job and show it. Callers that ask while a read for the same job
// is in flight share that read. Each caller still checks its own binding before and after, so
// a superseded render publishes neither the status nor its failure.
export async function poll(binding = jobBinding()) {
  requireBinding(binding);
  if (!binding.job) return;
  let request = S.statusRequest;
  if (
    !request ||
    request.binding.job !== binding.job ||
    request.binding.generation !== binding.generation
  ) {
    const source = Object.freeze({...binding, inspection: null, render: null});
    request = {binding: source, promise: jobApi(source, 'status')};
    S.statusRequest = request;
  }
  let status;
  try {
    status = await guardedRequest(
      () => requireBinding(binding),
      () => request.promise
    );
  } finally {
    if (S.statusRequest === request) S.statusRequest = null;
  }
  requireBinding(binding);
  S.status = status;
  showStatus(status, binding);
}

function showStatus(status, binding) {
  if (status.error) {
    const why = status.error_code === 'SQLITE_FULL' ? 'SQLite storage allowance exhausted. Try compact storage.' : status.error;
    notice([status.state, status.stage, status.error_code, why, status.events + ' committed events'].filter(Boolean).join(' · '), true);
  }
  const option = Array.from($('#jobs').options).find(o => o.value === binding.job);
  if (option) option.textContent = `${status.source_name} · ${status.state}`;
  $('#binding').textContent =
    status.source_binding === 'bytes_and_spans_checked'
      ? 'Source bytes checked'
      : status.source_binding === 'native_index_verified' ? 'Index verified · selected replay only'
      : 'Provisional / incomplete';
  $('#binding').className = 'badge ' + (status.state === 'complete' ? 'observed' : 'incomplete');
  const engine =
    status.mode === 'rust' ? 'Independent Rust engine' : 'Container-only reference inspection';
  $('#run-label').textContent = `${engine} · ${status.state}`;
  $('#cancel').disabled = !['running', 'queued'].includes(status.state);
  $('#footer-source').textContent =
    `${status.source_name} · run ${binding.job.slice(0, 12)} · ${status.mode}`;
  $('#stats').replaceChildren(
    stat('Packets', count(status.packets), 'Source packet ordinals'),
    stat('Evidence events', count(status.events), 'Incremental indexed observations'),
    stat('Source size', count(status.source_bytes) + ' B', 'Original capture remains read-only'),
    stat(
      'Run status',
      status.state,
      status.semantic_replay_verified ? 'Semantic replay verified' : 'Semantic replay not asserted'
    )
  );
}

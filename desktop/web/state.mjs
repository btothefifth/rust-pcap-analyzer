// Session state shared by every view, and the bindings that tie a reply to the request that
// asked for it.

export const S = {
  token: '', // session token from the launcher URL; see adoptSessionToken in api.mjs
  job: '', // selected workspace run; '' when none
  generation: 0, // incremented by every job selection
  inspection: 0, // incremented whenever the inspector is given a new subject
  hexRequest: 0, // incremented by every packet-byte request
  renderRequest: 0, // incremented by every render of the main view
  statusRequest: null, // the status read in flight, shared by the callers that asked for it
  updateEventCoverage: null, // update the current progressive page without replacing its controls
  view: 'Overview',
  captures: {files: []},
  captureRoot: '',
  bundleAvailable: false,
  registerMap: null, // capture point and file digest, supplied only by the launcher
  recorders: false, // whether the server follows a recorder
  applyMap: false, // opt in separately for each selected run
  transactionMode: null, // 'fields' or 'events' after an explicit choice for this run
  transactionIndex: 0,
  omitPayload: false,
  after: '0', // keyset cursor of the event page shown
  history: [], // cursors of the event pages before it
  filters: {}, // event filters of the view shown
  savedFilters: {}, // event filters the user applied, by view name
  selected: null, // sequence of the inspected event
  status: null, // last status read for the selected job
  report: null, // last research comparison
  rows: [], // events of the page shown
  catalog: null // research case catalog, loaded once
};

// Thrown when a reply arrives after the user has moved on. `safe` in ui.mjs drops it silently.
export class StaleResponse extends Error {}

// What a request was made for: the selected job, and optionally one inspection or one render.
export function jobBinding(inspection = null, renderRequest = null) {
  return Object.freeze({
    job: S.job,
    generation: S.generation,
    inspection,
    render: renderRequest
  });
}

// Throw StaleResponse unless `binding` still describes what the user is looking at.
export function requireBinding(binding) {
  if (
    binding.job !== S.job ||
    binding.generation !== S.generation ||
    (binding.inspection !== null && binding.inspection !== S.inspection) ||
    (binding.render !== null && binding.render !== S.renderRequest)
  ) {
    throw new StaleResponse();
  }
}

// Give the inspector a new subject. Replies for the previous subject become stale.
export function beginInspection(sequence = null) {
  S.selected = sequence;
  S.inspection++;
  S.hexRequest++;
}

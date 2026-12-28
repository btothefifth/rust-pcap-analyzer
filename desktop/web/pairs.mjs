// How sure it is that a reply belongs to a request, and what became of a request without one.
import {utcText} from './model.mjs';

// Every reason of a pair, and of several messages that fit. They come from the program that finds the
// pairs, and a test compares them with its list.
export const PAIRED = Object.freeze({
  matching_identifiers_not_causality: 'verified',
  matched_by_order: 'verified',
  candidate_unverified_boundary: 'candidate',
  matched_by_order_unverified_boundary: 'candidate',
  response_time_before_request: 'candidate'
});
/** Why a reply is not verified. `missing` says it for all pairs but those against the time. */
export function doubt(reason, missing) {
  return (reason === 'response_time_before_request' ? 'The reply has an earlier time than the request. The clock was set back between them, ' +
    'or files are in the wrong order.' : missing) + ' The reply could belong to another request.';
}
export const SEVERAL = Object.freeze(['competing_observation', 'identifier_reuse',
  'request_response_capture_directions_not_opposite']);

/** Whoever does not know a reason cannot say how sure the pair is. */
export function association({status, reason}) {
  if (status === 'paired' && Object.hasOwn(PAIRED, reason)) return PAIRED[reason];
  const known = SEVERAL.includes(reason);
  if (Object.hasOwn(PAIRED, reason) || status !== (known ? 'ambiguous' : 'unpaired')) {
    throw Error(`This page does not know the pair “${status}, ${reason}”.`);
  }
  return known ? 'ambiguous' : 'none';
}

/** A word of a newer program that this page has no text for. */
export const plain = word => String(word).replaceAll('_', ' ');

// A search for requests without a reply finds both, and each one says which it is.
export const NO_REPLY = {open: 'No reply yet', unanswered: 'No reply'};
export const NO_REPLY_CHOICES = [['no_reply', 'No reply'], ['open', 'No reply yet'],
  ['unanswered', 'No reply before the connection ended']];

export function outcomeTerm(chosen) {
  return chosen === 'no_reply' ? {or: Object.keys(NO_REPLY).map(outcome => ({outcome}))} : {outcome: chosen};
}

function spanText(ns) {
  const seconds = Number(ns) / 1e9;
  const [size, unit] = [[86400, 'days'], [3600, 'hours'], [60, 'minutes']].find(([size]) => seconds >= 2 * size) ?? [1, 's'];
  return Number((seconds / size).toPrecision(3)) + ' ' + unit;
}

const UNTIL = {
  connection_end: 'when the connection ended',
  recording_end: 'the end of the recording',
  group_end: 'the end of this group of its files',
  not_followed: 'the last packet that was seen of the connection'
};
// Why a reply can still have come.
const OPEN = {
  recording_end: 'The connection had not ended, so one can still have come.',
  group_end: 'The recording goes on in a later group, and nobody looked for one there.',
  not_followed: 'Nobody knows whether the connection ended then, so one can still have come.'
};

/** Until when a reply could have been seen, and what came then. */
export function noReplyText({outcome, until, until_ns: end, waited_ns: waited}) {
  const when = [end && utcText(end), UNTIL[until] ?? plain(until)].filter(Boolean).join(', ');
  const long = end && waited === null ? 'How long that was cannot be told, because the clock was set back or a time is missing. ' : '';
  return `No reply up to ${when}` + (waited === null ? `. ${long}` : `, ${spanText(waited)} after the request. `) +
    (outcome === 'open' ? OPEN[until] ?? 'One can still have come.' : 'A packet that came later belongs to no connection.');
}

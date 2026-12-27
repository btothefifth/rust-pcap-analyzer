// The local HTTP API, and requests whose replies are dropped once the user has moved on.
import {S, requireBinding} from './state.mjs';

// The launcher prints a URL whose fragment carries the session token. Keep the token for
// reloads of this tab and take it out of the address bar.
export function adoptSessionToken() {
  S.token =
    new URLSearchParams(location.hash.slice(1)).get('token') ??
    sessionStorage.getItem('pcap-token') ??
    '';
  if (S.token) {
    sessionStorage.setItem('pcap-token', S.token);
    history.replaceState(null, '', location.pathname);
  }
}

// One request. GET sends `data` as the query; POST sends it as a JSON body.
export async function api(path, data = {}, post = false, blob = false) {
  let url = '/api/' + path;
  const options = {headers: {Authorization: 'Bearer ' + S.token}};
  if (post) {
    options.method = 'POST';
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(data);
  } else {
    url += '?' + new URLSearchParams(data);
  }
  const response = await fetch(url, options);
  if (!response.ok) {
    const err = await response.json();
    const error = Error(err.error ?? response.statusText);
    if (err.artifact != null) error.artifact = err.artifact;
    if (err.action != null) error.action = err.action;
    if (typeof err.provider === 'string') error.provider = err.provider;
    if (Array.isArray(err.damaged_inputs)) error.damagedInputs = err.damaged_inputs;
    throw error;
  }
  return blob ? response.blob() : response.json();
}

// Run `check` before the request and again once it settles, whichever way it settles, so a
// stale reply and a stale failure are both reported as stale.
export async function guardedRequest(check, request) {
  check();
  let value;
  try {
    value = await request();
  } catch (error) {
    check();
    throw error;
  }
  check();
  return value;
}

// A request that is only valid while `binding` is current and `check` does not throw.
export async function boundApi(
  binding,
  path,
  data = {},
  post = false,
  blob = false,
  check = () => {}
) {
  return guardedRequest(
    () => {
      requireBinding(binding);
      check();
    },
    () => api(path, data, post, blob)
  );
}

// A bound request about the job the binding names.
export async function jobApi(
  binding,
  path,
  data = {},
  post = false,
  blob = false,
  check = () => {}
) {
  return boundApi(binding, path, {...data, job: binding.job}, post, blob, check);
}

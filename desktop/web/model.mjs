// Integer-safe, independently testable UI model. No packet interpretation here.

export const STATES = [
  'observed',
  'candidate',
  'ambiguous',
  'incomplete',
  'unsupported',
  'rejected'
];

// A count as exact decimal digits with grouping. Counts are 64-bit and never pass through a
// floating-point number.
export function count(value) {
  try {
    return BigInt(value ?? 0).toLocaleString('en-US');
  } catch {
    return 'Unknown';
  }
}

// Nanoseconds since the Unix epoch as seconds with all nine fractional digits. An unknown
// time stays unknown; it is never shown as the epoch.
export function timestamp(ns) {
  const value = secondsText(ns);
  return value === 'Unknown' ? value : value + ' s Unix';
}

export function secondsText(ns) {
  if (ns === null || ns === undefined) return 'Unknown';
  try {
    let n = BigInt(ns);
    const sign = n < 0n ? '-' : '';
    if (n < 0n) n = -n;
    return `${sign}${n / 1000000000n}.${(n % 1000000000n).toString().padStart(9, '0')}`;
  } catch {
    return 'Unknown';
  }
}

// A time as UTC text with every recorded digit, and back again without rounding.
export function utcText(ns) {
  if (ns === null || ns === undefined) return 'Time unknown';
  const n = BigInt(ns);
  const rest = ((n % 1000000000n) + 1000000000n) % 1000000000n;
  const date = new Date(Number((n - rest) / 1000000n));
  if (Number.isNaN(date.getTime())) return timestamp(ns);
  const fraction = rest ? '.' + rest.toString().padStart(9, '0').replace(/0+$/, '') : '';
  return date.toISOString().slice(0, -5).replace('T', ' ') + fraction + ' UTC';
}

export function utcNs(text) {
  const parts = /^(\d{4}-\d\d-\d\d)(?:[ T](\d\d:\d\d)(:\d\d)?(?:\.(\d{1,9}))?)?(?: ?(?:UTC|Z))?$/i.exec(text.trim());
  const [, day, minute = '00:00', second = ':00', fraction = ''] = parts ?? [];
  const date = new Date(day + 'T' + minute + second + 'Z');
  // Date moves 30 February into March. Refuse it instead.
  if (!parts || Number.isNaN(date.getTime()) || !date.toISOString().startsWith(day)) {
    throw Error('Enter times in UTC as YYYY-MM-DD HH:MM:SS, not "' + text.trim() + '".');
  }
  return String(BigInt(date.getTime()) * 1000000n + BigInt(fraction.padEnd(9, '0')));
}

const EARLIEST_NS = String(-(2n ** 127n));
const LATEST_NS = String(2n ** 127n - 1n);

// Two times as a person enters them, either of which may be left out. The end is not included.
export function utcPeriod(from = '', until = '') {
  const start = from.trim() && utcNs(from), end = until.trim() && utcNs(until);
  if (start && end && BigInt(start) >= BigInt(end)) throw Error('The end time must be after the start time.');
  return {start, end, ...(start || end) && {time_ns: [start || EARLIEST_NS, end || LATEST_NS]}};
}

// A device as a person enters it: its address, and its port if that is not the usual one.
export function serverEndpoint(text, port = 502) {
  const entered = text.trim().toLowerCase();
  const parts = /^\[(.+)\](?::(\d+))?$/.exec(entered) ?? /^([\d.]+)(?::(\d+))?$/.exec(entered);
  const [, address, given = port] = parts ?? ['', entered];
  if (!/^(\d{1,3}(\.\d{1,3}){3}|[\da-f]*:[\da-f:.]+)$/.test(address) || Number(given) > 65535) {
    throw Error('Enter a device as 192.0.2.10 or 192.0.2.10:502, not "' + text.trim() + '".');
  }
  return {address, port: Number(given)};
}

// The rows of a `total`-row table to draw for a viewport, and the heights of the two spacers
// that stand in for the rows above and below them.
export function virtualRange(scroll, height, total, rowHeight = 36, overscan = 6) {
  if (!Number.isFinite(scroll) || !Number.isFinite(height) || total < 0 || rowHeight <= 0) {
    throw Error('invalid viewport');
  }
  const start = Math.max(0, Math.floor(Math.max(0, scroll) / rowHeight) - overscan);
  const end = Math.min(
    total,
    Math.ceil((Math.max(0, scroll) + Math.max(0, height)) / rowHeight) + overscan
  );
  return {
    start: Math.min(start, total),
    end: Math.max(Math.min(start, total), end),
    top: Math.min(start, total) * rowHeight,
    bottom: Math.max(0, total - end) * rowHeight
  };
}

// A value as text of at most `max` characters; a cut is marked with an ellipsis.
export function shortValue(v, max = 160) {
  const s = typeof v === 'string' ? v : JSON.stringify(v);
  return (s ?? 'Unknown').length > max ? (s ?? '').slice(0, max) + '…' : s ?? 'Unknown';
}

export function packetRefs(event) {
  return event?.evidence?.packets ?? [];
}

export function bytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 || !/^[0-9a-f]*$/i.test(hex)) {
    throw Error('invalid hex');
  }
  return Array.from({length: hex.length / 2}, (_, i) => parseInt(hex.slice(i * 2, i * 2 + 2), 16));
}

// Whether the half-open intervals [a, b) and [c, d) share a position.
export function overlaps(a, b, c, d) {
  return BigInt(a) < BigInt(d) && BigInt(c) < BigInt(b);
}

// Only bounded message and packet offsets become numbers. Leave identities and
// field values (including 64-bit decimal strings) exactly as the engine sent them.
function wireOffset(value) {
  if (typeof value === 'string' && /^[0-9]{1,16}$/.test(value)) value = Number(value);
  return Number.isSafeInteger(value) && value >= 0 ? value : NaN;
}

function decodedFields(event) {
  const data = event?.data;
  if (['product-framing/2', 'product-framing/3'].includes(data?.decoder_version)) return data;
  if (event?.kind === 'network.observed' && event.protocol === 'icmpv6') {
    const nd = data?.metadata?.neighbor_discovery;
    if (nd?.status === 'framed') {
      return {fields: nd, field_ranges: nd.field_ranges, consumed: event.evidence?.byte_length};
    }
  }
  return null;
}

// Field ranges refer to the reconstructed message. The indexer checks that
// evidence.spans partitions it in message order, which may differ from frame order.
export function productFields(event, frame, capturedLength) {
  const data = decodedFields(event);
  if (!data) return null;
  const {fields, field_ranges: entries} = data;
  const {byte_length, spans} = event.evidence ?? {};
  const length = wireOffset(byte_length);
  const captured = wireOffset(capturedLength);
  const unavailable = reason => ({whole: [], fields: [], warnings: [reason]});
  if (!Array.isArray(spans) || length !== wireOffset(data.consumed) ||
      !Array.isArray(entries) || !fields || typeof fields !== 'object' || Array.isArray(fields))
    return unavailable('Cannot map the reported fields to message bytes.');

  const local = [];
  let cursor = 0;
  for (const span of spans) {
    const start = wireOffset(span?.start);
    const end = wireOffset(span?.end);
    if (start !== cursor || !(start < end && end <= length))
      return unavailable('Message spans do not cover the reported bytes.');
    cursor = end;
    if (span.frame !== frame) continue;
    const offset = wireOffset(span.packet_start);
    if (!(offset + (end - start) <= captured))
      return unavailable('A span falls outside the captured frame.');
    if (local.length === 1024)
      return unavailable('Byte selection is limited to 1,024 spans per frame.');
    local.push({start, end, offset});
  }
  if (cursor !== length) return unavailable('Message spans do not cover the reported bytes.');

  const whole = local.map(s => [s.offset, s.offset + (s.end - s.start)]);
  const visible = [];
  const warnings = [];
  let remaining = 2048;
  let invalid = 0;
  for (let i = 0; i < entries.length; i++) {
    if (i === 512 || visible.length === 128) {
      warnings.push('Preview limited to 512 reported ranges and 128 fields in this frame.');
      break;
    }
    const entry = entries[i];
    const name = entry?.name;
    const a = wireOffset(entry?.start);
    const b = wireOffset(entry?.end);
    if (typeof name !== 'string' || !Object.hasOwn(fields, name) || !(a <= b && b <= length)) {
      invalid++;
      continue;
    }
    if (a === b) continue;
    const ranges = [];
    for (const {start, end, offset} of local) {
      if (start >= b) break;
      if (end <= a) continue;
      ranges.push([offset + (Math.max(a, start) - start), offset + (Math.min(b, end) - start)]);
    }
    if (!ranges.length) continue;
    // Omit a field in full if we cannot show every local contribution.
    if (ranges.length > remaining) {
      warnings.push('Preview limited to 2,048 field byte ranges in this frame.');
      break;
    }
    remaining -= ranges.length;
    visible.push({name, value: fields[name], ranges});
  }
  if (invalid) warnings.push('Skipped invalid field ranges or missing values (' + invalid + ').');
  return {whole, fields: visible, warnings};
}

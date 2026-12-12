// Only decoder-reported ranges can select bytes. Other scalar values are
// still useful for searching, including leaves of structured product fields.
import {productFields, shortValue} from './model.mjs';
import {button, el} from './ui.mjs';

// framing::Item reports child ranges from the same message origin as its
// parent. Give each reported child its complete path for the existing mapper.
function indexedRanges(event, warnings) {
  const data = event.data;
  if (data.decoder_version !== 'product-framing/3' || !Array.isArray(data.field_ranges) ||
      !data.fields || typeof data.fields !== 'object' || Array.isArray(data.fields)) return event;
  const fields = Object.create(null);
  const ranges = [];
  let visits = 0;
  function offset(raw) {
    if (typeof raw === 'string' && /^[0-9]{1,16}$/.test(raw)) raw = Number(raw);
    return Number.isSafeInteger(raw) && raw >= 0 ? raw : NaN;
  }
  function collect(value, prefix, depth, entries) {
    if (!value || typeof value !== 'object') return true;
    if (Array.isArray(entries)) {
      for (const item of entries) {
        if (ranges.length === 512) {
          warnings.add('Byte links are limited to 512 reported ranges including nested items.');
          return false;
        }
        const name = item?.name;
        if (typeof name !== 'string' || name.length > 128 || name.includes('.') ||
            !Object.hasOwn(value, name)) {
          warnings.add('A reported range has no matching field name.');
          return false;
        }
        if (prefix && (Object.hasOwn(value, 'start') || Object.hasOwn(value, 'end')) &&
            !(offset(value.start) <= offset(item.start) && offset(item.end) <= offset(value.end) &&
              offset(value.end) <= offset(data.consumed))) {
          warnings.add('Byte links hidden because a nested range falls outside its item.');
          return false;
        }
        const path = prefix + name;
        fields[path] = value[name];
        ranges.push({name: path, start: item.start, end: item.end});
      }
    }
    if (depth >= 8) return true;
    for (const key in value) {
      if (!Object.hasOwn(value, key) || key === 'field_ranges') continue;
      if (++visits > 512) {
        warnings.add('Byte links are limited to 512 entries in the decoded fields.');
        return false;
      }
      if (key.length > 128 || key.includes('.')) continue;
      const child = value[key];
      if (!collect(child, prefix + key + '.', depth + 1, child?.field_ranges)) return false;
    }
    return true;
  }
  if (!collect(data.fields, '', 1, data.field_ranges)) return null;
  return {evidence: event.evidence, data: {
    decoder_version: data.decoder_version, consumed: data.consumed, fields, field_ranges: ranges
  }};
}

function decodedLinks(event, warnings) {
  const links = new Map();
  const spans = event.evidence?.spans;
  const nd = !event.data.field_ranges && event.protocol === 'icmpv6' &&
    event.data.metadata?.neighbor_discovery;
  if (!Array.isArray(spans) || !(event.data.field_ranges || nd?.field_ranges)) return links;
  if (spans.length > 4096) {
    warnings.add('Byte links are limited to messages with at most 4,096 spans.');
    return links;
  }
  const frames = new Set(spans.map(s => s?.frame));
  if (frames.size > 32) {
    warnings.add('Byte links are limited to messages in at most 32 frames.');
    return links;
  }
  const indexed = indexedRanges(event, warnings);
  if (!indexed) return links;
  // Match the packet endpoint's upper bound for discovery. The inspector
  // checks ranges against the actual captured length before marking a page.
  for (const frame of frames) {
    const product = productFields(indexed, frame, 1024 * 1024);
    if (!product) {
      warnings.add('No byte links are available for this decoder version.');
      break;
    }
    // A skipped contribution in any frame makes a cross-frame selection
    // potentially incomplete. Discard even the links already collected.
    if (product.warnings.length) {
      for (const warning of product.warnings) warnings.add(warning);
      warnings.add('Byte links hidden because the mapping is incomplete.');
      return new Map();
    }
    for (const {name, ranges} of product.fields) {
      const path = (nd ? 'metadata.neighbor_discovery.' : 'fields.') + name;
      if (!links.has(path)) links.set(path, []);
      const parts = links.get(path);
      const last = parts.at(-1);
      if (last && last.frame === frame) last.ranges.push(...ranges);
      else parts.push({frame, ranges});
    }
  }
  return links;
}

function decodedMatch(parts, value) {
  const component = /^[A-Za-z0-9_-]+$/;
  if (!parts.every(key => component.test(key))) return null;
  if (parts.join('.').length > 128) return null;
  if (typeof value !== 'string' && typeof value !== 'boolean' && !Number.isSafeInteger(value))
    return null;
  const text = String(value);
  return text.length <= 128 && !/[\r\n\0]/.test(text) ? text : null;
}

export function decodedPanel(event, focus, filter) {
  if (!event.protocol || !event.data || typeof event.data !== 'object') return null;
  const warnings = new Set();
  const links = decodedLinks(event, warnings);
  const rows = [];
  let visits = 0;
  function visit(value, parts) {
    const path = parts.join('.');
    const group = value !== null && typeof value === 'object';
    // Do not give a child the byte range of an enclosing record.
    const fragments = parts.every(key => !key.includes('.')) && links.get(path);
    if (!group || fragments) {
      const match = decodedMatch(parts, value);
      const display = group ? (Array.isArray(value) ? value.length + ' items' : 'Object') :
        typeof value === 'number' && !Number.isSafeInteger(value) ? 'Numeric precision unavailable' :
          value === '' ? '""' : shortValue(value);
      rows.push(el('div', {class: 'decoded-row'},
        el('div', {}, el('small', {}, shortValue(path, 128)), el('code', {}, display)),
        fragments ? button('Bytes', () => focus({path, fragments}), {
          title: 'Show contributing bytes for ' + path,
          'aria-label': 'Show bytes for ' + path
        }) : null,
        match !== null ? button('Filter', () => filter(path, match), {
          title: 'Filter events by ' + path + ' = ' + match,
          'aria-label': 'Filter by ' + path + ' = ' + match
        }) : null));
    }
    if (!group) return;
    for (const key in value) {
      if (!Object.hasOwn(value, key)) continue;
      if (key === 'field_ranges') continue;
      if (parts[0] === 'fields' && Array.isArray(value.field_ranges) &&
          (key === 'start' || key === 'end')) continue;
      if (++visits > 512 || rows.length >= 128 || parts.length >= 8) {
        warnings.add('Preview limited to 128 fields, 512 entries and 8 levels.');
        return;
      }
      if (key.length > 128) {
        warnings.add('Skipped keys longer than 128 characters.');
        continue;
      }
      visit(value[key], [...parts, key]);
    }
  }
  visit(event.data, []);
  if (!rows.length && !warnings.size) return null;
  return el('details', {class: 'block decoded-fields', open: true},
    el('summary', {}, 'Decoded fields · ' + rows.length),
    el('div', {class: 'decoded-list'}, rows),
    [...warnings].map(note => el('small', {}, note)));
}

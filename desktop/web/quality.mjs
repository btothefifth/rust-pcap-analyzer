// One capture point and revision per view. Read only on demand.
import {damageNote} from './damage.mjs';
import {StaleResponse} from './state.mjs';
import {button, el, facts, stat} from './ui.mjs';
import {transactionPages} from './witnesses.mjs';

function qualityPoint(entry) {
  const point = entry.capture_point;
  return typeof point === 'string' ? point : point.key + ' · ' + point.version;
}

function qualityMember(member) {
  return member === 0 ? 'Single capture' : 'Member ' + member;
}

function qualityScope(item) {
  if (item.scope === 'member') return qualityMember(item.member);
  if (item.scope === 'session') return 'Session ' + item.session.slice(0, 12) + '…';
  if (item.scope === 'packet_scope') return 'Interface ' + item.packet_scope.interface;
  return 'Capture point';
}

function qualityWitness(link, inspectLinked, members) {
  const where = [];
  if (link.member != null) where.push(qualityMember(link.member));
  if (link.frame != null) where.push('Frame ' + link.frame);
  if (link.previous_frame != null) where.push('Previous frame ' + link.previous_frame);
  if (link.cut_bytes != null) where.push(link.cut_bytes + ' bytes cut');
  const ids = {};
  if (link.session) ids.Session = link.session;
  if (link.reference) ids['Evidence reference'] = link.reference;
  if (link.analysis_key) ids['Analysis key'] = link.analysis_key;
  if (!link.frame && !link.session) {
    const member = members.find(m => m.member === link.member);
    if (member) {
      ids.Status = member.status;
      ids.Receipt = member.receipt_sha256;
    }
  }
  return el('div', {class: 'quality-link'},
    el('strong', {}, where.join(' · ') || 'Session'),
    link.detail ? el('code', {}, link.detail) : null,
    Object.keys(ids).length ? facts(ids) : null,
    link.session ? button('Inspect session', () => inspectLinked(link.session)) : null);
}

const LINK_PAGE_SIZE = 50;

function qualityDiagnosis(item, inspectLinked, members, fetchLinks) {
  const total = item.link_count ?? item.links.length;
  const evidence = el('div');
  function show(links, offset) {
    const at = offset + links.length;
    const controls = el('div', {class: 'ws-actions'});
    const buttons = [];
    const errorMessage = el('span', {role: 'alert'});
    function navigate(label, start) {
      const control = button(label, async () => {
        if (control.disabled) return;
        if (!start) return show(item.links, 0);
        for (const b of buttons) b.disabled = true;
        errorMessage.textContent = '';
        try {
          const page = await fetchLinks(item, start);
          show(page.links, start);
        } catch (error) {
          if (!(error instanceof StaleResponse)) errorMessage.textContent = error.message;
          for (const b of buttons) b.disabled = false;
        }
      });
      buttons.push(control);
      controls.append(control);
    }
    if (offset) navigate('Previous links', offset === item.links.length ? 0 : offset - LINK_PAGE_SIZE);
    if (at < total) navigate('More links', at);
    controls.append(errorMessage);
    evidence.replaceChildren(transactionPages(links, link => qualityWitness(link, inspectLinked, members), 5), controls);
  }
  show(item.links, 0);
  const shownCount = item.count === 'unknown' ? 'Unknown' : String(item.count);
  const label = [qualityScope(item), item.metric];
  if (item.bin_start_ns != null) label.push(item.bin_start_ns === 'unknown_time'
    ? 'Unknown time' : 'Bin ' + item.bin_start_ns + ' ns');
  const meaning = [item.quantity === 'extent_unknown' ? 'Unknown extent' : item.quantity];
  if (item.length != null) meaning.push(item.length + (item.length === 1 ? ' sequence byte' : ' sequence bytes'));
  if (item.cut_bytes != null) meaning.push(item.cut_bytes + ' bytes cut');
  if (item.kind) meaning.push(item.kind);
  if (item.source === 'physical_export_stream') meaning.push('Physical export stream');
  meaning.push(item.additive ? 'Additive within scope' : 'Non-additive');
  const context = {};
  if (item.packet_scope) context['Packet scope'] = JSON.stringify(item.packet_scope);
  for (const key of ['flow', 'direction', 'transaction', 'window_id', 'event_sha256']) {
    if (item[key] != null) context[key] = item[key];
  }
  return el('details', {class: 'quality-row', 'data-quantity': item.quantity},
    el('summary', {}, el('span', {class: 'quality-line'},
      el('strong', {class: 'quality-count'}, shownCount),
      el('span', {}, el('code', {}, item.reason),
        el('small', {}, label.join(' · ')), el('small', {}, meaning.join(' · '))),
      el('span', {}, total === 1 ? '1 link' : total + ' links'))),
    Object.keys(context).length ? facts(context) : null,
    evidence);
}

function providerStatistics(live) {
  if (!live) return el('p', {class: 'quality-note'}, 'Provider drop counters are unavailable.');
  const stats = live.statistics;
  return el('div', {class: 'quality-member'},
    el('strong', {}, 'Provider counters · ', live.provider, ' · Section ', live.section,
      ' · Interface ', live.interface, ' · ', live.counter_status),
    el('span', {}, 'Interface drops · ', stats.isb_ifdrop ?? 'Unknown',
      ' · OS drops · ', stats.isb_osdrop ?? 'Unknown'),
    el('details', {}, el('summary', {}, 'Last interface statistics and import evidence'),
      facts({'Statistics block offset': stats.statistics_record_offset,
        Received: stats.isb_ifrecv, 'Accepted by filter': stats.isb_filteraccept,
        Delivered: stats.isb_usrdeliv, 'Canonical live receipt SHA-256': live.receipt_sha256,
        'Last event SHA-256': live.last_event_sha256})),
    el('p', {class: 'quality-note'}, 'Cumulative provider counts can overlap. ',
      'Do not add them to each other or to inferred loss. Zero drops cannot prove complete capture.'));
}

function qualityOverview(data) {
  const {entry, receipt, replay} = data;
  const {totals, members, pass_cost} = receipt;
  const gaps = members.filter(m => m.status === 'gap').map(m => m.member);
  const source = entry.header_sha256 ? 'Chain · Revision ' + entry.revision : 'Single capture';
  return el('div', {class: 'quality-overview'},
    el('div', {class: 'ws-result'}, el('strong', {}, qualityPoint(entry)), source),
    el('div', {class: 'quality-stats'},
      stat('Observed packets', totals.packets, totals.assigned + ' assigned · ' + totals.unassigned + ' unassigned'),
      stat('Unknown time', totals.unknown_time, receipt.bins + ' timed bins · ' + receipt.bin_ns + ' ns each'),
      stat('Replayed sessions', replay.replayed, [
        replay.partly_replayed ? replay.partly_replayed + ' in part' : null,
        replay.not_replayed + ' not replayed'].filter(Boolean).join(' · '))),
    gaps.length ? el('p', {class: 'quality-missing'},
      'Missing members · ', gaps.join(', '), ' · Packet counts unknown') : null,
    providerStatistics(members.find(m => m.member === 0)?.live),
    el('details', {}, el('summary', {}, 'Members and provenance · ', members.length),
      transactionPages(members, m => el('div', {class: 'quality-member'},
        el('strong', {}, qualityMember(m.member)),
        m.status === 'gap' ? el('span', {class: 'quality-missing'}, 'Missing · Packet count unknown')
          : el('span', {}, m.source.packets, ' packets · ', m.source.bytes, ' bytes'),
        el('code', {}, 'Receipt ', m.receipt_sha256))),
      facts({'View SHA-256': data.view_sha256, Input: data.input, Snapshot: data.snapshot,
        'Receipt key': receipt.key, 'Replay key': replay.key,
        'Manifest set': replay.manifests_sha256, 'Source bytes': totals.source_bytes,
        'Record bytes': totals.packet_record_bytes + ' packet · ' + totals.non_packet_record_bytes + ' other',
        'Header pass': pass_cost.records_visited + ' records · ' + pass_cost.bytes_read + ' bytes read',
        'Bin width': receipt.bin_ns + ' ns', 'Scopes': receipt.scopes})),
    el('p', {class: 'quality-note'}, 'Only frame dispositions add up within one scope. ',
      'Diagnostics overlap. Unknown extent has no measured length.'));
}

// This view and the timeline check every packet header, and stop at a very large capture.
export function qualityFailure(error) {
  return [el('p', {class: 'ws-error', role: 'alert'}, error.message),
    /^quality_limit\b/.test(error.message) ? el('p', {class: 'quality-note'},
      'This capture has too many connections or packets for this view. ' +
      'Import a capture that covers a shorter time. You can still search this one.') : null,
    /^timeline_limit\b/.test(error.message) ? el('p', {class: 'quality-note'},
      'This is too much for one timeline. Choose a device or a shorter time.') : null].filter(Boolean);
}

export function qualityPanel({current, request, openSession}) {
  const root = el('div', {id: 'ws-quality'});
  let adopted = 0;

  function adopt(snapshot, inputs) {
    const instance = ++adopted;
    root.replaceChildren();
    if (!snapshot || !inputs.length) return;

    const input = el('select', {id: 'ws-quality-input'}, inputs.map(item =>
      el('option', {value: item.input}, qualityPoint(item), ' · ', item.input.slice(0, 12), '…')));
    const width = el('select', {id: 'ws-quality-width'},
      el('option', {value: 'auto'}, 'Automatic'),
      el('option', {value: '1000000000'}, '1 second'),
      el('option', {value: '1000000'}, '1 millisecond'),
      el('option', {value: '60000000000'}, '1 minute'));
    const stream = el('select', {id: 'ws-quality-stream'},
      el('option', {value: ''}, 'Off · use saved replays'),
      [1, 16, 256].map(n => el('option', {value: n}, 'Scan · ', n, n === 1 ? ' active flow' : ' active flows')));
    const size = el('select', {id: 'ws-quality-size'}, [25, 5, 1].map(n =>
      el('option', {value: n}, n, n === 1 ? ' row' : ' rows')));
    const output = el('div');
    const progress = el('span', {role: 'status'});
    let version = 0;

    function mounted() {
      current();
      if (adopted !== instance) throw new StaleResponse();
    }

    for (const control of [input, width, stream, size]) control.addEventListener('change', () => {
      version++;
      output.replaceChildren();
      progress.textContent = '';
    });

    async function load(cursors = [], expected = null) {
      mounted();
      const seq = ++version;
      const args = {snapshot, input: input.value, page_size: Number(size.value)};
      if (width.value !== 'auto') args.bin_ns = Number(width.value);
      if (stream.value) args.active_flows = Number(stream.value);
      if (cursors.length) args.cursor = cursors.at(-1);
      const guard = () => {
        mounted();
        if (version !== seq) throw new StaleResponse();
      };
      progress.textContent = 'Checking capture coverage…';
      output.replaceChildren();
      try {
        const data = await request('quality', args, guard);
        guard();
        if (data.input !== args.input || data.snapshot !== snapshot) throw Error('snapshot_mismatch');
        if (data.schema !== 'pcap-evidence.quality-view.v1' ||
            (expected && expected !== data.view_sha256)) throw Error('quality_view_changed · restart_query');
        const start = args.cursor?.offset ?? 0;
        const paging = el('div', {class: 'ws-actions'});
        if (start) paging.append(button('Previous quality page', () => {
          guard();
          return load(cursors.slice(0, -1), data.view_sha256);
        }));
        if (data.next_cursor) paging.append(button('Next quality page', () => {
          guard();
          return load([...cursors, data.next_cursor], data.view_sha256);
        }));
        const inspectLinked = session => {
          guard();
          return openSession({snapshot, input: args.input, session});
        };
        async function fetchLinks(item, offset) {
          guard();
          const query = {...args, limits: {links: LINK_PAGE_SIZE},
            link_page: {view_sha256: data.view_sha256, row: item.link_row, offset}};
          delete query.cursor;
          const part = await request('quality', query, guard);
          guard();
          const row = part.rows[0];
          if (part.snapshot !== snapshot || part.input !== data.input || part.view_sha256 !== data.view_sha256 ||
              row?.link_row !== item.link_row || (item.row_sha256 && row.row_sha256 !== item.row_sha256) ||
              row.link_offset !== offset) throw Error('quality_view_changed · restart_query');
          return row;
        }
        const range = data.rows.length ? (start + 1) + '–' + (start + data.rows.length) : '0';
        output.replaceChildren(...[damageNote(data)].filter(Boolean), qualityOverview(data),
          ...data.rows.map(item => qualityDiagnosis(item, inspectLinked, data.receipt.members, fetchLinks)), paging);
        progress.textContent = 'Rows ' + range + ' of ' + data.total_rows;
      } catch (error) {
        guard();
        progress.textContent = '';
        output.replaceChildren(...qualityFailure(error));
      }
    }

    root.append(el('details', {class: 'ws-section'},
      el('summary', {}, 'Capture quality and visibility'),
      el('p', {class: 'quality-note'}, 'Check one input in this snapshot. ',
        'The optional stream scan uses physical interfaces in saved exports and does not start replay jobs.'),
      el('div', {class: 'ws-grid'},
        el('label', {}, 'Input', input), el('label', {}, 'Time bin', width),
        el('label', {}, 'Physical export stream', stream), el('label', {}, 'Rows per page', size)),
      el('small', {}, 'Expand a count to inspect its packet links. Automatic bins widen for long captures.'),
      el('div', {class: 'ws-actions'}, button('Show quality', () => load()), progress), output));
  }
  return {root, adopt};
}

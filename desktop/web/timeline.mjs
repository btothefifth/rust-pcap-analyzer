// Timeline: packet counts in exact capture-time buckets, drawn as an SVG bar chart.
import {count, timestamp} from './model.mjs';
import {jobApi} from './api.mjs';
import {el, facts, panel} from './ui.mjs';

export async function timeline(main, binding) {
  main.append(panel('Capture-time timeline', 'BOUNDED 10,000-PACKET PAGE'));
  const d = await jobApi(binding, 'timeline');
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 720 230');
  svg.classList.add('chart');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'Packet counts in exact capture-time buckets');
  const max = Math.max(1, ...d.buckets.map(b => b.count));
  for (let i = 0; i < d.buckets.length; i++) {
    const r = document.createElementNS(ns, 'rect');
    r.setAttribute('x', String(20 + i * 680 / d.buckets.length));
    r.setAttribute('y', String(200 - 170 * d.buckets[i].count / max));
    r.setAttribute('width', String(Math.max(1, 680 / d.buckets.length - 2)));
    r.setAttribute('height', String(170 * d.buckets[i].count / max));
    const title = document.createElementNS(ns, 'title');
    title.textContent = timestamp(d.buckets[i].start_ns) + ': ' + d.buckets[i].count + ' packets';
    r.append(title);
    svg.append(r);
  }
  main.append(
    el(
      'div',
      {class: 'panel-body'},
      svg,
      facts({
        'Unknown timestamps': count(d.unknown),
        'Scope': d.scope,
        'More source packets': d.has_more
          ? 'Yes; this is not the complete capture histogram'
          : 'No additional packets in this query'
      })
    )
  );
}

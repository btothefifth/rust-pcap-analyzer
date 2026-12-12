const glyphs = {
  library: 'M3 6h7l2 2h9v11H3z M3 11h18',
  packets: 'm3 7 9-5 9 5-9 5z M3 12l9 5 9-5 M3 17l9 5 9-5',
  overview: 'M3 4h7v8H3z M14 4h7v4h-7z M3 16h7v4H3z M14 12h7v8h-7z',
  events: 'M8 5h13M8 12h13M8 19h13M3 5h.5M3 12h.5M3 19h.5',
  sessions: 'M3 6h5v5H3z M16 14h5v5h-5z M8 8h7a3 3 0 0 1 3 3v3 M16 17H9a3 3 0 0 1-3-3v-3',
  protocols: 'M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4m-6 4v-4h12v4',
  transactions: 'M3 8h17l-4-4m5 12H4l4 4',
  timeline: 'M2 12h5l3-8 4 16 3-8h5',
  issues: 'M12 3 2 21h20z M12 9v5m0 3v.3',
  research: 'M8 3h8M10 3v6L3 20h18L14 9V3M7 14h10',
  catalog: 'M3 4h18v5H3z M5 9v11h14V9m-9 4h4',
  search: 'M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0zm-2 5 6 6',
  file: 'M5 2h9l5 5v15H5z M14 2v6h5 M8 15h2l1-3 2 5 1-2h2',
  chevron: 'm9 5 7 7-7 7',
  back: 'm15 5-7 7 7 7',
  arrow: 'M3 12h17m-6-6 6 6-6 6',
  filter: 'M3 5h18L14 13v6l-4 2v-8z',
  copy: 'M9 9h12v12H9z M5 15H3V3h12v2',
  bytes: 'm8 6-6 6 6 6m8-12 6 6-6 6',
  check: 'm4 12 5 5L20 6',
  refresh: 'M20 9a8 8 0 1 0 0 7 M20 3v6h-6',
  close: 'M6 6l12 12M18 6 6 18'
};

export function icon(name, size = 18) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('width', size);
  svg.setAttribute('height', size);
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  path.setAttribute('d', glyphs[name]);
  path.setAttribute('fill', 'none');
  path.setAttribute('stroke', 'currentColor');
  path.setAttribute('stroke-width', '1.7');
  path.setAttribute('stroke-linejoin', 'round');
  path.setAttribute('stroke-linecap', 'round');
  svg.append(path);
  return svg;
}

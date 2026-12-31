// Small inline SVG icon set (stroke icons, 24x24 grid).
const P = {
  // stepped three-tier mark, filled with the theme's logo gradient
  logo: '<defs><linearGradient id="belchy-logo-g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" style="stop-color:var(--logo-a)"/><stop offset="1" style="stop-color:var(--logo-b)"/></linearGradient></defs>'
    + '<g fill="url(#belchy-logo-g)" stroke="none"><path d="M12 2.6 15.4 8.4H8.6z"/><path d="M7.7 10h8.6l2.5 4.4H5.2z"/><path d="M4.3 16h15.4l2.3 4.4H2z"/></g>',
  database: '<ellipse cx="12" cy="5.5" rx="7.5" ry="2.8"/><path d="M4.5 5.5v13c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8v-13"/><path d="M4.5 12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8"/>',
  moon: '<path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  monitor: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  shield: '<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.3 7.5 9.5 4.3-1.2 7.5-4.9 7.5-9.5V6z"/>',
  sitemap: '<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="3" y="16" width="6" height="5" rx="1"/><rect x="15" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M6 16v-2.5h12V16"/>',
  history: '<path d="M3.5 12a8.5 8.5 0 1 0 2.6-6.1"/><path d="M3.5 4v4.5H8"/><path d="M12 7.5V12l3 2"/>',
  intercept: '<circle cx="12" cy="12" r="7"/><circle cx="12" cy="12" r="2.4"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/>',
  repeater: '<path d="M4 11a8 8 0 0 1 13.7-5.2L20 8"/><path d="M20 3.5V8h-4.5"/><path d="M20 13a8 8 0 0 1-13.7 5.2L4 16"/><path d="M4 20.5V16h4.5"/>',
  intruder: '<path d="M13 2.5 4.5 13.5H11l-1 8 8.5-11H12z"/>',
  decoder: '<path d="M8 6.5 2.5 12 8 17.5M16 6.5l5.5 5.5-5.5 5.5M13.5 4.5l-3 15"/>',
  comparer: '<rect x="3" y="4" width="7.5" height="16" rx="1.5"/><rect x="13.5" y="4" width="7.5" height="16" rx="1.5"/><path d="M5.5 9h2.5M5.5 13h2.5M16 9h2.5M16 13h2.5"/>',
  scope: '<path d="M3.5 5.5h17M6.5 12h11M10 18.5h4"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1"/>',
  cert: '<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.3 7.5 9.5 4.3-1.2 7.5-4.9 7.5-9.5V6z"/><path d="m9 12 2.2 2.2L15.5 10"/>',
  collapse: '<path d="m14.5 6-6 6 6 6"/>',
  chevron: '<path d="m9 6 6 6-6 6"/>',
  chevronDown: '<path d="m6 9 6 6 6-6"/>',
  left: '<path d="m14.5 6-6 6 6 6"/>',
  right: '<path d="m9.5 6 6 6-6 6"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  send: '<path d="M4 12h15M13 6l6 6-6 6"/>',
  forward: '<path d="m5 6 6 6-6 6M13 6l6 6-6 6"/>',
  play: '<path d="M7 4.5v15l12.5-7.5z"/>',
  stop: '<rect x="6" y="6" width="12" height="12" rx="1.5"/>',
  trash: '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h8"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.4 3 14.6 0 18M12 3c-3 3.4-3 14.6 0 18"/>',
  folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  download: '<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>',
  upload: '<path d="M12 20V9M7 14l5-5 5 5M5 4h14"/>',
  refresh: '<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/>',
  swap: '<path d="M7 4 3 8l4 4M3 8h14M17 20l4-4-4-4M21 16H7"/>',
  file: '<path d="M14 3H6v18h12V7z"/><path d="M14 3v4h4"/>',
  star: '<path d="M12 3.6l2.55 5.2 5.7.83-4.13 4.02.98 5.68L12 16.65l-5.1 2.68.98-5.68L3.75 9.63l5.7-.83z"/>',
  lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.5 12.5 9-9M16 4l3.5 3.5M14 6l3.5 3.5"/>',
  jwt: '<rect x="3" y="8" width="18" height="8" rx="2"/><path d="M9 8v8M15 8v8"/>',
  organizer: '<path d="M4 4h16v11H4z"/><path d="M4 15l2.5 4h11L20 15"/><path d="M9 9h6"/>',
  dashboard: '<rect x="3" y="3" width="7" height="7" rx="1.2"/><rect x="14" y="3" width="7" height="4.5" rx="1.2"/><rect x="14" y="11" width="7" height="10" rx="1.2"/><rect x="3" y="13.5" width="7" height="7.5" rx="1.2"/>',
  wordlist: '<path d="M4 5h16M4 9h10M4 13h16M4 17h10"/><circle cx="18" cy="9" r="1.3"/><circle cx="18" cy="17" r="1.3"/>',
  bypass: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 7-2.7"/><path d="M3.5 20.5 20.5 3.5"/>',
  wand: '<path d="M15 4V2M15 10V8M12 6h-2M20 6h-2"/><path d="M4 20 16.5 7.5l-1-1L3 19z"/><path d="M13.5 9.5 15 11"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  alert: '<path d="M12 3 2 20h20z"/><path d="M12 10v4.5M12 17.5v.01"/>',
  external: '<path d="M14 4h6v6M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>',
  sliders: '<path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0"/><circle cx="16" cy="6" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="18" cy="18" r="2"/>',
  help: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .8-1 1.5V14"/><path d="M12 17h.01"/>',
  pie: '<circle cx="12" cy="12" r="9"/><path d="M12 3v9h9"/>',
  matrix: '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M3 15h18M9 3v18M15 3v18"/>',
  list: '<path d="M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01"/>',
  wand: '<path d="m4 20 11-11M14 4v3M19.5 9.5h-3M17.5 5.5l-2 2M12 6.5H9M18 12v3"/>',
  // three linked steps with a loop back: a recorded request flow
  macro: '<rect x="3" y="3.5" width="7" height="5" rx="1.2"/><rect x="14" y="9.5" width="7" height="5" rx="1.2"/><rect x="3" y="15.5" width="7" height="5" rx="1.2"/><path d="M10 6h3.5a1 1 0 0 1 1 1v2.5M14 12h-2.5a1 1 0 0 0-1 1v0M10 18h3.5a1 1 0 0 0 1-1v-2.5"/>',
  up: '<path d="m6 15 6-6 6 6"/>',
  down: '<path d="m6 9 6 6 6-6"/>',
  edit: '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="m13.5 6.5 4 4"/>',
  repeat: '<path d="M17 2.5 20.5 6 17 9.5"/><path d="M3.5 11V9a3 3 0 0 1 3-3h14"/><path d="M7 21.5 3.5 18 7 14.5"/><path d="M20.5 13v2a3 3 0 0 1-3 3h-14"/>',
  // crosshair target — Fuzzer
  crosshair: '<circle cx="12" cy="12" r="8"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4"/><circle cx="12" cy="12" r="2.2"/>',
  // shield with a tick — Checks
  shieldcheck: '<path d="M12 3 5 6v5.5c0 4.3 3 8 7 9 4-1 7-4.7 7-9V6z"/><path d="m9 12 2.2 2.2L15.5 10"/>',
  // puzzle piece — Extensions
  puzzle: '<path d="M10 4.5a1.5 1.5 0 0 1 3 0c0 .6.5 1 1 1h2a1 1 0 0 1 1 1v2c0 .5.4 1 1 1a1.5 1.5 0 0 1 0 3c-.6 0-1 .5-1 1v2a1 1 0 0 1-1 1h-2.5c0-1-.8-1.8-1.8-1.8S9.6 17.3 9.6 18.3H7a1 1 0 0 1-1-1v-2.5c-1 0-1.8-.8-1.8-1.8S5 11.2 6 11.2V8a1 1 0 0 1 1-1h2c.6 0 1-.4 1-1z"/>',
  spark: '<path d="M11 3.5l1.9 5.1 5.1 1.9-5.1 1.9L11 17.5l-1.9-5.1L4 10.5l5.1-1.9z"/><path d="M18.5 14.5l.8 2.2 2.2.8-2.2.8-.8 2.2-.8-2.2-2.2-.8 2.2-.8z"/>',
  checklist: '<rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 3h6v3H9z"/><path d="m8.5 12 1.8 1.8L13.5 10.5M8.5 17h7"/>',
  // speech bubble with a question mark — Ask the project
  ask: '<path d="M4 5.5A2.5 2.5 0 0 1 6.5 3h11A2.5 2.5 0 0 1 20 5.5v8a2.5 2.5 0 0 1-2.5 2.5H11l-4.5 4v-4h0A2.5 2.5 0 0 1 4 13.5z"/><path d="M10 7.8a2 2 0 1 1 2.6 1.9c-.4.2-.6.5-.6.9v.5"/><path d="M12 13.2v.1"/>',
  book: '<path d="M4 4.5A2.5 2.5 0 0 1 6.5 2H20v16.5H6.5A2.5 2.5 0 0 0 4 21z"/><path d="M4 18.5A2.5 2.5 0 0 1 6.5 16H20"/>',
  graph: '<circle cx="5" cy="6" r="2.2"/><circle cx="5" cy="18" r="2.2"/><circle cx="18" cy="12" r="2.2"/><path d="M7 7l9 4M7 17l9-4"/>',
  cookie: '<path d="M12 3a9 9 0 1 0 9 9 3.5 3.5 0 0 1-4-4.5A3.5 3.5 0 0 1 12 3z"/><circle cx="9" cy="10" r="1"/><circle cx="14" cy="14" r="1"/><circle cx="10.5" cy="15.5" r="1"/>',
  gauge:'<path d="M3.5 16a8.5 8.5 0 1 1 17 0"/><path d="m12 16 4.2-5.2"/><circle cx="12" cy="16" r="1.4"/><path d="M6.5 16h1M16.5 16h1"/>',
  braces:'<path d="M8 3.5c-2 0-3 1-3 3v2.3c0 1.4-.8 2.4-2 3.2 1.2.8 2 1.8 2 3.2v2.3c0 2 1 3 3 3M16 3.5c2 0 3 1 3 3v2.3c0 1.4.8 2.4 2 3.2-1.2.8-2 1.8-2 3.2v2.3c0 2-1 3-3 3"/><path d="M9.5 12h.01M12 12h.01M14.5 12h.01"/>',
  bug: '<rect x="8" y="7" width="8" height="12.5" rx="4"/><path d="M12 11.5v8M9.2 3.8 10.6 7M14.8 3.8 13.4 7M3.5 13H8M16 13h4.5M4.6 7.4 8 10M19.4 7.4 16 10M4.6 19.4 8 16.4M19.4 19.4 16 16.4"/>',
  nuclei:'<circle cx="12" cy="12" r="1.8"/><ellipse cx="12" cy="12" rx="9" ry="3.6"/><ellipse cx="12" cy="12" rx="9" ry="3.6" transform="rotate(60 12 12)"/><ellipse cx="12" cy="12" rx="9" ry="3.6" transform="rotate(120 12 12)"/>',
  envelope:'<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3.5 6.5 8.5 6.2 8.5-6.2"/>',
  xml:'<path d="M8 4 3.5 12 8 20M16 4l4.5 8L16 20"/><path d="M13.5 4 10.5 20"/>',
  radar: '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12l5.5-5.5"/><circle cx="12" cy="12" r="1" fill="currentColor"/>',
  pilot: '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="2.2"/><path d="M12 14.2v6.3M10 11.2 3.8 9.6M14 11.2l6.2-1.6"/>',
  users: '<circle cx="8.5" cy="8" r="3"/><path d="M3 19c0-3 2.4-5 5.5-5s5.5 2 5.5 5"/><circle cx="17" cy="9" r="2.4"/><path d="M15.6 14.3c.5-.2 1-.3 1.6-.3 2.4 0 4.3 1.8 4.3 4.5"/>',
  eyeoff: '<path d="M4 4l16 16"/><path d="M9.5 5.8A9.6 9.6 0 0 1 12 5.5C18 5.5 21.5 12 21.5 12a17 17 0 0 1-3 3.7M14.6 17.9a8.8 8.8 0 0 1-2.6.6C6 18.5 2.5 12 2.5 12a16.6 16.6 0 0 1 4-4.6"/><path d="M10 10.1a3 3 0 0 0 4 4"/>',
  panes: '<rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="M12 4.5v15"/>',
  proof: '<circle cx="12" cy="9" r="5.5"/><path d="m9.7 9.1 1.6 1.6 3-3.2"/><path d="M8.4 13.6 7 21l5-2.6 5 2.6-1.4-7.4"/>',
  flag: '<path d="M5.5 21V4M5.5 4.5h12l-2.6 4 2.6 4h-12"/>',
  eye:'<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
  bug:'<path d="M8 8a4 4 0 0 1 8 0M9 8h6v4a3 3 0 0 1-6 0zM6 11H3M6 15H3.5M6 7 4 5M18 11h3M18 15h2.5M18 7l2-2M9 20l1.5-2M15 20l-1.5-2M12 17v4"/>',
  layers: '<path d="M12 3 3 8l9 5 9-5z"/><path d="m3 12 9 5 9-5"/><path d="m3 16 9 5 9-5"/>',
  camera: '<path d="M4 8h3l2-3h6l2 3h3v11H4z"/><circle cx="12" cy="13" r="3.5"/>',
  pause: '<path d="M8.5 5.5v13M15.5 5.5v13"/>',
  activity: '<path d="M3 12.5h4l2.7-7.5 4.6 14 2.7-6.5h4"/>',
  grip: '<circle cx="9" cy="6" r="1"/><circle cx="15" cy="6" r="1"/><circle cx="9" cy="12" r="1"/><circle cx="15" cy="12" r="1"/><circle cx="9" cy="18" r="1"/><circle cx="15" cy="18" r="1"/>',
  scissors: '<circle cx="6" cy="6" r="2.6"/><circle cx="6" cy="18" r="2.6"/><path d="M8.2 7.6 20 18M8.2 16.4 20 6"/>',
  more: '<circle cx="5.5" cy="12" r="1.3"/><circle cx="12" cy="12" r="1.3"/><circle cx="18.5" cy="12" r="1.3"/>',
  bell: '<path d="M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z"/><path d="M10 20.5a2.2 2.2 0 0 0 4 0"/>',
  profile: '<rect x="3.5" y="5" width="17" height="14" rx="2"/><path d="M7 10h5M7 14h8"/><circle cx="16.5" cy="10" r="1.4"/>',
};

export function icon(name, cls = '') {
  return `<svg class="ic ${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${P[name] || ''}</svg>`;
}

export function iconEl(name, cls = '') {
  const t = document.createElement('template');
  t.innerHTML = icon(name, cls);
  return t.content.firstChild;
}

export function hydrateIcons(root = document) {
  root.querySelectorAll('[data-icon]').forEach((el) => {
    if (!el.firstChild || el.tagName === 'I' || el.classList.contains('brand-logo')) {
      el.innerHTML = icon(el.dataset.icon);
    }
  });
}

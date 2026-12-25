// The grey note shown wherever nothing has happened yet: tables, message panes, result areas.
// One look everywhere: a faded icon, what the state is ("Not started yet"), and how to begin.
//
// A spec is a short string ("Select a result"), or one of the helpers below:
//   idle()    nothing has been started / captured
//   busy()    started, the first result is on its way
//   noMatch() there are rows, the filter hides them all
//   done()    it ran and there is nothing to show
import { h } from './util.js';
import { iconEl } from './icons.js';

export const idle = (title = 'Not started yet', hint = '', icon = '') => ({ state: 'idle', title, hint, icon });
export const busy = (hint = 'Results appear here as they arrive.', title = 'Running…') => ({ state: 'busy', title, hint });
export const noMatch = (hint = 'Clear or change the filter to see the rest.') => ({ state: 'none', title: 'Nothing matches the filter', hint });
export const done = (title, hint = '', icon = '') => ({ state: 'none', title, hint, icon });

const SHORT = 56; // a string up to this length reads as a title, longer ones as a sentence

/** Puts a note into `el` (which keeps its own class, e.g. vt-empty or pane-empty). */
export function fillNote(el, spec) {
  const s = typeof spec === 'string' ? (spec.length > SHORT ? { hint: spec } : { title: spec }) : spec || {};
  // nothing changed: leave the DOM alone (tables re-evaluate this on every refresh)
  const key = typeof s.hint === 'string' || !s.hint ? `${s.state || ''}|${s.icon || ''}|${s.title || ''}|${s.hint || ''}` : null;
  if (key != null && el._note === key) return;
  el._note = key;
  el.classList.add('es');
  el.dataset.state = s.state || '';
  el.replaceChildren(...[
    s.icon ? h('span', { class: 'es-ic' }, iconEl(s.icon)) : null,
    s.title ? h('div', { class: 'es-t' }, s.title) : null,
    s.hint && s.hint.length !== 0 ? h('div', { class: 'es-h' }, s.hint) : null,
    s.actions ? h('div', { class: 'es-a' }, s.actions) : null,
  ].filter(Boolean));
}

/** A note as its own element, centred in whatever area it is put in. `cls`: extra classes ('sm' = smaller). */
export function note(spec, cls = '') {
  const el = h('div', { class: ('es es-fill ' + cls).trim() });
  fillNote(el, spec);
  return el;
}

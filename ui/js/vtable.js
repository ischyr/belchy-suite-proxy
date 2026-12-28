// Virtualized table: only visible rows are in the DOM, so 100k+ rows stay smooth.
// Right-click the header to show / hide columns (remembered per table).
// Columns always use the whole pane: text columns share the free width and give some back before a
// scrollbar appears. A column the user drags keeps its width; double-click its edge to undo that.
// `multi`: several rows can be selected (Ctrl / Shift + click, Shift + arrows, Ctrl+A, Esc). One of
// them, selectedId, is the row shown in the panes below.
import { h, esc, contextMenu } from './util.js';
import { fillNote } from './emptystate.js';

function loadJson(key) {
  try {
    return JSON.parse(localStorage.getItem(key) || '{}');
  } catch {
    return {};
  }
}

// a column at least this wide holds text, so it may stretch / shrink with the pane (not one marked "rigid")
const FLEX_MIN = 140;

export class VTable {
  constructor({ columns, rowHeight = 26, onSelect = null, onContext = null, onActivate = null, rowClass = null, sort = null, empty = 'No items', storeKey = null, multi = false, onMulti = null }) {
    this.storeKey = storeKey;
    this.columns = this.mergeColumns(columns);
    this.rh = rowHeight;
    this.onSelect = onSelect;
    this.onContext = onContext;
    this.onActivate = onActivate;
    this.rowClass = rowClass;
    this.sort = sort;
    this.data = [];
    this.view = [];
    this.selectedId = null;
    this.multi = multi;
    this.onMulti = onMulti; // (number of selected rows) whenever that may have changed
    this.picked = new Set();
    this.anchor = null;
    this.pending = false;

    this.headInner = h('div', { class: 'vt-head-inner' });
    this.head = h('div', { class: 'vt-head' }, this.headInner);
    this.rowsEl = h('div', { class: 'vt-rows' });
    this.spacer = h('div', { class: 'vt-spacer' }, this.rowsEl);
    this.empty = empty; // a note (see emptystate.js), or a function that returns the one that fits right now
    this.linked = [];
    this.emptyEl = h('div', { class: 'vt-empty' });
    this.body = h('div', { class: 'vt-body' }, this.spacer, this.emptyEl);
    this.el = h('div', { class: 'vt', tabindex: '0' }, this.head, this.body);

    this.body.addEventListener('scroll', () => {
      // follow horizontal scrolling by scroll position (a transform would blur the header text)
      this.head.scrollLeft = this.body.scrollLeft;
      this.schedule();
    });
    // the width comes from the observer, so fitting the columns never forces a layout
    this.bodyW = 0;
    new ResizeObserver((entries) => {
      const w = Math.floor(entries[entries.length - 1].contentRect.width);
      if (w && w !== this.bodyW) {
        this.bodyW = w;
        this.applyWidths();
      } else this.schedule();
    }).observe(this.body);

    const rowOf = (e) => {
      const row = e.target.closest('.vt-row');
      return row ? this.view[+row.dataset.i] : null;
    };
    this.rowsEl.addEventListener('mousedown', (e) => {
      const r = rowOf(e);
      if (!r || e.button !== 0) return;
      if (!this.multi || !(e.shiftKey || e.ctrlKey || e.metaKey)) return this.select(r.id, true);
      e.preventDefault(); // no text selection across the rows
      this.el.focus({ preventScroll: true });
      if (e.shiftKey) this.extendTo(+e.target.closest('.vt-row').dataset.i, e.ctrlKey || e.metaKey);
      else this.toggle(r.id);
    });
    this.rowsEl.addEventListener('dblclick', (e) => {
      const r = rowOf(e);
      if (r && this.onActivate) this.onActivate(r);
    });
    this.rowsEl.addEventListener('contextmenu', (e) => {
      e.preventDefault();
      const r = rowOf(e);
      if (!r) return;
      if (this.picked.size > 1 ? !this.picked.has(r.id) : r.id !== this.selectedId) this.select(r.id, true);
      if (this.onContext) this.onContext(r, e);
    });
    this.el.addEventListener('keydown', (e) => this.onKey(e));
    this.head.addEventListener('contextmenu', (e) => {
      e.preventDefault();
      contextMenu(e.clientX, e.clientY, [
        { header: 'Columns' },
        ...this.columns.map((c) => ({
          label: c.label,
          checked: !c.hidden,
          action: () => {
            c.hidden = !c.hidden;
            if (!this.visible().length) c.hidden = false;
            this.saveVisibility();
            this.buildHead();
          },
        })),
      ]);
    });
    this.buildHead();
    this.refreshEmpty();
  }

  /** Applies remembered widths / visibility to column definitions. */
  mergeColumns(columns) {
    const widths = this.storeKey ? loadJson('belchy.cols.' + this.storeKey) : {};
    const vis = this.storeKey ? loadJson('belchy.colvis.' + this.storeKey) : {};
    const fixed = this.storeKey ? loadJson('belchy.colfix.' + this.storeKey) : {};
    return columns.map((c) => ({ ...c, base: c.width || 100, width: widths[c.key] || c.width || 100, fixed: !!fixed[c.key], hidden: c.key in vis ? !vis[c.key] : !!c.hidden }));
  }

  /** Replaces the column set (e.g. dynamic Grep columns), keeping sizes and visibility. */
  setColumns(columns) {
    const prev = new Map(this.columns.map((c) => [c.key, c]));
    this.columns = this.mergeColumns(columns).map((c) => (prev.has(c.key) ? { ...c, width: prev.get(c.key).width, fixed: prev.get(c.key).fixed, hidden: prev.get(c.key).hidden } : c));
    this.buildHead();
    this.refresh();
  }

  visible() {
    return this.columns.filter((c) => !c.hidden);
  }

  saveVisibility() {
    if (!this.storeKey) return;
    const o = loadJson('belchy.colvis.' + this.storeKey);
    for (const c of this.columns) o[c.key] = !c.hidden;
    localStorage.setItem('belchy.colvis.' + this.storeKey, JSON.stringify(o));
  }

  buildHead() {
    this.headInner.textContent = '';
    for (const c of this.visible()) {
      const cell = h('div', { class: 'vt-hcell' + (c.align === 'right' ? ' right' : ''), style: { width: this.w(c) + 'px' }, title: c.label }, h('span', {}, c.label));
      c._cell = cell;
      if (this.sort && this.sort.key === c.key) cell.append(h('span', { class: 'vt-sort' }, this.sort.dir > 0 ? '▲' : '▼'));
      cell.addEventListener('click', (e) => {
        if (e.target.classList.contains('vt-resize') || c.sortable === false) return;
        if (this.sort && this.sort.key === c.key) this.sort.dir *= -1;
        else this.sort = { key: c.key, dir: 1 };
        this.buildHead();
        this.refresh();
      });
      const grip = h('div', { class: 'vt-resize', title: 'Drag to resize · double-click for automatic width' });
      grip.addEventListener('dblclick', (e) => {
        e.stopPropagation();
        c.width = c.base;
        c.fixed = false;
        this.applyWidths();
        this.saveWidths();
      });
      grip.addEventListener('mousedown', (e) => {
        e.preventDefault();
        e.stopPropagation();
        const startX = e.clientX;
        const startW = this.w(c);
        document.body.classList.add('resizing-h');
        let moved = false;
        const move = (ev) => {
          if (!moved && Math.abs(ev.clientX - startX) < 2) return;
          moved = true;
          // the other columns hold still during the drag, so the edge stays under the pointer
          this.dragging = true;
          c.width = c.fit = Math.max(36, startW + ev.clientX - startX);
          this.applyWidths();
        };
        const up = () => {
          document.body.classList.remove('resizing-h');
          removeEventListener('mousemove', move);
          removeEventListener('mouseup', up);
          this.dragging = false;
          if (!moved) return;
          c.fixed = true;
          this.applyWidths();
          this.saveWidths();
        };
        addEventListener('mousemove', move);
        addEventListener('mouseup', up);
      });
      cell.append(grip);
      this.headInner.append(cell);
    }
    this.applyWidths();
  }

  saveWidths() {
    if (!this.storeKey) return;
    const o = loadJson('belchy.cols.' + this.storeKey);
    for (const c of this.columns) o[c.key] = c.width;
    localStorage.setItem('belchy.cols.' + this.storeKey, JSON.stringify(o));
    const f = loadJson('belchy.colfix.' + this.storeKey);
    for (const c of this.columns) f[c.key] = !!c.fixed;
    localStorage.setItem('belchy.colfix.' + this.storeKey, JSON.stringify(f));
  }

  /** Effective width on screen (computed by fitColumns). */
  w(c) {
    return c.fit ?? c.width;
  }

  /** Fits the visible columns to the pane: spare width goes to the text columns (or to the one
   *  marked `fill`), and they shrink to about half before the table scrolls sideways. */
  fitColumns() {
    if (this.dragging) return;
    const cols = this.visible();
    for (const c of cols) c.fit = c.width;
    if (!this.bodyW || !cols.length) return;
    let spare = this.bodyW - cols.reduce((a, c) => a + c.width, 0);
    const free = cols.filter((c) => !c.fixed);
    let flex = free.filter((c) => c.fill || (c.width >= FLEX_MIN && c.align !== 'right' && !c.rigid));
    if (spare > 0) {
      const fill = free.find((c) => c.fill);
      if (fill) flex = [fill];
      else if (!flex.length && free.length) flex = [free.reduce((a, c) => (c.width > a.width ? c : a))];
      const sum = flex.reduce((a, c) => a + c.width, 0);
      for (const c of flex) c.fit = c.width + Math.floor((spare * c.width) / sum);
    } else if (spare < 0) {
      const give = (c) => Math.max(0, c.width - Math.max(90, Math.round(c.width * 0.5)));
      const sum = flex.reduce((a, c) => a + give(c), 0);
      if (sum <= 0) return;
      const need = Math.min(-spare, sum);
      for (const c of flex) c.fit = c.width - Math.floor((need * give(c)) / sum);
      if (need < -spare) return; // still too wide: scroll
    } else return;
    // rounding leftovers, so the row ends exactly at the edge
    if (flex.length) flex[flex.length - 1].fit += this.bodyW - cols.reduce((a, c) => a + c.fit, 0);
  }

  applyWidths() {
    this.fitColumns();
    const cols = this.visible();
    const total = cols.reduce((a, c) => a + this.w(c), 0);
    for (const c of cols) if (c._cell) c._cell.style.width = this.w(c) + 'px';
    this.spacer.style.width = total + 'px';
    // +14px: the body loses width to its vertical scrollbar, so the header must be able to scroll a bit further
    this.headInner.style.width = total + 14 + 'px';
    this.head.scrollLeft = this.body.scrollLeft;
    this.schedule();
  }

  setData(rows) {
    this.data = rows;
    this.refresh();
  }

  refresh() {
    let v = this.data;
    if (this.sort) {
      const { key, dir } = this.sort;
      const col = this.columns.find((c) => c.key === key);
      const get = col && col.sortGet ? col.sortGet : (r) => r[key];
      v = v.slice().sort((a, b) => {
        const x = get(a);
        const y = get(b);
        if (x == null && y == null) return 0;
        if (x == null) return 1;
        if (y == null) return -1;
        return (x < y ? -1 : x > y ? 1 : 0) * dir;
      });
    }
    this.view = v;
    // a filter that hides a selected row unselects it: nothing out of sight is deleted or sent
    if (this.picked.size > 1) this.pick(v.filter((r) => this.picked.has(r.id)).map((r) => r.id));
    this.spacer.style.height = v.length * this.rh + 'px';
    this.refreshEmpty();
    this.schedule();
  }

  /** Re-reads the note of an empty table; call it when a run starts or ends without a row change. */
  refreshEmpty() {
    const has = this.view.length > 0;
    this.emptyEl.hidden = has;
    this.body.classList.toggle('vt-blank', !has);
    let state = null;
    if (!has) {
      const spec = typeof this.empty === 'function' ? this.empty() : this.empty;
      fillNote(this.emptyEl, spec);
      state = (spec && spec.state) || null;
      if (this.body.scrollLeft) this.body.scrollLeft = 0;
    }
    if (state === this.blankState) return;
    this.blankState = state;
    for (const fn of this.linked) fn(state);
  }

  /**
   * Panes (or functions) that show a row of this table. They hear 'idle' / 'busy' while there is
   * nothing to pick, so they say "No response yet" instead of "Select a result".
   */
  link(...targets) {
    for (const t of targets) {
      const fn = typeof t === 'function' ? t : (s) => t.setWaiting(s);
      this.linked.push(fn);
      if (this.blankState) fn(this.blankState);
    }
  }

  schedule() {
    if (this.pending) return;
    this.pending = true;
    requestAnimationFrame(() => {
      this.pending = false;
      this.render();
    });
  }

  render() {
    const rh = this.rh;
    const top = this.body.scrollTop;
    const height = this.body.clientHeight || 600;
    const start = Math.max(0, Math.floor(top / rh) - 6);
    const end = Math.min(this.view.length, Math.ceil((top + height) / rh) + 6);
    this.rowsEl.style.top = start * rh + 'px';
    let html = '';
    const cols = this.visible();
    for (let i = start; i < end; i++) {
      const r = this.view[i];
      let cls = 'vt-row';
      if (i % 2) cls += ' odd';
      if (r.id === this.selectedId) cls += ' sel lead';
      else if (this.picked.size > 1 && this.picked.has(r.id)) cls += ' sel';
      if (this.rowClass) cls += ' ' + (this.rowClass(r) || '');
      html += `<div class="${cls}" data-i="${i}">`;
      for (const c of cols) {
        const extra = typeof c.cls === 'function' ? c.cls(r) : c.cls || '';
        const content = c.html ? c.html(r) : esc(c.get ? c.get(r) : r[c.key] ?? '');
        const pv = (c.key === 'value' && c.label === 'Value') || c.key === 'samples' ? ' pv-v' : ''; // blurred by the privacy screen
        const tip = c.title ? ` title="${esc(c.title(r) ?? '')}"` : '';
        html += `<div class="vt-cell ${c.align === 'right' ? 'right' : ''} ${extra}${pv}" style="width:${this.w(c)}px"${tip}>${content}</div>`;
      }
      html += '</div>';
    }
    this.rowsEl.innerHTML = html;
  }

  select(id, fire = false) {
    this.selectedId = id;
    this.anchor = id;
    this.pick(id == null ? [] : [id]);
    this.show(fire);
  }

  show(fire) {
    const id = this.selectedId;
    this.schedule();
    if (fire && this.onSelect) {
      const r = this.view.find((x) => x.id === id);
      if (r) this.onSelect(r);
    }
  }

  /** Sets the selected rows; with one or none left it is the open row again. */
  pick(ids) {
    if (!this.multi) return;
    this.picked = new Set(ids.length > 1 ? ids : this.selectedId == null ? [] : [this.selectedId]);
    this.el.classList.toggle('vt-multi', this.picked.size > 1);
    if (this.onMulti) this.onMulti(this.picked.size);
  }

  /** The picked rows the table shows (one open row may be hidden by a filter). */
  shownPicks() {
    return this.view.filter((r) => this.picked.has(r.id)).map((r) => r.id);
  }

  /** Rows that no longer exist leave the selection. */
  forget(ids) {
    const gone = new Set(ids);
    if (gone.has(this.selectedId)) this.selectedId = null;
    this.pick([...this.picked].filter((id) => !gone.has(id)));
    this.schedule();
  }

  /** Ctrl + click: adds or removes one row. */
  toggle(id) {
    const ids = this.shownPicks();
    if (ids.includes(id)) {
      if (ids.length === 1) return;
      ids.splice(ids.indexOf(id), 1);
      this.anchor = id;
      const moved = this.selectedId === id;
      if (moved) this.selectedId = ids[ids.length - 1];
      this.pick(ids);
      return this.show(moved);
    }
    this.selectedId = this.anchor = id;
    this.pick([...ids, id]);
    this.show(true);
  }

  /** Shift + click / arrow: everything from the row the selection started on to row `i`. */
  extendTo(i, add = false) {
    if (!this.view.length) return;
    i = Math.max(0, Math.min(this.view.length - 1, i));
    let a = this.view.findIndex((r) => r.id === this.anchor);
    if (a < 0) {
      a = i;
      this.anchor = this.view[i].id;
    }
    const range = this.view.slice(Math.min(a, i), Math.max(a, i) + 1).map((r) => r.id);
    const moved = this.selectedId !== this.view[i].id;
    this.selectedId = this.view[i].id;
    this.pick(add ? [...new Set([...this.shownPicks(), ...range])] : range);
    this.show(moved);
  }

  selectAll() {
    if (!this.view.length) return;
    const keep = this.view.some((r) => r.id === this.selectedId);
    if (!keep) this.selectedId = this.anchor = this.view[0].id;
    this.pick(this.view.map((r) => r.id));
    this.show(!keep);
  }

  /** The selected ids, top to bottom. */
  selectedIds() {
    if (this.picked.size > 1) return this.shownPicks();
    return this.selectedId == null ? [] : [this.selectedId];
  }

  selected() {
    return this.view.find((x) => x.id === this.selectedId) || null;
  }

  selectIndex(i) {
    if (!this.view.length) return;
    i = Math.max(0, Math.min(this.view.length - 1, i));
    this.select(this.view[i].id, true);
    this.scrollTo(i);
  }

  scrollTo(i) {
    const top = i * this.rh;
    if (top < this.body.scrollTop) this.body.scrollTop = top;
    else if (top + this.rh > this.body.scrollTop + this.body.clientHeight) this.body.scrollTop = top + this.rh - this.body.clientHeight;
  }

  onKey(e) {
    const i = this.view.findIndex((r) => r.id === this.selectedId);
    const page = Math.max(1, Math.floor(this.body.clientHeight / this.rh) - 1);
    let n = null;
    if (this.multi) {
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'a') {
        e.preventDefault();
        return this.selectAll();
      }
      if (e.key === 'Escape' && this.picked.size > 1 && !document.querySelector('.ctx')) {
        e.preventDefault();
        return this.select(this.selectedId);
      }
    }
    switch (e.key) {
      case 'ArrowDown': n = i + 1; break;
      case 'ArrowUp': n = i <= 0 ? 0 : i - 1; break;
      case 'PageDown': n = i + page; break;
      case 'PageUp': n = i - page; break;
      case 'Home': n = 0; break;
      case 'End': n = this.view.length - 1; break;
      case 'Enter': {
        const r = this.selected();
        if (r && this.onActivate) this.onActivate(r);
        return;
      }
      default: return;
    }
    e.preventDefault();
    if (this.multi && e.shiftKey) {
      n = Math.max(0, Math.min(this.view.length - 1, n));
      this.extendTo(n);
      return this.scrollTo(n);
    }
    this.selectIndex(n);
  }
}

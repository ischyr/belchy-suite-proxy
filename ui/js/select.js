// Themed dropdowns. Native <select> popups are drawn by the OS and can't be styled, so every
// <select> in the app is automatically paired with a themed button + popup list.
// The real <select> stays in the DOM (hidden) as the source of truth: existing code keeps reading
// `select.value`, setting it, and listening for 'change' exactly as before.
import { icon } from './icons.js';

const valueDesc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');
const indexDesc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'selectedIndex');
let openPop = null;

function closePop() {
  if (!openPop) return;
  const { pop, btn } = openPop;
  openPop = null;
  btn.classList.remove('open');
  btn.setAttribute('aria-expanded', 'false');
  pop.classList.add('closing');
  setTimeout(() => pop.remove(), 110);
}

addEventListener('mousedown', (e) => {
  if (openPop && !openPop.pop.contains(e.target) && !openPop.btn.contains(e.target)) closePop();
}, true);
addEventListener('blur', closePop);
addEventListener('resize', closePop);
document.addEventListener('scroll', (e) => {
  if (openPop && !openPop.pop.contains(e.target)) closePop();
}, true);

function enhance(sel) {
  if (sel.__themed) return;
  sel.__themed = true;

  const label = document.createElement('span');
  label.className = 'sel-label';
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = `${sel.className} sel-btn`;
  btn.style.cssText = sel.style.cssText;
  btn.setAttribute('aria-haspopup', 'listbox');
  btn.setAttribute('aria-expanded', 'false');
  btn.append(label);
  btn.insertAdjacentHTML('beforeend', icon('chevronDown', 'sel-caret'));
  sel.after(btn);
  sel.classList.add('sel-native');

  const sync = () => {
    const opt = sel.options[sel.selectedIndex];
    label.textContent = opt ? opt.textContent : '';
    btn.title = sel.title || (opt ? opt.textContent : '');
    btn.disabled = sel.disabled;
  };
  // programmatic `select.value = …` / `selectedIndex = …` must update the button
  Object.defineProperty(sel, 'value', { configurable: true, get() { return valueDesc.get.call(this); }, set(v) { valueDesc.set.call(this, v); sync(); } });
  Object.defineProperty(sel, 'selectedIndex', { configurable: true, get() { return indexDesc.get.call(this); }, set(v) { indexDesc.set.call(this, v); sync(); } });
  new MutationObserver(sync).observe(sel, { childList: true, subtree: true, attributes: true, attributeFilter: ['disabled', 'title', 'label'] });
  sel.addEventListener('change', sync);

  const choose = (i) => {
    if (i < 0 || i >= sel.options.length || sel.options[i].disabled) return;
    if (indexDesc.get.call(sel) !== i) {
      indexDesc.set.call(sel, i);
      sync();
      sel.dispatchEvent(new Event('input', { bubbles: true }));
      sel.dispatchEvent(new Event('change', { bubbles: true }));
    }
  };

  function open() {
    if (btn.disabled) return;
    if (openPop && openPop.btn === btn) return closePop();
    closePop();
    const pop = document.createElement('div');
    pop.className = 'sel-pop';
    pop.setAttribute('role', 'listbox');
    const items = [];
    let lastGroup = null;
    [...sel.options].forEach((opt, i) => {
      const group = opt.parentElement.tagName === 'OPTGROUP' ? opt.parentElement : null;
      if (group && group !== lastGroup) {
        const g = document.createElement('div');
        g.className = 'sel-group';
        g.textContent = group.label;
        pop.append(g);
      }
      lastGroup = group;
      const it = document.createElement('div');
      it.className = 'sel-opt' + (i === sel.selectedIndex ? ' on' : '') + (opt.disabled ? ' disabled' : '') + (group ? ' in-group' : '');
      it.setAttribute('role', 'option');
      it.dataset.i = i;
      it.innerHTML = `<span class="sel-check">${i === sel.selectedIndex ? '✓' : ''}</span>`;
      const t = document.createElement('span');
      t.textContent = opt.textContent;
      it.append(t);
      if (opt.title) it.title = opt.title;
      it.addEventListener('mousedown', (e) => e.preventDefault()); // keep focus on the button
      it.addEventListener('click', () => {
        choose(i);
        closePop();
        btn.focus();
      });
      it.addEventListener('mousemove', () => setActive(items.indexOf(it)));
      items.push(it);
      pop.append(it);
    });
    document.body.append(pop);

    // position under (or above) the button, at least as wide as it
    const r = btn.getBoundingClientRect();
    pop.style.minWidth = r.width + 'px';
    const pr = pop.getBoundingClientRect();
    const below = innerHeight - r.bottom - 8;
    const top = pr.height <= below || r.top < pr.height ? r.bottom + 4 : r.top - pr.height - 4;
    pop.style.top = Math.max(8, Math.min(top, innerHeight - pr.height - 8)) + 'px';
    pop.style.left = Math.max(8, Math.min(r.left, innerWidth - pr.width - 8)) + 'px';
    if (top < r.top) pop.classList.add('up');

    let active = items.findIndex((x) => x.classList.contains('on'));
    function setActive(k) {
      if (k < 0 || k >= items.length) return;
      items.forEach((x) => x.classList.remove('active'));
      active = k;
      items[k].classList.add('active');
      items[k].scrollIntoView({ block: 'nearest' });
    }
    setActive(Math.max(0, active));
    openPop = { pop, btn, step: (d) => setActive(Math.min(items.length - 1, Math.max(0, active + d))), pick: () => items[active] && items[active].click() };
    btn.classList.add('open');
    btn.setAttribute('aria-expanded', 'true');
  }

  btn.addEventListener('click', open);
  btn.addEventListener('keydown', (e) => {
    const isOpen = openPop && openPop.btn === btn;
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (isOpen) openPop.step(e.key === 'ArrowDown' ? 1 : -1);
      else choose(sel.selectedIndex + (e.key === 'ArrowDown' ? 1 : -1));
    } else if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      if (isOpen) openPop.pick();
      else open();
    } else if (e.key === 'Escape' && isOpen) {
      e.preventDefault();
      e.stopPropagation();
      closePop();
    } else if (e.key === 'Tab' && isOpen) closePop();
  });
  sync();
}

/** Enhances all current and future <select> elements under `root`. */
export function initThemedSelects(root = document.body) {
  root.querySelectorAll('select').forEach(enhance);
  new MutationObserver((muts) => {
    for (const m of muts) {
      for (const n of m.addedNodes) {
        if (n.nodeType !== 1) continue;
        if (n.tagName === 'SELECT') enhance(n);
        else n.querySelectorAll?.('select').forEach(enhance);
      }
    }
  }).observe(root, { childList: true, subtree: true });
}

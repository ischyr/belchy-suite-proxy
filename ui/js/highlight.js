// Burp-style syntax colouring for HTTP messages, used by every request/response view
// (History, Sitemap, Intercept, Repeater, Intruder and attack windows).
//
// The tokenizer produces [class, text] pieces whose texts concatenate back to the exact input,
// so Intruder's §payload§ markers can be overlaid on top of any colour. Every piece of text is
// HTML-escaped before rendering — hostile response content can never inject markup.
import { esc } from './util.js';

const BODY_LIMIT = 300_000;

// ---------------------------------------------------------------------------- tokenizer
function pushParams(out, s, nameCls = 'tk-pkey', valCls = 'tk-pval', sep = '&') {
  const parts = s.split(sep);
  parts.forEach((p, i) => {
    if (i) out.push(['tk-punc', sep]);
    const e = p.indexOf('=');
    if (e === -1) out.push([nameCls, p]);
    else out.push([nameCls, p.slice(0, e)], ['tk-peq', '='], [valCls, p.slice(e + 1)]);
  });
}

function pushRequestLine(out, line) {
  const m = /^([A-Za-z-]+)(\s+)(\S+)(\s*)(.*)$/.exec(line);
  if (!m) return out.push([null, line]);
  out.push(['tk-method', m[1]], [null, m[2]]);
  const target = m[3];
  const q = target.indexOf('?');
  if (q === -1) out.push(['tk-path', target]);
  else {
    out.push(['tk-path', target.slice(0, q)], ['tk-punc', '?']);
    const hash = target.indexOf('#', q);
    pushParams(out, hash === -1 ? target.slice(q + 1) : target.slice(q + 1, hash));
    if (hash !== -1) out.push(['tk-path', target.slice(hash)]);
  }
  out.push([null, m[4]], ['tk-ver', m[5]]);
}

function pushStatusLine(out, line) {
  const m = /^(HTTP\/[\d.]+)(\s+)(\d{3})(.*)$/.exec(line);
  if (!m) return out.push([null, line]);
  const st = +m[3];
  const cls = st >= 500 ? 'tk-s5' : st >= 400 ? 'tk-s4' : st >= 300 ? 'tk-s3' : 'tk-s2';
  out.push(['tk-ver', m[1]], [null, m[2]], [`tk-status ${cls}`, m[3]], ['tk-reason', m[4]]);
}

function pushCookies(out, v) {
  // name=value; name=value   (Set-Cookie attributes such as Path=/ or HttpOnly are coloured the same way)
  v.split(';').forEach((part, i) => {
    if (i) out.push(['tk-punc', ';']);
    const lead = /^\s*/.exec(part)[0];
    if (lead) out.push([null, lead]);
    const rest = part.slice(lead.length);
    const e = rest.indexOf('=');
    if (e === -1) out.push(['tk-ckey', rest]);
    else out.push(['tk-ckey', rest.slice(0, e)], ['tk-peq', '='], ['tk-cval', rest.slice(e + 1)]);
  });
}

function pushHeader(out, line) {
  const c = line.indexOf(':');
  if (c <= 0) return out.push([null, line]);
  const name = line.slice(0, c);
  const value = line.slice(c + 1);
  out.push(['tk-hname', name + ':']);
  const n = name.trim().toLowerCase();
  if (n === 'cookie' || n === 'set-cookie') pushCookies(out, value);
  else out.push(['tk-hval', value]);
}

function pushJson(out, s) {
  const re = /("(?:\\.|[^"\\\n])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;
  let last = 0;
  let m;
  while ((m = re.exec(s))) {
    if (m.index > last) out.push(['tk-jpunc', s.slice(last, m.index)]);
    if (m[1]) {
      if (m[2]) out.push(['tk-jkey', m[1]], ['tk-jpunc', m[2]]);
      else out.push(['tk-jstr', m[1]]);
    } else if (m[3]) out.push(['tk-jlit', m[3]]);
    else out.push(['tk-jnum', m[4]]);
    last = re.lastIndex;
  }
  if (last < s.length) out.push(['tk-jpunc', s.slice(last)]);
}

function pushAttrs(out, s) {
  const re = /([^\s=]+)(\s*=\s*)?("[^"]*"|'[^']*'|[^\s"']+)?/g;
  let last = 0;
  let m;
  while ((m = re.exec(s))) {
    if (!m[0]) {
      re.lastIndex++;
      continue;
    }
    if (m.index > last) out.push([null, s.slice(last, m.index)]);
    out.push(['tk-attr', m[1]]);
    if (m[2]) out.push(['tk-tagp', m[2]]);
    if (m[3]) out.push(['tk-aval', m[3]]);
    last = re.lastIndex;
  }
  if (last < s.length) out.push([null, s.slice(last)]);
}

// ---------------------------------------------------------------- code (JavaScript / PHP)
const JS_KW = new Set(('break case catch class const continue debugger default delete do else export extends finally for from function ' +
  'if import in instanceof let new of return static super switch this throw try typeof var void while with yield async await get set').split(' '));
const PHP_KW = new Set(('abstract and array as break callable case catch class clone const continue declare default do echo else elseif empty ' +
  'enddeclare endfor endforeach endif endswitch endwhile eval exit die extends final finally fn for foreach function global goto if implements ' +
  'include include_once instanceof insteadof interface isset list match namespace new or print private protected public readonly require ' +
  'require_once return static switch throw trait try unset use var while xor yield self parent').split(' '));
const CODE_LIT = new Set('true false null undefined NaN Infinity TRUE FALSE NULL'.split(' '));

/**
 * Small, lossless tokenizer for C-like languages. `php` adds $variables and # comments,
 * JavaScript gets template strings and regex literals.
 */
function pushCode(out, s, lang = 'js') {
  const php = lang === 'php';
  const kw = php ? PHP_KW : JS_KW;
  const re = php
    ? /(\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\n]*|#(?!\[)[^\n]*)|("(?:\\[\s\S]|[^"\\])*"?|'(?:\\[\s\S]|[^'\\])*'?)|(\$[A-Za-z_]\w*)|(\b\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?\b|\b0[xX][\da-fA-F]+\b)|([A-Za-z_]\w*)/g
    : /(\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\n]*|<!--[^\n]*)|("(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|`(?:\\[\s\S]|[^`\\])*`?)|(\/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n[])+\/[dgimsuyv]*)|(\b\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?n?\b|\b0[xXbBoO][\da-fA-F_]+n?\b)|([A-Za-z_$][\w$]*)/g;
  let last = 0;
  let prevSig = ''; // last significant character, decides whether "/" starts a regex
  let m;
  while ((m = re.exec(s))) {
    const between = s.slice(last, m.index);
    if (between) {
      out.push(['tk-code', between]);
      const t = between.trim();
      if (t) prevSig = t[t.length - 1];
    }
    if (m[1]) out.push(['tk-comment', m[1]]);
    else if (m[2]) {
      out.push(['tk-str', m[2]]);
      prevSig = 'a';
    } else if (php && m[3]) {
      out.push(['tk-var', m[3]]);
      prevSig = 'a';
    } else if (!php && m[3]) {
      // a "/" after a value is division, not a regex literal
      if (prevSig && /[\w)\]$]/.test(prevSig)) {
        out.push(['tk-code', '/']);
        re.lastIndex = m.index + 1;
        prevSig = '/';
        last = re.lastIndex;
        continue;
      }
      out.push(['tk-re', m[3]]);
      prevSig = 'a';
    } else if (m[4]) {
      out.push(['tk-num', m[4]]);
      prevSig = '0';
    } else {
      const w = m[5];
      const next = s.slice(re.lastIndex).match(/^\s*(\(?)/)[1];
      if (kw.has(php ? w.toLowerCase() : w)) {
        out.push(['tk-kw', w]);
        // after these keywords an expression starts, so "/" begins a regex literal
        prevSig = REGEX_AFTER_KW.has(w) ? '(' : 'a';
      } else {
        out.push([CODE_LIT.has(w) ? 'tk-jlit' : next ? 'tk-fn' : 'tk-code', w]);
        prevSig = 'a';
      }
    }
    last = re.lastIndex;
  }
  if (last < s.length) out.push(['tk-code', s.slice(last)]);
}
const REGEX_AFTER_KW = new Set(['return', 'typeof', 'case', 'in', 'of', 'yield', 'await', 'delete', 'void', 'instanceof', 'new', 'else', 'do', 'throw']);

// ---------------------------------------------------------------- YAML (check files)
function pushYaml(out, s) {
  const lines = s.split('\n');
  lines.forEach((line, i) => {
    if (i) out.push([null, '\n']);
    let rest = line;
    const m = /^(\s*)(-\s+)?([A-Za-z_$][\w.$-]*)(\s*:)(?=\s|$)/.exec(rest);
    if (/^\s*#/.test(rest)) return out.push(['tk-comment', rest]);
    if (m) {
      if (m[1]) out.push([null, m[1]]);
      if (m[2]) out.push(['tk-code', m[2]]);
      out.push(['tk-prop', m[3]], ['tk-code', m[4]]);
      rest = rest.slice(m[0].length);
    } else {
      const d = /^(\s*)(-\s+)/.exec(rest);
      if (d) {
        out.push([null, d[1]], ['tk-code', d[2]]);
        rest = rest.slice(d[0].length);
      }
    }
    // value: quoted strings, comments, literals, numbers
    const re = /("(?:\\.|[^"\\])*"?|'(?:''|[^'])*'?)|(\s#.*$)|\b(true|false|null|yes|no)\b|(-?\b\d+(?:\.\d+)?\b)|([|>][-+]?\s*$)|(\{\{[^}]*\}\})/g;
    let last = 0;
    let mm;
    while ((mm = re.exec(rest))) {
      if (mm.index > last) out.push(['tk-text', rest.slice(last, mm.index)]);
      const cls = mm[1] ? 'tk-str' : mm[2] ? 'tk-comment' : mm[3] ? 'tk-jlit' : mm[4] ? 'tk-num' : mm[5] ? 'tk-kw' : 'tk-var';
      out.push([cls, mm[0]]);
      last = re.lastIndex;
      if (!mm[0]) re.lastIndex++;
    }
    if (last < rest.length) out.push(['tk-text', rest.slice(last)]);
  });
}

// ---------------------------------------------------------------- CSS
function pushCss(out, s) {
  // segments end at { ; } — a segment ending in "{" is a selector (or @rule), otherwise property: value
  const re = /(\/\*[\s\S]*?(?:\*\/|$))|("(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?)|([{};])/g;
  let depth = 0;
  let seg = [];
  const flush = (end) => {
    if (!seg.length) return;
    const text = seg.map((p) => p[1]).join('');
    if (end === '{' || (depth === 0 && end !== ';')) {
      // selector / @rule: keep comments and strings as they are
      for (const [c, t] of seg) out.push([c || (/^\s*@/.test(text) ? 'tk-kw' : 'tk-sel'), t]);
    } else {
      let inValue = false;
      for (const [c, t] of seg) {
        if (c) { out.push([c, t]); continue; }
        if (inValue) { pushCssValue(out, t); continue; }
        const colon = t.indexOf(':');
        if (colon === -1) { out.push(['tk-prop', t]); continue; }
        out.push(['tk-prop', t.slice(0, colon)], ['tk-code', ':']);
        pushCssValue(out, t.slice(colon + 1));
        inValue = true;
      }
    }
    seg = [];
  };
  let last = 0;
  let m;
  while ((m = re.exec(s))) {
    if (m.index > last) seg.push([null, s.slice(last, m.index)]);
    if (m[1]) seg.push(['tk-comment', m[1]]);
    else if (m[2]) seg.push(['tk-str', m[2]]);
    else {
      flush(m[3]);
      out.push(['tk-code', m[3]]);
      if (m[3] === '{') depth++;
      else if (m[3] === '}') depth = Math.max(0, depth - 1);
    }
    last = re.lastIndex;
  }
  if (last < s.length) seg.push([null, s.slice(last)]);
  flush('');
}

function pushCssValue(out, v) {
  const re = /(#[\da-fA-F]{3,8}\b)|(-?\d*\.?\d+(?:%|[a-zA-Z]+)?)|(!important)|([\w-]+(?=\())/g;
  let last = 0;
  let m;
  while ((m = re.exec(v))) {
    if (m.index > last) out.push(['tk-cssval', v.slice(last, m.index)]);
    if (m[1] || m[2]) out.push(['tk-num', m[0]]);
    else if (m[3]) out.push(['tk-kw', m[0]]);
    else out.push(['tk-fn', m[0]]);
    last = re.lastIndex;
  }
  if (last < v.length) out.push(['tk-cssval', v.slice(last)]);
}

// ---------------------------------------------------------------- markup (HTML / XML / PHP)
function pushMarkup(out, s, { embedded = true } = {}) {
  const re = /(<!--[\s\S]*?(?:-->|$))|(<\/?|<!)([A-Za-z][\w:.-]*)([^<>]*?)(\/?>)/g;
  let last = 0;
  let m;
  while ((m = re.exec(s))) {
    if (m.index > last) out.push(['tk-text', s.slice(last, m.index)]);
    if (m[1]) out.push(['tk-comment', m[1]]);
    else {
      out.push(['tk-tagp', m[2]], ['tk-tag', m[3]]);
      pushAttrs(out, m[4]);
      out.push(['tk-tagp', m[5]]);
      // <script> / <style> contents are coloured as JavaScript / CSS
      const tag = m[3].toLowerCase();
      if (embedded && m[2] === '<' && m[5] === '>' && (tag === 'script' || tag === 'style')) {
        const close = s.toLowerCase().indexOf('</' + tag, re.lastIndex);
        const end = close === -1 ? s.length : close;
        const content = s.slice(re.lastIndex, end);
        if (content) {
          const type = (/\btype\s*=\s*["']?([^"'\s>]+)/i.exec(m[4]) || [])[1] || '';
          if (tag === 'style') pushCss(out, content);
          else if (/json/i.test(type)) pushJson(out, content);
          else if (!type || /javascript|ecmascript|module|babel|jsx/i.test(type)) pushCode(out, content, 'js');
          else out.push(['tk-text', content]);
        }
        re.lastIndex = end;
      }
    }
    last = re.lastIndex;
  }
  if (last < s.length) out.push(['tk-text', s.slice(last)]);
}

/** PHP source: <?php … ?> / <?= … ?> blocks as PHP, everything around them as HTML. */
function pushPhp(out, s) {
  const re = /<\?(?:php\b|=)?([\s\S]*?)(\?>|$)/g;
  let last = 0;
  let m;
  while ((m = re.exec(s))) {
    if (!m[0]) { re.lastIndex++; continue; }
    if (m.index > last) pushMarkup(out, s.slice(last, m.index));
    const open = m[0].slice(0, m[0].length - m[1].length - m[2].length);
    out.push(['tk-kw', open]);
    pushCode(out, m[1], 'php');
    if (m[2]) out.push(['tk-kw', m[2]]);
    last = re.lastIndex;
    if (re.lastIndex >= s.length) break;
  }
  if (last < s.length) pushMarkup(out, s.slice(last));
}

function pushMultipart(out, body) {
  // part headers coloured like message headers, field names like parameters
  body.split('\n').forEach((line, i) => {
    if (i) out.push([null, '\n']);
    if (/^--/.test(line)) out.push(['tk-boundary', line]);
    else if (/^[A-Za-z][\w-]*:\s/.test(line)) {
      const c = line.indexOf(':');
      out.push(['tk-hname', line.slice(0, c + 1)]);
      const v = line.slice(c + 1);
      const re = /(\b[\w-]+)(=)("[^"]*"|[^;\s]*)/g;
      let last = 0;
      let m;
      while ((m = re.exec(v))) {
        if (m.index > last) out.push(['tk-hval', v.slice(last, m.index)]);
        out.push(['tk-pkey', m[1]], ['tk-peq', m[2]], ['tk-pval', m[3]]);
        last = re.lastIndex;
      }
      if (last < v.length) out.push(['tk-hval', v.slice(last)]);
    } else out.push([null, line]);
  });
}

/** Body languages offered in the viewer's language menu. */
export const LANGS = [
  ['auto', 'Auto'], ['html', 'HTML'], ['xml', 'XML'], ['json', 'JSON'], ['js', 'JavaScript'],
  ['css', 'CSS'], ['php', 'PHP'], ['form', 'URL-encoded'], ['plain', 'Plain text'],
];

/** Guesses the body language from Content-Type and the content itself. */
export function detectLang(body, head) {
  const ct = ((/^content-type:\s*(.*)$/im.exec(head) || [])[1] || '').toLowerCase();
  const t = body.trimStart();
  if (ct.includes('multipart/')) return 'multipart';
  if (/<\?php\b/i.test(body.slice(0, 200_000))) return 'php';
  if (ct.includes('json') || ((!ct || ct.includes('text/plain')) && (t[0] === '{' || t[0] === '['))) return 'json';
  if (/javascript|ecmascript/.test(ct)) return 'js';
  if (ct.includes('css')) return 'css';
  if (/html/.test(ct)) return 'html';
  if (/xml|svg/.test(ct)) return 'xml';
  if (t[0] === '{' || t[0] === '[') return 'json';
  if (t[0] === '<') return /^<\?xml/i.test(t) ? 'xml' : 'html';
  if (ct.includes('x-www-form-urlencoded')) return 'form';
  return 'auto-text';
}

function pushBody(out, body, head, lang = 'auto') {
  if (!body) return;
  if (body.length > BODY_LIMIT) return out.push([null, body]);
  const l = lang === 'auto' ? detectLang(body, head) : lang;
  if (l === 'plain') return out.push([null, body]);
  if (l === 'multipart') return pushMultipart(out, body);
  if (l === 'json') return pushJson(out, body);
  if (l === 'html') return pushMarkup(out, body);
  if (l === 'xml') return pushMarkup(out, body, { embedded: false });
  if (l === 'js') return pushCode(out, body, 'js');
  if (l === 'css') return pushCss(out, body);
  if (l === 'php') return pushPhp(out, body);
  if (l === 'form') {
    const trail = /\s*$/.exec(body)[0];
    pushParams(out, body.slice(0, body.length - trail.length));
    if (trail) out.push([null, trail]);
    return;
  }
  const oneLine = !body.trim().includes('\n');
  if (oneLine && /^[^\s=&]+=[^\s]*(&[^\s=&]+=?[^\s&]*)*\s*$/.test(body)) {
    const trail = /\s*$/.exec(body)[0];
    pushParams(out, body.slice(0, body.length - trail.length));
    if (trail) out.push([null, trail]);
    return;
  }
  out.push([null, body]);
}

/** Tokenizes a full HTTP message (request or response); `lang` overrides the body language. */
export function tokenizeHttp(text, lang = 'auto') {
  const out = [];
  const sep = text.indexOf('\n\n');
  const head = sep === -1 ? text : text.slice(0, sep);
  head.split('\n').forEach((line, i) => {
    if (i) out.push([null, '\n']);
    if (i === 0) (/^HTTP\/[\d.]+\s/.test(line) ? pushStatusLine : pushRequestLine)(out, line);
    else pushHeader(out, line);
  });
  if (sep !== -1) {
    out.push([null, '\n\n']);
    pushBody(out, text.slice(sep + 2), head, lang);
  }
  return out;
}

/** Tokenizes a bare document (no HTTP head) in the given language. */
export function tokenizeBody(text, lang = 'auto', head = '') {
  const out = [];
  pushBody(out, text, head, lang);
  return out;
}

// ---------------------------------------------------------------------------- rendering
function render(tokens, ranges) {
  let html = '';
  if (!ranges || !ranges.length) {
    for (const [cls, t] of tokens) html += cls ? `<span class="${cls}">${esc(t)}</span>` : esc(t);
    return html;
  }
  // overlay §payload§ ranges: split tokens at range boundaries and add the marker class
  let pos = 0;
  let r = 0;
  for (const [cls, t] of tokens) {
    let i = 0;
    while (i < t.length) {
      while (r < ranges.length && ranges[r][1] <= pos + i) r++;
      const inRange = r < ranges.length && ranges[r][0] <= pos + i;
      const end = r >= ranges.length ? t.length : Math.min(t.length, (inRange ? ranges[r][1] : ranges[r][0]) - pos);
      const piece = t.slice(i, end);
      const c = [cls, inRange ? 'tk-marker' : null].filter(Boolean).join(' ');
      html += c ? `<span class="${c}">${esc(piece)}</span>` : esc(piece);
      i = end;
    }
    pos += t.length;
  }
  return html;
}

const MARKER = '§'; // §
const MARKER_RE = new RegExp(`${MARKER}[^${MARKER}]*${MARKER}`, 'g');

function markerRanges(text) {
  const out = [];
  let m;
  MARKER_RE.lastIndex = 0;
  while ((m = MARKER_RE.exec(text))) out.push([m.index, m.index + m[0].length]);
  return out;
}

export function highlightHttp(text, lang = 'auto') {
  return render(tokenizeHttp(text, lang));
}

/** Intruder template: full HTTP colouring with the §payload§ positions highlighted on top. */
export function highlightMarkers(text, lang = 'auto') {
  return render(tokenizeHttp(text, lang), markerRanges(text));
}

/** Source code without an HTTP head: 'js' | 'yaml' | 'css' | 'json' | 'html'. */
export function highlightCode(s, lang) {
  const out = [];
  if (lang === 'yaml') pushYaml(out, s);
  else if (lang === 'js') pushCode(out, s, 'js');
  else if (lang === 'css') pushCss(out, s);
  else if (lang === 'json') pushJson(out, s);
  else if (lang === 'html') pushMarkup(out, s);
  else if (lang === 'xml') pushMarkup(out, s, { embedded: false });
  else out.push([null, s]);
  return render(out);
}

export function highlightJson(s) {
  const out = [];
  pushJson(out, s);
  return render(out);
}

export function highlightMarkup(s) {
  const out = [];
  pushMarkup(out, s);
  return render(out);
}

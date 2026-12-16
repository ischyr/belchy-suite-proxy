// Mirrors src-tauri/src/scope.rs so the UI can filter without a round-trip.
function norm(p) {
  p = p.trim().toLowerCase();
  const i = p.indexOf('://');
  if (i >= 0) p = p.slice(i + 3);
  p = p.split('/')[0];
  if (!p.startsWith('[')) p = p.replace(/:\d+$/, '');
  return p;
}

function toRegex(glob) {
  const body = glob
    .split('')
    .map((c) => (c === '*' ? '.*' : c === '?' ? '.' : c.replace(/[.+^${}()|[\]\\]/g, '\\$&')))
    .join('');
  return new RegExp('^' + body + '$');
}

let cacheKey = null;
let compiled = [];

export function inScope(patterns, host) {
  if (!patterns || !patterns.length) return true;
  const key = patterns.join('\n');
  if (key !== cacheKey) {
    cacheKey = key;
    compiled = patterns
      .map((p) => p.trim())
      .filter(Boolean)
      .map((p) => {
        const ex = p[0] === '!' || p[0] === '-';
        return { ex, re: toRegex(norm(ex ? p.slice(1) : p)) };
      });
  }
  host = (host || '').toLowerCase();
  let includes = 0;
  let hit = false;
  for (const c of compiled) {
    if (c.ex) {
      if (c.re.test(host)) return false;
    } else {
      includes++;
      if (c.re.test(host)) hit = true;
    }
  }
  return includes === 0 || hit;
}

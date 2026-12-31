// Word or character differences inside two strings (Comparer).
const tokenize = (s, g) => (g === 'chars' ? [...s] : (s.match(/(\s+|\w+|[^\w\s])/g) || []));

/** LCS token diff → [{t:'eq'|'del'|'ins', v}], or null when it would take too long. */
export function tokenDiff(aStr, bStr, gran) {
  const A = tokenize(aStr, gran), B = tokenize(bStr, gran);
  if (A.length * B.length > 60000) return null; // too big: fall back to whole-line highlight
  const n = A.length, m = B.length;
  const dp = Array.from({ length: n + 1 }, () => new Int32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = A[i] === B[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
  const ops = [];
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (A[i] === B[j]) { ops.push({ t: 'eq', v: A[i] }); i++; j++; }
    else if (dp[i + 1][j] >= dp[i][j + 1]) { ops.push({ t: 'del', v: A[i++] }); }
    else { ops.push({ t: 'ins', v: B[j++] }); }
  }
  while (i < n) ops.push({ t: 'del', v: A[i++] });
  while (j < m) ops.push({ t: 'ins', v: B[j++] });
  return ops;
}

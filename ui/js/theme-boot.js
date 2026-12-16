// Loaded synchronously in <head>: applies the saved theme before the first paint (no flash).
(function () {
  var t = 'dark';
  try {
    var p = localStorage.getItem('belchy.theme') || 'dark';
    t = p === 'system' ? (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark') : p;
  } catch (e) {
    /* storage unavailable → dark */
  }
  document.documentElement.setAttribute('data-theme', t === 'light' ? 'light' : 'dark');
})();

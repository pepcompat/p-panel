// Apply the saved or system theme before first paint (no flash). Keep in sync with src/lib/theme.ts.
(function () {
  var t = null;
  try {
    t = localStorage.getItem('ppanel-site-theme');
  } catch {
    t = null;
  }
  if (t !== 'light' && t !== 'dark') {
    t = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  document.documentElement.setAttribute('data-theme', t);
})();

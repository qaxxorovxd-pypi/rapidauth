// Apply the saved theme before the first paint. Storage may be unavailable.
(() => {
  let theme = 'light';
  try { theme = localStorage.getItem('rapidauth-theme') || theme; } catch (_) {}
  document.documentElement.dataset.theme = theme === 'dark' ? 'dark' : 'light';
})();

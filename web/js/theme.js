// Classic script in <head>: sets the theme before first paint so there is no flash.
(function () {
  var KEY = 'cloudwatch.theme', root = document.documentElement, saved = null;
  try { saved = localStorage.getItem(KEY); } catch (e) { /* private mode */ }
  var dark = window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches;
  root.dataset.theme = saved || (dark ? 'dark' : 'light');
  document.addEventListener('DOMContentLoaded', function () {
    var btn = document.getElementById('theme');
    if (!btn) return;
    function sync() {
      var isDark = root.dataset.theme === 'dark';
      btn.setAttribute('aria-pressed', String(isDark));
      btn.setAttribute('aria-label', isDark ? 'Switch to light mode' : 'Switch to dark mode');
    }
    sync();
    btn.addEventListener('click', function () {
      root.classList.add('theme-anim');
      root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem(KEY, root.dataset.theme); } catch (e) { /* ignore */ }
      sync();
      setTimeout(function () { root.classList.remove('theme-anim'); }, 450);
    });
  });
})();

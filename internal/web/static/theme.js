(function () {
  var key = 'hs_theme';
  var root = document.documentElement;
  var stored = null;
  try { stored = localStorage.getItem(key); } catch (e) {}
  var mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  var explicit = stored === 'light' || stored === 'dark';
  var theme = explicit ? stored : (mq && mq.matches ? 'dark' : 'light');
  root.setAttribute('data-theme', theme);

  function label(t) {
    return t === 'dark' ? 'Светлая тема' : 'Тёмная тема';
  }
  function icon(t) {
    return t === 'dark' ? '☀' : '☾';
  }
  function apply(t, persist) {
    theme = t === 'light' ? 'light' : 'dark';
    root.setAttribute('data-theme', theme);
    if (persist) {
      try { localStorage.setItem(key, theme); } catch (e) {}
    }
    var buttons = document.querySelectorAll('[data-theme-toggle]');
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].textContent = icon(theme);
      buttons[i].setAttribute('title', label(theme));
      buttons[i].setAttribute('aria-label', label(theme));
    }
  }
  function bind() {
    var buttons = document.querySelectorAll('[data-theme-toggle]');
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].addEventListener('click', function () {
        apply(theme === 'dark' ? 'light' : 'dark', true);
      });
    }
    apply(theme, false);
  }
  function onSystemChange(e) {
    var saved = null;
    try { saved = localStorage.getItem(key); } catch (err) {}
    if (saved === 'light' || saved === 'dark') return;
    apply(e.matches ? 'dark' : 'light', false);
  }
  if (mq) {
    if (mq.addEventListener) mq.addEventListener('change', onSystemChange);
    else if (mq.addListener) mq.addListener(onSystemChange);
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bind);
  } else {
    bind();
  }
})();

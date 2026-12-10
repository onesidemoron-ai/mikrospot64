(function () {
  var lang = window.hsLang || detect();
  var dict = window.HS_I18N || null;
  var base = window.HS_I18N_BASE || '';
  var started = false;

  function readCookie(name) {
    var parts = String(document.cookie || '').split(';');
    for (var i = 0; i < parts.length; i++) {
      var p = parts[i].trim();
      if (p.indexOf(name + '=') === 0) {
        try { return decodeURIComponent(p.slice(name.length + 1)); } catch (e) { return ''; }
      }
    }
    return '';
  }

  function detect() {
    var q = null;
    try { q = new URLSearchParams(location.search).get('lang'); } catch (e) {}
    var stored = null;
    try { stored = localStorage.getItem('hs_lang'); } catch (e) {}
    var nav = (navigator.language || navigator.userLanguage || 'ru').toLowerCase();
    var v = String(q || stored || readCookie('hs_lang') || nav || 'ru').toLowerCase();
    if (v.length > 2) { v = v.slice(0, 2); }
    return /^[a-z]{2}$/.test(v) ? v : 'ru';
  }

  window.hsLang = lang;

  function t(text) {
    if (!text) { return text; }
    if (dict && Object.prototype.hasOwnProperty.call(dict, text)) { return dict[text]; }
    return text;
  }
  window.hsT = t;

  var prefixes = [
    ['Купон применён: ', 'Coupon applied: '],
    ['Следующее подключение: ', 'Next connection: '],
    ['Осталось ', 'Left '],
    ['Заявка отправлена администратору.', 'The request has been sent to the administrator.']
  ];

  function translateText(text) {
    if (!text || lang === 'ru') { return text; }
    var trimmed = text.trim();
    if (!trimmed) { return text; }
    var out = t(trimmed);
    if (out !== trimmed) { return text.replace(trimmed, out); }
    for (var i = 0; i < prefixes.length; i++) {
      if (trimmed.indexOf(prefixes[i][0]) === 0) {
        return text.replace(prefixes[i][0], prefixes[i][1]);
      }
    }
    if (lang !== 'en') { return text; }
    return text
      .replace(/(\d[\d.,]*)\s*Гбит\/с/g, '$1 Gbps')
      .replace(/(\d[\d.,]*)\s*Мбит\/с/g, '$1 Mbps')
      .replace(/(\d[\d.,]*)\s*Кбит\/с/g, '$1 Kbps')
      .replace(/(\d[\d.,]*)\s*Тб/g, '$1 TB')
      .replace(/(\d[\d.,]*)\s*Гб/g, '$1 GB')
      .replace(/(\d[\d.,]*)\s*Мб/g, '$1 MB')
      .replace(/(\d[\d.,]*)\s*Кб/g, '$1 KB')
      .replace(/(\d[\d.,]*)\s*Б/g, '$1 B')
      .replace(/(\d[\d.,]*)\s*мин/g, '$1 min')
      .replace(/(\d[\d.,]*)\s*ч/g, '$1 h')
      .replace(/(\d[\d.,]*)\s*д/g, '$1 d')
      .replace(/(\d[\d.,]*)\s*сек/g, '$1 sec')
      .replace(/время по факту/g, 'active time only')
      .replace(/затем/g, 'then')
      .replace(/без лимита/g, 'unlimited')
      .replace(/без ограничения/g, 'unlimited')
      .replace(/исчерпан/g, 'exhausted')
      .replace(/отключение/g, 'disconnect')
      .replace(/до (\d)/g, 'up to $1')
      .replace(/ на (\d)/g, ' at $1');
  }

  var SKIP = { SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, TEXTAREA: 1 };

  function translateAttrs(el) {
    if (!el || el.nodeType !== 1) { return; }
    var names = ['placeholder', 'title', 'aria-label', 'alt'];
    for (var i = 0; i < names.length; i++) {
      var name = names[i];
      if (!el.hasAttribute(name)) { continue; }
      var v = el.getAttribute(name);
      var out = translateText(v);
      if (out !== v) { el.setAttribute(name, out); }
    }
  }

  function translateRoot(root) {
    if (lang === 'ru' || !root) { return; }
    if (root.nodeType === 3) {
      var v = translateText(root.nodeValue);
      if (v !== root.nodeValue) { root.nodeValue = v; }
      return;
    }
    if (root.nodeType !== 1 && root.nodeType !== 9) { return; }
    var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode: function (node) {
        var p = node.parentNode;
        if (!p || SKIP[p.nodeName]) { return NodeFilter.FILTER_REJECT; }
        return NodeFilter.FILTER_ACCEPT;
      }
    });
    var nodes = [];
    while (walker.nextNode()) { nodes.push(walker.currentNode); }
    for (var i = 0; i < nodes.length; i++) {
      var nv = translateText(nodes[i].nodeValue);
      if (nv !== nodes[i].nodeValue) { nodes[i].nodeValue = nv; }
    }
    var els = root.querySelectorAll ? root.querySelectorAll('[placeholder],[title],[aria-label],[alt]') : [];
    for (var j = 0; j < els.length; j++) { translateAttrs(els[j]); }
    if (root.nodeType === 1) { translateAttrs(root); }
  }

  function bindSwitcher() {
    var buttons = document.querySelectorAll('[data-lang]');
    for (var i = 0; i < buttons.length; i++) {
      var code = buttons[i].getAttribute('data-lang');
      if (code === lang) { buttons[i].classList.add('active'); }
      buttons[i].addEventListener('click', function () {
        var next = this.getAttribute('data-lang');
        if (!next || next === lang) { return; }
        try { localStorage.setItem('hs_lang', next); } catch (e) {}
        document.cookie = 'hs_lang=' + encodeURIComponent(next) + '; path=/; max-age=31536000; samesite=lax';
        location.reload();
      });
    }
  }

  function start() {
    if (started) { return; }
    started = true;
    bindSwitcher();
    if (lang === 'ru') { return; }
    document.documentElement.lang = lang;
    translateRoot(document.body);
    if (document.title) {
      var parts = document.title.split(' — ');
      document.title = translateText(parts[0]) + (parts.length > 1 ? ' — ' + parts.slice(1).join(' — ') : '');
    }
    var observer = new MutationObserver(function (mutations) {
      for (var i = 0; i < mutations.length; i++) {
        var m = mutations[i];
        if (m.type === 'attributes') {
          translateAttrs(m.target);
          continue;
        }
        if (m.type === 'characterData') {
          var v = translateText(m.target.nodeValue);
          if (v !== m.target.nodeValue) { m.target.nodeValue = v; }
          continue;
        }
        for (var j = 0; j < m.addedNodes.length; j++) {
          translateRoot(m.addedNodes[j]);
        }
      }
    });
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
      characterData: true,
      attributes: true,
      attributeFilter: ['title', 'aria-label', 'placeholder', 'alt']
    });
  }

  function load() {
    if (dict || lang === 'ru') { start(); return; }
    fetch(base + '/locales/' + encodeURIComponent(lang) + '.json', { credentials: 'omit' })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (j) {
        if (!j) { lang = 'ru'; start(); return; }
        dict = j;
        window.HS_I18N = j;
        start();
      })
      .catch(function () { start(); });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', load);
  } else {
    load();
  }
})();

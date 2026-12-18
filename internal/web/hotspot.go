package web

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"hotspot/internal/model"
	"hotspot/internal/security"
)

const hotspotLoginFile = "login.html"

// hotspotGeneratedFiles are the RouterOS HotSpot pages that the admin can
// generate. They share one visual language with the portal.
var hotspotGeneratedFiles = []string{
	"login.html",
	"status.html",
	"error.html",
	"alogin.html",
	"rlogin.html",
	"redirect.html",
	"radvert.html",
	"logout.html",
}

const hotspotTemplatesSubdir = "templates"
const hotspotTemplateMetaFile = "template.json"

const routerOSCSS = `:root{--bg:#f4f6f8;--card:#fff;--ink:#1f2937;--muted:#667085;--line:#d9dee5;--brand:#1f6feb;--brand-ink:#fff;--ghost:#eef1f5;--ghost-ink:#344054;--ok-bg:#e9f5ec;--ok-ink:#1a7f37;--info-bg:#e8f0fe;--info-ink:#1f6feb;--warn-bg:#fff7ed;--warn-ink:#9a3412;--shadow:0 1px 1px rgba(16,24,40,.03)}
html[data-theme="dark"]{color-scheme:dark;--bg:#0d1117;--card:#161b22;--ink:#e6edf3;--muted:#8b949e;--line:#30363d;--brand:#58a6ff;--brand-ink:#0d1117;--ghost:#21262d;--ghost-ink:#c9d1d9;--ok-bg:#12261a;--ok-ink:#7ee2a8;--info-bg:#1f6feb26;--info-ink:#9ecbff;--warn-bg:#2a2110;--warn-ink:#fde68a;--shadow:none}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;background:var(--bg);color:var(--ink);font:14px/1.5 "Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif}
.box{width:100%;max-width:420px;background:var(--card);border:1px solid var(--line);border-top:3px solid var(--brand);border-radius:8px;padding:22px;box-shadow:var(--shadow)}
.mark{display:none}
h1{margin:0 0 6px;font-size:20px;line-height:1.3}
.lead{margin:0 0 10px;color:var(--muted);font-size:14px}
.kv{display:grid;gap:4px;margin:16px 0}
.kv>div{display:flex;justify-content:space-between;align-items:baseline;gap:12px;padding:6px 0;border-bottom:1px solid var(--line)}
.kv>div:last-child{border-bottom:0}
.kv span{color:var(--muted)}
.kv b{text-align:right;word-break:break-word;font-weight:600}
.btn{display:block;width:100%;margin-top:10px;padding:10px 14px;border-radius:6px;background:var(--brand);color:var(--brand-ink);text-decoration:none;font-weight:600;font-size:14px;text-align:center}
.btn.ghost{background:var(--ghost);color:var(--ghost-ink)}
.hint{margin-top:12px;font-size:12px;color:var(--muted);word-break:break-word}
.hint a{color:var(--brand)}
.notice{margin:12px 0 0;padding:9px 11px;border-radius:6px;background:var(--warn-bg);color:var(--warn-ink);font-size:13px}
.ads{display:grid;gap:10px;margin:16px 0}
.ad{display:block;border:1px solid var(--line);border-radius:6px;overflow:hidden;background:var(--card);text-decoration:none;color:inherit}
.ad img{display:block;width:100%;height:auto}
.ad b{display:block;padding:8px 10px 0;font-size:13px}
.ad span{display:block;padding:2px 10px 10px;color:var(--muted);font-size:12px}
.theme-toggle{position:fixed;top:12px;right:12px;width:32px;height:32px;border-radius:6px;border:1px solid var(--line);background:var(--card);color:var(--ink);font-size:15px;line-height:1;cursor:pointer;display:grid;place-items:center;z-index:10}
.theme-toggle:hover{background:var(--ghost)}
.lang-switch{position:fixed;top:12px;left:12px;display:inline-flex;border:1px solid var(--line);border-radius:6px;overflow:hidden;background:var(--card);z-index:10}
.lang-switch button{border:0;background:transparent;color:var(--muted);font:600 11px/1 "Segoe UI",system-ui,sans-serif;padding:8px 8px;cursor:pointer}
.lang-switch button+button{border-left:1px solid var(--line)}
.lang-switch button.active{background:var(--ghost);color:var(--ink)}`

const routerOSThemeScript = `<script>
(function () {
  var key = 'hs_theme';
  var root = document.documentElement;
  var stored = null;
  try { stored = localStorage.getItem(key); } catch (e) {}
  var mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  var theme = (stored === 'light' || stored === 'dark') ? stored : (mq && mq.matches ? 'dark' : 'light');
  root.setAttribute('data-theme', theme);
  function label(t) { return t === 'dark' ? 'Светлая тема' : 'Тёмная тема'; }
  function icon(t) { return t === 'dark' ? '☀' : '☾'; }
  function sync() {
    var b = document.getElementById('theme-toggle');
    if (!b) { return; }
    b.textContent = icon(theme);
    b.setAttribute('title', label(theme));
    b.setAttribute('aria-label', label(theme));
  }
  window.hsToggleTheme = function () {
    theme = theme === 'dark' ? 'light' : 'dark';
    root.setAttribute('data-theme', theme);
    try { localStorage.setItem(key, theme); } catch (e) {}
    sync();
  };
  if (mq) {
    var onChange = function (e) {
      var saved = null;
      try { saved = localStorage.getItem(key); } catch (err) {}
      if (saved === 'light' || saved === 'dark') { return; }
      theme = e.matches ? 'dark' : 'light';
      root.setAttribute('data-theme', theme);
      sync();
    };
    if (mq.addEventListener) { mq.addEventListener('change', onChange); }
    else if (mq.addListener) { mq.addListener(onChange); }
  }
  if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', sync); }
  else { sync(); }
})();
</script>`

var routerOSPageTemplate = template.Must(template.New("routeros-page").Parse(`{{.Prefix}}<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="pragma" content="no-cache">
<meta http-equiv="expires" content="-1">
<title>{{.Title}}</title>
{{.Dispatch}}
{{.Head}}
{{if .PortalBase}}
<script>window.HS_I18N_BASE = {{.PortalBaseJS}};</script>
<script src="{{.PortalBase}}/static/i18n.js?v=2" defer></script>
{{end}}
` + routerOSThemeScript + `
<style>` + routerOSCSS + `</style>
</head>
<body>
<div class="lang-switch" role="group" aria-label="Language">
  <button type="button" data-lang="ru">RU</button>
  <button type="button" data-lang="en">EN</button>
</div>
<button class="theme-toggle" id="theme-toggle" type="button" onclick="hsToggleTheme()" aria-label="Сменить тему">☾</button>
<div class="box">
  <div class="mark {{.IconClass}}">{{.Icon}}</div>
  <h1>{{.Heading}}</h1>
  {{if .Lead}}<p class="lead">{{.Lead}}</p>{{end}}
  {{.Body}}
</div>
{{.Script}}
</body>
</html>
`))

type routerOSPage struct {
	Prefix       template.HTML
	Dispatch     template.HTML
	Title        string
	Icon         string
	IconClass    string
	Heading      string
	Lead         string
	Head         template.HTML
	Body         template.HTML
	Script       template.HTML
	PortalURL    string
	PortalBase   string
	PortalBaseJS template.JS
}

func renderRouterOSPage(page routerOSPage) (string, error) {
	page.PortalBase = strings.TrimSuffix(page.PortalURL, "/portal")
	page.PortalBaseJS = template.JS(jsString(page.PortalBase))
	var b strings.Builder
	if err := routerOSPageTemplate.Execute(&b, page); err != nil {
		return "", err
	}
	return b.String(), nil
}

func jsString(v string) string {
	return `"` + template.JSEscapeString(v) + `"`
}

func htmlText(v string) string {
	return template.HTMLEscapeString(v)
}

func isHotspotPage(name string) bool {
	for _, p := range hotspotGeneratedFiles {
		if p == name {
			return true
		}
	}
	return false
}

func (s *Server) hotspotLoginPath() string {
	return s.hotspotFilePath(hotspotLoginFile)
}

func (s *Server) hotspotFilePath(name string) string {
	dir := strings.TrimSpace(s.cfg.HotspotHTMLDir)
	if dir == "" {
		return ""
	}
	name = strings.TrimSpace(name)
	if name == "" || filepath.Base(name) != name || !strings.HasSuffix(strings.ToLower(name), ".html") {
		name = hotspotLoginFile
	}
	return filepath.Join(dir, name)
}

func (s *Server) hotspotFiles() []string {
	dir := strings.TrimSpace(s.cfg.HotspotHTMLDir)
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".html") {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

func (s *Server) hotspotPortalURL() string {
	base := s.store.GetSetting(model.SettingPortalBaseURL)
	if base == "" {
		base = s.cfg.PortalBaseURL
	}
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		return ""
	}
	if strings.HasSuffix(base, "/portal") {
		return base
	}
	return base + "/portal"
}

// ---------------------------------------------------------------------------
// template variants

type hotspotTemplateMeta struct {
	Name      string `json:"name"`
	CreatedAt int64  `json:"created_at"`
}

type hotspotTemplateInfo struct {
	Slug      string
	Name      string
	Standard  bool
	CreatedAt int64
}

func (s *Server) hotspotTemplatesRoot() string {
	dir := strings.TrimSpace(s.cfg.HotspotHTMLDir)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, hotspotTemplatesSubdir)
}

func validHotspotTemplateSlug(slug string) bool {
	if len(slug) < 3 || len(slug) > 64 {
		return false
	}
	for _, r := range slug {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

func (s *Server) hotspotTemplateDir(slug string) (string, error) {
	root := s.hotspotTemplatesRoot()
	if root == "" {
		return "", fmt.Errorf("каталог HotSpot не задан: укажите HOTSPOT_HTML_DIR")
	}
	if !validHotspotTemplateSlug(slug) {
		return "", fmt.Errorf("некорректный код шаблона")
	}
	return filepath.Join(root, slug), nil
}

func (s *Server) hotspotTemplateFilePath(slug, name string) (string, error) {
	if !isHotspotPage(name) {
		return "", fmt.Errorf("неизвестная страница шаблона")
	}
	dir, err := s.hotspotTemplateDir(slug)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

func readHotspotTemplateMeta(dir string) hotspotTemplateMeta {
	var meta hotspotTemplateMeta
	raw, err := os.ReadFile(filepath.Join(dir, hotspotTemplateMetaFile))
	if err == nil {
		_ = json.Unmarshal(raw, &meta)
	}
	return meta
}

func (s *Server) listHotspotTemplates() []hotspotTemplateInfo {
	out := []hotspotTemplateInfo{{
		Slug:     "standard",
		Name:     "Стандартный (по умолчанию)",
		Standard: true,
	}}
	root := s.hotspotTemplatesRoot()
	if root == "" {
		return out
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.IsDir() || !validHotspotTemplateSlug(e.Name()) {
			continue
		}
		meta := readHotspotTemplateMeta(filepath.Join(root, e.Name()))
		name := strings.TrimSpace(meta.Name)
		if name == "" {
			name = e.Name()
		}
		out = append(out, hotspotTemplateInfo{
			Slug:      e.Name(),
			Name:      name,
			CreatedAt: meta.CreatedAt,
		})
	}
	sort.SliceStable(out[1:], func(i, j int) bool {
		return out[1+i].CreatedAt < out[1+j].CreatedAt
	})
	return out
}

func (s *Server) hotspotTemplateMap() map[string]string {
	out := make(map[string]string)
	pairs := []struct {
		key      string
		platform string
	}{
		{model.SettingHotspotTemplateAndroid, "android"},
		{model.SettingHotspotTemplateIPhone, "iphone"},
		{model.SettingHotspotTemplateApple, "apple"},
		{model.SettingHotspotTemplateWindows, "windows"},
		{model.SettingHotspotTemplateDefault, "default"},
	}
	for _, p := range pairs {
		slug := strings.TrimSpace(s.store.GetSetting(p.key))
		if slug == "" || !validHotspotTemplateSlug(slug) {
			continue
		}
		if dir, err := s.hotspotTemplateDir(slug); err == nil {
			if st, err := os.Stat(dir); err == nil && st.IsDir() {
				out[p.platform] = slug
			}
		}
	}
	return out
}

func (s *Server) hotspotPlatformValues() map[string]string {
	out := make(map[string]string, 5)
	pairs := []struct {
		key      string
		platform string
	}{
		{model.SettingHotspotTemplateAndroid, "android"},
		{model.SettingHotspotTemplateIPhone, "iphone"},
		{model.SettingHotspotTemplateApple, "apple"},
		{model.SettingHotspotTemplateWindows, "windows"},
		{model.SettingHotspotTemplateDefault, "default"},
	}
	for _, p := range pairs {
		out[p.platform] = strings.TrimSpace(s.store.GetSetting(p.key))
	}
	return out
}

func routerOSDispatch(page string, mapping map[string]string) template.HTML {
	if len(mapping) == 0 {
		return ""
	}
	raw, err := json.Marshal(mapping)
	if err != nil {
		return ""
	}
	return template.HTML(`<script>
(function () {
  if (location.pathname.indexOf('/templates/') !== -1) { return; }
  var map = ` + string(raw) + `;
  var ua = navigator.userAgent || '';
  var p = 'default';
  if (/Android/i.test(ua)) { p = 'android'; }
  else if (/iPhone|iPad|iPod/i.test(ua)) { p = 'iphone'; }
  else if (/Windows/i.test(ua)) { p = 'windows'; }
  else if (/Macintosh|Mac OS X/i.test(ua)) { p = 'apple'; }
  var slug = map[p] || map.default || '';
  if (!slug) { return; }
  location.replace('templates/' + encodeURIComponent(slug) + '/' + ` + jsString(page) + ` + location.search);
})();
</script>`)
}

func (s *Server) createHotspotTemplate(name, source string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("укажите название шаблона")
	}
	root := s.hotspotTemplatesRoot()
	if root == "" {
		return "", fmt.Errorf("каталог HotSpot не задан: укажите HOTSPOT_HTML_DIR")
	}
	slug := "tpl_" + security.RandomHex(6)
	dir := filepath.Join(root, slug)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	cleanup := func(err error) (string, error) {
		_ = os.RemoveAll(dir)
		return "", err
	}

	if source == "" || source == "standard" {
		portalURL := s.hotspotPortalURL()
		if portalURL == "" {
			portalURL = strings.TrimRight(strings.TrimSpace(s.cfg.PortalBaseURL), "/")
		}
		if portalURL == "" {
			return cleanup(fmt.Errorf("сначала укажите URL портала"))
		}
		if !strings.HasSuffix(portalURL, "/portal") {
			portalURL += "/portal"
		}
		for _, page := range hotspotGeneratedFiles {
			content, err := s.renderHotspotFileWithMap(page, portalURL, nil)
			if err != nil {
				return cleanup(err)
			}
			if err := os.WriteFile(filepath.Join(dir, page), []byte(content), 0o644); err != nil {
				return cleanup(err)
			}
		}
	} else {
		srcDir, err := s.hotspotTemplateDir(source)
		if err != nil {
			return cleanup(err)
		}
		for _, page := range hotspotGeneratedFiles {
			raw, err := os.ReadFile(filepath.Join(srcDir, page))
			if err != nil {
				return cleanup(fmt.Errorf("в шаблоне нет %s", page))
			}
			if err := os.WriteFile(filepath.Join(dir, page), raw, 0o644); err != nil {
				return cleanup(err)
			}
		}
	}

	meta := hotspotTemplateMeta{Name: name, CreatedAt: time.Now().Unix()}
	raw, _ := json.MarshalIndent(meta, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, hotspotTemplateMetaFile), raw, 0o644); err != nil {
		return cleanup(err)
	}
	return slug, nil
}

func (s *Server) writeStandardHotspotFiles(portalURL string) error {
	mapping := s.hotspotTemplateMap()
	for _, page := range hotspotGeneratedFiles {
		content, err := s.renderHotspotFileWithMap(page, portalURL, mapping)
		if err != nil {
			return err
		}
		if err := s.writeHotspotFile(page, content); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// page builders

func (s *Server) renderHotspotFile(name, portalURL string) (string, error) {
	return s.renderHotspotFileWithMap(name, portalURL, nil)
}

func (s *Server) renderHotspotFileWithMap(name, portalURL string, mapping map[string]string) (string, error) {
	switch name {
	case "login.html":
		return s.renderRouterOSLoginPage(portalURL, routerOSDispatch(name, mapping))
	case "status.html":
		return s.renderRouterOSStatus(portalURL, routerOSDispatch(name, mapping))
	case "error.html":
		return renderRouterOSError(portalURL, routerOSDispatch(name, mapping))
	case "alogin.html":
		return renderRouterOSALogin(portalURL, routerOSDispatch(name, mapping))
	case "rlogin.html":
		return renderRouterOSRLogin(portalURL)
	case "redirect.html":
		return renderRouterOSRedirect(portalURL)
	case "radvert.html":
		return renderRouterOSAdvert(portalURL, routerOSDispatch(name, mapping))
	case "logout.html":
		return renderRouterOSLogout(portalURL, routerOSDispatch(name, mapping))
	default:
		return "", fmt.Errorf("файл %s не генерируется автоматически", name)
	}
}

// renderRouterOSLogin builds the HotSpot login page without a platform
// dispatcher. It is kept as the simple entry point used by tests.
func (s *Server) renderRouterOSLogin(portalURL string) (string, error) {
	return s.renderRouterOSLoginPage(portalURL, "")
}

func (s *Server) renderRouterOSLoginPage(portalURL string, dispatch template.HTML) (string, error) {
	return renderRouterOSPage(routerOSPage{
		Dispatch:  dispatch,
		PortalURL: portalURL,
		Title:     "Подключение к Wi-Fi",
		Icon:      "◉",
		IconClass: "info",
		Heading:   "Подключение к Wi-Fi",
		Body: template.HTML(`<p class="lead" id="status">Перенаправляем на страницу авторизации…</p>
<a class="btn" id="go" href="` + htmlText(portalURL) + `">Перейти к авторизации</a>
<p class="hint">` + htmlText(portalURL) + `</p>
<noscript><p class="notice">Для автоматического перехода включите JavaScript или нажмите кнопку выше.</p></noscript>`),
		Script: template.HTML(`<script>
(function () {
  var linkLogin = "$(link-login-only)";
  var linkOrig = "$(link-orig)";
  var mac = "$(mac)";
  var ip = "$(ip)";
  var portal = ` + jsString(portalURL) + `;
  var target = portal + "?link-login-only=" + encodeURIComponent(linkLogin) +
    "&mac=" + encodeURIComponent(mac) + "&ip=" + encodeURIComponent(ip) +
    "&dst=" + encodeURIComponent(linkOrig);
  var go = document.getElementById("go");
  if (go) { go.href = target; }
  setTimeout(function () { window.location.replace(target); }, 150);
})();
</script>`),
	})
}

// renderRouterOSStatus builds the post-login statistics page. Ads are loaded
// from the portal API, so they stay in sync with the admin ad manager.
func (s *Server) renderRouterOSStatus(portalURL string, dispatch template.HTML) (string, error) {
	base := strings.TrimSuffix(portalURL, "/portal")
	return renderRouterOSPage(routerOSPage{
		Dispatch:  dispatch,
		PortalURL: portalURL,
		Title:     "Доступ к Wi-Fi",
		Icon:      "✓",
		IconClass: "ok",
		Heading:   "Вы подключены",
		Lead:      "Доступ к Wi-Fi активен.",
		Body: template.HTML(`<div class="kv">
  <div><span>Логин</span><b>$(username)</b></div>
  <div><span>Осталось времени</span><b>$(session-time-left)</b></div>
  <div><span>Вход</span><b>$(bytes-in-nice)</b></div>
  <div><span>Выход</span><b>$(bytes-out-nice)</b></div>
  <div><span>Время сессии</span><b>$(uptime)</b></div>
</div>
<div class="ads" id="ads-top"></div>
<a class="btn" href="` + htmlText(portalURL) + `">Тариф и продление</a>
<a class="btn ghost" href="$(link-logout)">Выйти</a>
<div class="ads" id="ads-bottom"></div>
<p class="hint">Если страница не обновилась, откройте <a href="` + htmlText(portalURL) + `">` + htmlText(portalURL) + `</a>.</p>`),
		Script: template.HTML(`<script>
(function () {
  var base = ` + jsString(base) + `;
  function render(el, list) {
    if (!el || !list || !list.length) { return; }
    list.forEach(function (a) {
      var link = document.createElement("a");
      link.className = "ad";
      link.href = base + "/api/v1/ads/click/" + encodeURIComponent(a.id);
      link.target = "_blank";
      link.rel = "noopener";
      if (/^https?:\/\//i.test(String(a.image_url || ''))) {
        var img = document.createElement("img");
        img.src = a.image_url;
        img.alt = "";
        link.appendChild(img);
      }
      var title = document.createElement("b");
      title.textContent = a.title || "";
      link.appendChild(title);
      var text = document.createElement("span");
      text.textContent = a.text || "";
      link.appendChild(text);
      el.appendChild(link);
    });
  }
  function load(slot, id) {
    fetch(base + "/api/v1/ads/slot/" + slot, { credentials: "omit" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (j) { if (j) { render(document.getElementById(id), j.ads); } })
      .catch(function () {});
  }
  load("portal_top", "ads-top");
  load("portal_bottom", "ads-bottom");
})();
</script>`),
	})
}

func renderRouterOSError(portalURL string, dispatch template.HTML) (string, error) {
	return renderRouterOSPage(routerOSPage{
		Dispatch:  dispatch,
		PortalURL: portalURL,
		Title:     "Ошибка подключения",
		Icon:      "!",
		IconClass: "warn",
		Heading:   "Не удалось подключиться",
		Lead:      "Проверьте данные и попробуйте снова.",
		Body: template.HTML(`<p class="notice">$(error)</p>
<a class="btn" href="$(link-login)">Повторить вход</a>
<p class="hint">Страница входа: <a href="$(link-login)">$(link-login)</a></p>`),
	})
}

func renderRouterOSALogin(portalURL string, dispatch template.HTML) (string, error) {
	return renderRouterOSPage(routerOSPage{
		Dispatch:  dispatch,
		PortalURL: portalURL,
		Title:     "Вы вошли",
		Icon:      "✓",
		IconClass: "ok",
		Heading:   "Вы вошли",
		Lead:      "Перенаправляем на запрошенную страницу…",
		Head:      template.HTML(`<meta http-equiv="refresh" content="2; url=$(link-redirect)">`),
		Body: template.HTML(`<a class="btn" href="$(link-redirect)">Продолжить</a>
<p class="hint">Если переход не произошёл, нажмите кнопку выше.</p>`),
		Script: template.HTML(`<script>
(function () {
  var target = unescape("$(link-redirect-esc)");
  $(if popup == 'true')
  try {
    window.open("$(link-status)", "hotspot_status", "toolbar=0,location=0,directories=0,status=0,menubars=0,resizable=1,width=290,height=200");
  } catch (e) {}
  $(endif)
  setTimeout(function () { window.location.replace(target); }, 300);
})();
</script>`),
	})
}

func renderRouterOSRLogin(portalURL string) (string, error) {
	return renderRouterOSPage(routerOSPage{
		Prefix: template.HTML(`$(if http-status == 302)Hotspot login required$(endif)
$(if http-header == "Location")$(link-redirect)$(endif)
`),
		PortalURL: portalURL,
		Title:     "Перенаправление",
		Icon:      "↻",
		IconClass: "info",
		Heading:   "Перенаправление",
		Lead:      "Открываем запрошенную страницу…",
		Head: template.HTML(`<meta http-equiv="refresh" content="0; url=$(link-redirect)">
<!--
<?xml version="1.0" encoding="UTF-8"?>
  <WISPAccessGatewayParam
  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
  xsi:noNamespaceSchemaLocation="http://$(hostname)/xml/WISPAccessGatewayParam.xsd">
    <Redirect>
      <AccessProcedure>1.0</AccessProcedure>
      <AccessLocation>$(location-id)</AccessLocation>
      <LocationName>$(location-name)</LocationName>
      <LoginURL>$(link-login-only)?target=xml</LoginURL>
      <MessageType>100</MessageType>
      <ResponseCode>0</ResponseCode>
    </Redirect>
  </WISPAccessGatewayParam>
-->`),
		Body: template.HTML(`<a class="btn" href="$(link-redirect)">Продолжить</a>`),
	})
}

func renderRouterOSRedirect(portalURL string) (string, error) {
	return renderRouterOSPage(routerOSPage{
		Prefix: template.HTML(`$(if http-status == 302)Hotspot redirect$(endif)
$(if http-header == "Location")$(link-redirect)$(endif)
`),
		PortalURL: portalURL,
		Title:     "Перенаправление",
		Icon:      "↻",
		IconClass: "info",
		Heading:   "Перенаправление",
		Lead:      "Открываем запрошенную страницу…",
		Head:      template.HTML(`<meta http-equiv="refresh" content="0; url=$(link-redirect)">`),
		Body:      template.HTML(`<a class="btn" href="$(link-redirect)">Продолжить</a>`),
	})
}

func renderRouterOSAdvert(portalURL string, dispatch template.HTML) (string, error) {
	return renderRouterOSPage(routerOSPage{
		Dispatch:  dispatch,
		PortalURL: portalURL,
		Title:     "Предложение",
		Icon:      "★",
		IconClass: "info",
		Heading:   "Открываем предложение",
		Lead:      "Сейчас откроется рекламная страница, затем вы вернётесь к своему сайту.",
		Body: template.HTML(`<a class="btn" href="$(link-redirect)" target="hotspot_advert">Открыть предложение</a>
<p class="hint">Если переход не произошёл, нажмите кнопку выше.</p>`),
		Script: template.HTML(`<script>
(function () {
  var popup = null;
  function openOrig() {
    if (popup && window.focus) { popup.focus(); }
    window.location.href = unescape("$(link-orig-esc)");
  }
  function openAd() {
    window.location.href = unescape("$(link-redirect-esc)");
  }
  function openAdvert() {
    if (window.name !== "hotspot_advert") {
      popup = window.open("$(link-redirect)", "hotspot_advert", "");
      setTimeout(openOrig, 1000);
      return;
    }
    setTimeout(openAd, 1000);
  }
  if (document.readyState === "complete") { openAdvert(); }
  else { window.addEventListener("load", openAdvert); }
})();
</script>`),
	})
}

func renderRouterOSLogout(portalURL string, dispatch template.HTML) (string, error) {
	return renderRouterOSPage(routerOSPage{
		Dispatch:  dispatch,
		PortalURL: portalURL,
		Title:     "Вы вышли",
		Icon:      "✓",
		IconClass: "info",
		Heading:   "Вы вышли",
		Lead:      "Доступ к Wi-Fi завершён.",
		Body: template.HTML(`<div class="kv">
  <div><span>Пользователь</span><b>$(username)</b></div>
  <div><span>IP-адрес</span><b>$(ip)</b></div>
  <div><span>MAC-адрес</span><b>$(mac)</b></div>
  <div><span>Время сессии</span><b>$(uptime)</b></div>
  $(if session-time-left)
  <div><span>Осталось времени</span><b>$(session-time-left)</b></div>
  $(endif)
  <div><span>Принято / отдано</span><b>$(bytes-in-nice) / $(bytes-out-nice)</b></div>
</div>
<a class="btn" href="$(link-login)">Войти снова</a>`),
	})
}

// ---------------------------------------------------------------------------
// file helpers

func (s *Server) writeHotspotLogin(content string) error {
	return s.writeHotspotFile(hotspotLoginFile, content)
}

func (s *Server) writeHotspotFile(name, content string) error {
	path := s.hotspotFilePath(name)
	if path == "" {
		return fmt.Errorf("каталог HotSpot не задан: укажите HOTSPOT_HTML_DIR")
	}
	if len(content) > 512*1024 {
		return fmt.Errorf("файл слишком большой")
	}
	if strings.TrimSpace(content) == "" {
		return fmt.Errorf("содержимое %s пустое", name)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return os.WriteFile(path, []byte(content), 0o644)
	}
	return nil
}

// ---------------------------------------------------------------------------
// admin

func (s *Server) adminHotspotTemplate(w http.ResponseWriter, r *http.Request) {
	current := strings.TrimSpace(r.URL.Query().Get("file"))
	if !isHotspotPage(current) {
		current = hotspotLoginFile
	}
	tpl := strings.TrimSpace(r.URL.Query().Get("template"))
	if tpl == "" {
		tpl = "standard"
	}
	tplName := "Стандартный (по умолчанию)"
	standard := tpl == "standard"
	if !standard {
		if _, err := s.hotspotTemplateDir(tpl); err != nil {
			tpl, standard, tplName = "standard", true, "Стандартный (по умолчанию)"
		} else {
			meta := readHotspotTemplateMeta(filepath.Join(s.hotspotTemplatesRoot(), tpl))
			if strings.TrimSpace(meta.Name) != "" {
				tplName = meta.Name
			} else {
				tplName = tpl
			}
		}
	}
	data := map[string]any{
		"Title":               "Шаблоны HotSpot",
		"Page":                "hotspot",
		"HotspotDir":          s.cfg.HotspotHTMLDir,
		"PortalURL":           s.hotspotPortalURL(),
		"Content":             "",
		"CurrentFile":         current,
		"CurrentTemplate":     tpl,
		"CurrentTemplateName": tplName,
		"CurrentStandard":     standard,
		"Templates":           s.listHotspotTemplates(),
		"Generated":           hotspotGeneratedFiles,
		"Platforms":           s.hotspotPlatformValues(),
		"Exists":              false,
	}
	var path string
	if standard {
		path = s.hotspotFilePath(current)
	} else {
		path, _ = s.hotspotTemplateFilePath(tpl, current)
	}
	if path != "" {
		data["LoginPath"] = path
		if raw, err := os.ReadFile(path); err == nil {
			data["Content"] = string(raw)
			data["Exists"] = true
		} else if !os.IsNotExist(err) {
			data["ReadError"] = err.Error()
		}
	}
	s.adminPage(w, r, "admin_hotspot", data)
}

func (s *Server) adminHotspotSave(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/hotspot-template", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	tpl := strings.TrimSpace(r.FormValue("template"))
	if tpl == "" || tpl == "standard" {
		redirectMsg(w, r, "/hotspot-template", "", "Стандартный шаблон нельзя редактировать. Создайте копию.")
		return
	}
	file := strings.TrimSpace(r.FormValue("file"))
	path, err := s.hotspotTemplateFilePath(tpl, file)
	if err != nil {
		redirectMsg(w, r, "/hotspot-template?template="+urlQuery(tpl), "", err.Error())
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		redirectMsg(w, r, "/hotspot-template?template="+urlQuery(tpl)+"&file="+urlQuery(file), "", err.Error())
		return
	}
	content := r.FormValue("content")
	if len(content) > 512*1024 {
		redirectMsg(w, r, "/hotspot-template?template="+urlQuery(tpl)+"&file="+urlQuery(file), "", "Файл слишком большой")
		return
	}
	if strings.TrimSpace(content) == "" {
		redirectMsg(w, r, "/hotspot-template?template="+urlQuery(tpl)+"&file="+urlQuery(file), "", "Содержимое пустое")
		return
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		redirectMsg(w, r, "/hotspot-template?template="+urlQuery(tpl)+"&file="+urlQuery(file), "", err.Error())
		return
	}
	s.audit(r, "hotspot_template.save", tpl+"/"+file)
	redirectMsg(w, r, "/hotspot-template?template="+urlQuery(tpl)+"&file="+urlQuery(file), file+" сохранён", "")
}

func (s *Server) adminHotspotGenerate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/hotspot-template", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	portalURL := strings.TrimRight(strings.TrimSpace(r.FormValue("portal_url")), "/")
	if portalURL == "" {
		portalURL = s.hotspotPortalURL()
	}
	if portalURL == "" {
		redirectMsg(w, r, "/hotspot-template", "", "Укажите URL портала")
		return
	}
	if !strings.HasSuffix(portalURL, "/portal") {
		portalURL += "/portal"
	}
	if err := s.writeStandardHotspotFiles(portalURL); err != nil {
		redirectMsg(w, r, "/hotspot-template", "", err.Error())
		return
	}
	s.audit(r, "hotspot_template.generate", "standard")
	redirectMsg(w, r, "/hotspot-template?template=standard&file=login.html",
		fmt.Sprintf("Сгенерировано страниц: %d", len(hotspotGeneratedFiles)), "")
}

func (s *Server) adminHotspotCreate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/hotspot-template", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	name := strings.TrimSpace(r.FormValue("name"))
	source := strings.TrimSpace(r.FormValue("source"))
	if source == "" {
		source = "standard"
	}
	slug, err := s.createHotspotTemplate(name, source)
	if err != nil {
		redirectMsg(w, r, "/hotspot-template", "", err.Error())
		return
	}
	s.audit(r, "hotspot_template.create", slug)
	redirectMsg(w, r, "/hotspot-template?template="+urlQuery(slug)+"&file=login.html", "Шаблон создан", "")
}

func (s *Server) adminHotspotDelete(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/hotspot-template", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	tpl := strings.TrimSpace(r.FormValue("template"))
	if tpl == "" || tpl == "standard" {
		redirectMsg(w, r, "/hotspot-template", "", "Стандартный шаблон удалить нельзя")
		return
	}
	dir, err := s.hotspotTemplateDir(tpl)
	if err != nil {
		redirectMsg(w, r, "/hotspot-template", "", err.Error())
		return
	}
	if err := os.RemoveAll(dir); err != nil {
		redirectMsg(w, r, "/hotspot-template", "", err.Error())
		return
	}
	keys := []string{
		model.SettingHotspotTemplateAndroid,
		model.SettingHotspotTemplateIPhone,
		model.SettingHotspotTemplateApple,
		model.SettingHotspotTemplateWindows,
		model.SettingHotspotTemplateDefault,
	}
	for _, key := range keys {
		if strings.TrimSpace(s.store.GetSetting(key)) == tpl {
			_ = s.store.SetSetting(key, "")
		}
	}
	if portalURL := s.hotspotPortalURL(); portalURL != "" {
		_ = s.writeStandardHotspotFiles(portalURL)
	}
	s.audit(r, "hotspot_template.delete", tpl)
	redirectMsg(w, r, "/hotspot-template", "Шаблон удалён", "")
}

func (s *Server) adminHotspotPlatforms(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/hotspot-template", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	pairs := []struct {
		key      string
		platform string
	}{
		{model.SettingHotspotTemplateAndroid, "android"},
		{model.SettingHotspotTemplateIPhone, "iphone"},
		{model.SettingHotspotTemplateApple, "apple"},
		{model.SettingHotspotTemplateWindows, "windows"},
		{model.SettingHotspotTemplateDefault, "default"},
	}
	values := make(map[string]string, len(pairs))
	for _, p := range pairs {
		slug := strings.TrimSpace(r.FormValue(p.platform))
		if slug != "" {
			if !validHotspotTemplateSlug(slug) {
				redirectMsg(w, r, "/hotspot-template", "", "Некорректный шаблон для платформы")
				return
			}
			if dir, err := s.hotspotTemplateDir(slug); err != nil {
				redirectMsg(w, r, "/hotspot-template", "", err.Error())
				return
			} else if st, err := os.Stat(dir); err != nil || !st.IsDir() {
				redirectMsg(w, r, "/hotspot-template", "", "Шаблон не найден")
				return
			}
		}
		values[p.key] = slug
	}
	if err := s.store.SetSettings(values); err != nil {
		redirectMsg(w, r, "/hotspot-template", "", err.Error())
		return
	}
	if portalURL := s.hotspotPortalURL(); portalURL != "" {
		if err := s.writeStandardHotspotFiles(portalURL); err != nil {
			redirectMsg(w, r, "/hotspot-template", "", err.Error())
			return
		}
	}
	s.audit(r, "hotspot_template.platforms", "update")
	redirectMsg(w, r, "/hotspot-template", "Выбор шаблонов по платформам сохранён", "")
}

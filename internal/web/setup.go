package web

import (
	"net/http"
	"strings"

	"hotspot/internal/model"
	"hotspot/internal/security"
	"hotspot/internal/store"
)

func (s *Server) setupAvailable() bool {
	return s.store.AdminCount() == 0 && !s.store.SetupComplete()
}

func (s *Server) handleSetupPage(w http.ResponseWriter, r *http.Request) {
	if !s.setupAvailable() {
		http.NotFound(w, r)
		return
	}
	data := s.baseData(r)
	data["Title"] = "Первичная настройка"
	data["SiteNameInput"] = s.store.GetSetting(model.SettingSiteName)
	data["Timezone"] = s.store.GetSetting(model.SettingTimezone)
	data["RadiusSecret"] = s.store.GetRadiusSecret()
	data["PortalBaseURL"] = s.store.GetSetting(model.SettingPortalBaseURL)
	data["SIPNumber"] = s.store.GetSetting(model.SettingSIPNumber)
	data["Error"] = r.URL.Query().Get("err")
	_ = s.render(w, "setup", data)
}

func (s *Server) handleSetupSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.setupAvailable() {
		http.NotFound(w, r)
		return
	}
	if !sameOriginRequest(r) {
		http.Redirect(w, r, "/setup?err="+urlQuery("Недопустимый источник запроса"), http.StatusFound)
		return
	}
	if !s.rateAllow("setup:"+s.clientIP(r), 30, 600) {
		http.Redirect(w, r, "/setup?err="+urlQuery("Слишком много попыток, попробуйте позже"), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/setup?err=bad+form", http.StatusFound)
		return
	}
	login := strings.TrimSpace(r.FormValue("login"))
	password := r.FormValue("password")
	password2 := r.FormValue("password2")
	siteName := strings.TrimSpace(r.FormValue("site_name"))
	timezone := strings.TrimSpace(r.FormValue("timezone"))
	portalURL := strings.TrimRight(strings.TrimSpace(r.FormValue("portal_base_url")), "/")
	sipNumber := strings.TrimSpace(r.FormValue("sip_number"))
	radiusSecret := strings.TrimSpace(r.FormValue("radius_secret"))

	fail := func(msg string) {
		http.Redirect(w, r, "/setup?err="+urlQuery(msg), http.StatusFound)
	}
	if len(login) < 3 {
		fail("Логин администратора должен быть не короче 3 символов")
		return
	}
	if len(password) < 12 {
		fail("Пароль должен быть не короче 12 символов")
		return
	}
	if password != password2 {
		fail("Пароли не совпадают")
		return
	}
	if siteName == "" {
		siteName = s.cfg.SiteName
	}
	if timezone == "" {
		timezone = s.cfg.Timezone
	}
	if radiusSecret == "" {
		radiusSecret = s.cfg.RadiusSecret
	}
	if len(radiusSecret) < 8 {
		fail("RADIUS-секрет должен быть не короче 8 символов")
		return
	}

	if _, err := s.store.CreateAdmin(login, security.HashSecret(password)); err != nil {
		fail("Не удалось создать администратора: логин уже занят")
		return
	}

	settings := map[string]string{
		model.SettingSiteName:      siteName,
		model.SettingTimezone:      timezone,
		model.SettingPortalBaseURL: portalURL,
		model.SettingSIPNumber:     sipNumber,
		"setup_admin":              login,
		"setup_completed_at":       strconvItoa(store.Now()),
	}
	if err := s.store.SetSettings(settings); err != nil {
		s.log.Error("setup settings", "err", err)
		fail("Не удалось сохранить настройки")
		return
	}
	if err := s.store.SetRadiusSecret(radiusSecret); err != nil {
		s.log.Error("setup radius secret", "err", err)
		fail("Не удалось сохранить RADIUS-секрет")
		return
	}
	if err := s.store.SetSetting(model.SettingSetupComplete, "true"); err != nil {
		fail("Не удалось завершить установку")
		return
	}
	s.store.AddAudit(login, "setup.complete", "settings", "", "{}", s.clientIP(r))

	data := s.baseData(r)
	data["Title"] = "Настройка завершена"
	data["AdminLogin"] = login
	data["AdminBase"] = s.cfg.AdminBaseURL
	data["RadiusSecret"] = radiusSecret
	data["SIPNumber"] = sipNumber
	_ = s.render(w, "setup_done", data)
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if !s.store.SetupComplete() && s.store.AdminCount() == 0 {
		http.Redirect(w, r, "/setup", http.StatusFound)
		return
	}
	if _, _, ok := s.currentAdmin(r); ok {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	data := s.baseData(r)
	data["Title"] = "Вход в админку"
	data["Error"] = r.URL.Query().Get("err")
	data["OK"] = r.URL.Query().Get("ok")
	_ = s.render(w, "login", data)
}

func (s *Server) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.loginAllowed(ip) {
		http.Redirect(w, r, "/login?err="+urlQuery("Слишком много попыток, попробуйте позже"), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/login?err="+urlQuery("Некорректная форма"), http.StatusFound)
		return
	}
	login := strings.TrimSpace(r.FormValue("login"))
	password := r.FormValue("password")
	admin, err := s.store.GetAdminByLogin(login)
	if err != nil || admin.Disabled || !security.VerifySecret(admin.PasswordHash, password) {
		s.loginFailed(ip)
		http.Redirect(w, r, "/login?err="+urlQuery("Неверный логин или пароль"), http.StatusFound)
		return
	}
	sessionID, _, err := s.store.CreateAdminSession(admin.ID, 12*3600)
	if err != nil {
		http.Redirect(w, r, "/login?err="+urlQuery("Не удалось создать сессию"), http.StatusFound)
		return
	}
	s.loginSucceeded(ip)
	s.store.AddAudit(admin.Login, "admin.login", admin.ID, "", "{}", ip)
	http.SetCookie(w, &http.Cookie{
		Name:     "hs_admin",
		Value:    sessionID,
		Path:     "/",
		MaxAge:   12 * 3600,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.secureCookies(s.cfg.AdminBaseURL) || r.TLS != nil,
	})
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/login", "", "CSRF-токен неверен")
		return
	}
	if cookie, err := r.Cookie("hs_admin"); err == nil {
		_ = s.store.DeleteAdminSession(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "hs_admin",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.secureCookies(s.cfg.AdminBaseURL) || r.TLS != nil,
	})
	http.Redirect(w, r, "/login?ok="+urlQuery("Вы вышли из системы"), http.StatusFound)
}

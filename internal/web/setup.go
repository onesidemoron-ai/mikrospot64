package web

import (
	"net/http"
	"strings"
	"time"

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
	data["RadiusSecret"] = s.store.GetSetting(model.SettingRadiusSecret)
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
	enableTOTP := r.FormValue("enable_totp") != ""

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

	totpSecret := ""
	if enableTOTP {
		totpSecret = security.NewTOTPSecret()
	}

	admin, err := s.store.CreateAdmin(login, security.HashSecret(password), "")
	if err != nil {
		fail("Не удалось создать администратора: логин уже занят")
		return
	}
	if totpSecret != "" {
		enc, err := security.Encrypt(s.cfg.MasterKey, totpSecret)
		if err == nil {
			_ = s.store.SetAdminTOTP(admin.ID, enc)
		}
	}

	settings := map[string]string{
		model.SettingSiteName:      siteName,
		model.SettingTimezone:      timezone,
		model.SettingPortalBaseURL: portalURL,
		model.SettingSIPNumber:     sipNumber,
		model.SettingRadiusSecret:  radiusSecret,
		"setup_admin":              login,
		"setup_completed_at":       strconvItoa(store.Now()),
	}
	if err := s.store.SetSettings(settings); err != nil {
		s.log.Error("setup settings", "err", err)
		fail("Не удалось сохранить настройки")
		return
	}
	if err := s.store.SetSetting(model.SettingSetupComplete, "true"); err != nil {
		fail("Не удалось завершить установку")
		return
	}
	s.store.AddAudit(login, "setup.complete", "settings", "", "{}", clientIP(r))

	data := s.baseData(r)
	data["Title"] = "Настройка завершена"
	data["AdminLogin"] = login
	data["TOTPSecret"] = totpSecret
	data["TOTPURI"] = ""
	if totpSecret != "" {
		data["TOTPURI"] = security.TOTPURI("MikroSpot64", login, totpSecret)
	}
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
	ip := clientIP(r)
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
	code := strings.TrimSpace(r.FormValue("totp"))
	admin, err := s.store.GetAdminByLogin(login)
	if err != nil || admin.Disabled || !security.VerifySecret(admin.PasswordHash, password) {
		s.loginFailed(ip)
		http.Redirect(w, r, "/login?err="+urlQuery("Неверный логин или пароль"), http.StatusFound)
		return
	}
	if admin.TOTPSecretEnc != "" {
		secret, err := security.Decrypt(s.cfg.MasterKey, admin.TOTPSecretEnc)
		if err != nil || !security.VerifyTOTP(secret, code, time.Now()) {
			s.loginFailed(ip)
			http.Redirect(w, r, "/login?err="+urlQuery("Неверный код двухфакторной аутентификации"), http.StatusFound)
			return
		}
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
		Secure:   s.secureCookies(s.cfg.AdminBaseURL),
	})
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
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
		Secure:   s.secureCookies(s.cfg.AdminBaseURL),
	})
	http.Redirect(w, r, "/login?ok="+urlQuery("Вы вышли из системы"), http.StatusFound)
}

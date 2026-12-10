package web

import (
	"net/http"
	"os"
	"path/filepath"

	"hotspot/internal/tlsutil"
)

func (s *Server) adminTLS(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{
		"Title":    "HTTPS",
		"Page":     "tls",
		"CertFile": s.cfg.TLSCertFile,
		"KeyFile":  s.cfg.TLSKeyFile,
		"HTTPS":    s.cfg.HTTPSAddr,
		"AdminTLS": s.cfg.AdminHTTPSAddr,
	}
	if name, expiry, err := tlsutil.CertInfo(s.cfg.TLSCertFile, s.cfg.TLSKeyFile); err == nil {
		data["CertName"] = name
		data["CertUntil"] = expiry.Unix()
		data["CertOK"] = true
	} else {
		data["CertError"] = err.Error()
	}
	s.adminPage(w, r, "admin_tls", data)
}

func (s *Server) adminTLSSave(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/tls", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	cert := []byte(r.FormValue("cert"))
	key := []byte(r.FormValue("key"))
	if len(cert) == 0 || len(key) == 0 {
		redirectMsg(w, r, "/tls", "", "Вставьте сертификат и приватный ключ в PEM")
		return
	}
	if err := tlsutil.ValidatePair(cert, key); err != nil {
		redirectMsg(w, r, "/tls", "", err.Error())
		return
	}
	if err := os.MkdirAll(filepath.Dir(s.cfg.TLSCertFile), 0o750); err != nil {
		redirectMsg(w, r, "/tls", "", "Не удалось создать каталог")
		return
	}
	if err := os.WriteFile(s.cfg.TLSCertFile, cert, 0o644); err != nil {
		redirectMsg(w, r, "/tls", "", "Не удалось сохранить сертификат")
		return
	}
	if err := os.WriteFile(s.cfg.TLSKeyFile, key, 0o600); err != nil {
		redirectMsg(w, r, "/tls", "", "Не удалось сохранить ключ")
		return
	}
	s.audit(r, "tls.save", "certificate")
	redirectMsg(w, r, "/tls", "Сертификат сохранён. Перезапустите контейнер.", "")
}

func (s *Server) adminTLSGenerate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/tls", "", "CSRF-токен неверен")
		return
	}
	hosts := tlsutil.HostsFromURLs(s.cfg.PortalBaseURL, s.cfg.AdminBaseURL,
		s.store.GetSetting("portal_base_url"))
	if err := tlsutil.GenerateSelfSigned(s.cfg.TLSCertFile, s.cfg.TLSKeyFile, hosts); err != nil {
		redirectMsg(w, r, "/tls", "", "Не удалось создать сертификат: "+err.Error())
		return
	}
	s.audit(r, "tls.generate", "certificate")
	redirectMsg(w, r, "/tls", "Самоподписанный сертификат создан. Перезапустите контейнер.", "")
}

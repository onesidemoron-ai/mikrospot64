package web

import (
	"errors"
	"net"
	"net/http"
	"strings"

	"hotspot/internal/model"
)

// ---------------------------------------------------------------------------
// NAS / branches

func (s *Server) adminNAS(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListNAS(false)
	if err != nil {
		s.adminPage(w, r, "admin_nas", map[string]any{
			"Title": "NAS и филиалы",
			"Page":  "nas",
			"Error": err.Error(),
		})
		return
	}
	s.adminPage(w, r, "admin_nas", map[string]any{
		"Title": "NAS и филиалы",
		"Page":  "nas",
		"NAS":   list,
		"Count": len(list),
	})
}

func (s *Server) adminNASCreate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/nas", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	n, err := nasFromForm(r)
	if err != nil {
		redirectMsg(w, r, "/nas", "", err.Error())
		return
	}
	if err := s.store.CreateNAS(n, strings.TrimSpace(r.FormValue("secret"))); err != nil {
		redirectMsg(w, r, "/nas", "", "Не удалось добавить NAS: "+err.Error())
		return
	}
	s.audit(r, "nas.create", n.Name)
	redirectMsg(w, r, "/nas", "NAS добавлен: "+n.Name, "")
}

func (s *Server) adminNASSave(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/nas", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	id := strings.TrimSpace(r.FormValue("id"))
	old, err := s.store.GetNAS(id)
	if err != nil {
		redirectMsg(w, r, "/nas", "", "NAS не найден")
		return
	}
	n, err := nasFromForm(r)
	if err != nil {
		redirectMsg(w, r, "/nas", "", err.Error())
		return
	}
	n.ID = old.ID
	n.CreatedAt = old.CreatedAt
	n.SecretEnc = old.SecretEnc
	if err := s.store.UpdateNAS(n, strings.TrimSpace(r.FormValue("secret")), r.FormValue("clear_secret") != ""); err != nil {
		redirectMsg(w, r, "/nas", "", "Не удалось сохранить NAS: "+err.Error())
		return
	}
	s.audit(r, "nas.save", n.Name)
	redirectMsg(w, r, "/nas", "NAS сохранён: "+n.Name, "")
}

func (s *Server) adminNASDelete(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/nas", "", "CSRF-токен неверен")
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	n, _ := s.store.GetNAS(id)
	if err := s.store.DeleteNAS(id); err != nil {
		redirectMsg(w, r, "/nas", "", "Не удалось удалить NAS: "+err.Error())
		return
	}
	s.audit(r, "nas.delete", n.Name)
	redirectMsg(w, r, "/nas", "NAS удалён", "")
}

func nasFromForm(r *http.Request) (model.NAS, error) {
	n := model.NAS{
		Name:       strings.TrimSpace(r.FormValue("name")),
		NASCIDR:    strings.TrimSpace(r.FormValue("nas_cidr")),
		ClientCIDR: strings.TrimSpace(r.FormValue("client_cidr")),
		GatewayIP:  strings.TrimSpace(r.FormValue("gateway_ip")),
		LoginURL:   strings.TrimSpace(r.FormValue("login_url")),
		Enabled:    r.FormValue("enabled") != "",
	}
	if n.Name == "" {
		return n, errors.New("Укажите название NAS")
	}
	if n.NASCIDR == "" {
		return n, errors.New("Укажите IP или CIDR NAS")
	}
	if !validIPOrCIDR(n.NASCIDR) {
		return n, errors.New("Неверный IP/CIDR NAS")
	}
	if n.ClientCIDR != "" && !validIPOrCIDR(n.ClientCIDR) {
		return n, errors.New("Неверная сеть клиентов")
	}
	if n.GatewayIP != "" && net.ParseIP(n.GatewayIP) == nil {
		return n, errors.New("Неверный IP шлюза")
	}
	if n.LoginURL != "" && !isHTTPURL(n.LoginURL) {
		return n, errors.New("URL входа должен начинаться с http:// или https://")
	}
	if n.GatewayIP == "" && n.LoginURL == "" {
		return n, errors.New("Укажите IP шлюза или полный URL входа HotSpot")
	}
	return n, nil
}

func validIPOrCIDR(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return true
	}
	if net.ParseIP(v) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(v)
	return err == nil
}

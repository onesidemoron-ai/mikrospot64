package web

import (
	"net/http"
	"strings"

	"hotspot/internal/security"
	"hotspot/internal/store"
)

var adminRoles = []struct {
	Code  string
	Title string
}{
	{"owner", "Владелец — полный доступ, управление администраторами"},
	{"admin", "Администратор — всё, кроме управления администраторами"},
	{"operator", "Оператор — пользователи, сессии, заявки, ваучеры, реклама"},
	{"viewer", "Наблюдатель — только просмотр"},
}

func validAdminRole(role string) bool {
	for _, r := range adminRoles {
		if r.Code == role {
			return true
		}
	}
	return false
}

type adminRow struct {
	store.AdminUser
	Effective map[string]string
	IsSelf    bool
}

func (s *Server) adminAdmins(w http.ResponseWriter, r *http.Request) {
	admins, err := s.store.ListAdmins()
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "internal_error", "Не удалось загрузить администраторов.")
		return
	}
	current, _, _ := s.currentAdmin(r)
	rows := make([]adminRow, 0, len(admins))
	for _, a := range admins {
		rows = append(rows, adminRow{
			AdminUser: a,
			Effective: resolvePermissions(a),
			IsSelf:    a.ID == current.ID,
		})
	}
	s.adminPage(w, r, "admin_admins", map[string]any{
		"Title":    "Администраторы",
		"Page":     "admins",
		"Admins":   rows,
		"Sections": adminSections,
		"Roles":    adminRoles,
	})
}

func (s *Server) adminAdminCreate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/admins", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	login := strings.TrimSpace(r.FormValue("login"))
	password := r.FormValue("password")
	role := strings.TrimSpace(r.FormValue("role"))
	if login == "" || len(password) < 12 {
		redirectMsg(w, r, "/admins", "", "Укажите логин и пароль не короче 12 символов")
		return
	}
	if !validAdminRole(role) {
		redirectMsg(w, r, "/admins", "", "Неизвестная роль")
		return
	}
	if _, err := s.store.GetAdminByLogin(login); err == nil {
		redirectMsg(w, r, "/admins", "", "Администратор с таким логином уже существует")
		return
	}
	if _, err := s.store.CreateAdminAccount(login, security.HashSecret(password), role, nil); err != nil {
		redirectMsg(w, r, "/admins", "", "Не удалось создать администратора: "+err.Error())
		return
	}
	s.audit(r, "admin.create", login)
	redirectMsg(w, r, "/admins", "Администратор создан", "")
}

func (s *Server) adminAdminSave(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/admins", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	id := r.FormValue("id")
	target, err := s.store.GetAdmin(id)
	if err != nil {
		redirectMsg(w, r, "/admins", "", "Администратор не найден")
		return
	}
	current, _, _ := s.currentAdmin(r)
	role := strings.TrimSpace(r.FormValue("role"))
	if !validAdminRole(role) {
		redirectMsg(w, r, "/admins", "", "Неизвестная роль")
		return
	}
	disabled := r.FormValue("disabled") != ""
	if id == current.ID && disabled {
		redirectMsg(w, r, "/admins", "", "Нельзя заблокировать собственную учётную запись")
		return
	}
	if (target.Role == "owner" && role != "owner") || (target.Role == "owner" && disabled) {
		if s.store.CountAdminsByRole("owner") <= 1 {
			redirectMsg(w, r, "/admins", "", "Нельзя убрать последнего владельца системы")
			return
		}
	}
	var perms map[string]string
	if r.FormValue("reset_perms") == "" {
		perms = map[string]string{}
		for _, section := range adminSections {
			level := strings.TrimSpace(r.FormValue("perm_" + section.Code))
			if level != "view" && level != "edit" {
				level = ""
			}
			perms[section.Code] = level
		}
	}
	if err := s.store.UpdateAdminAccess(id, role, perms, disabled); err != nil {
		redirectMsg(w, r, "/admins", "", "Не удалось сохранить администратора: "+err.Error())
		return
	}
	s.audit(r, "admin.update", target.Login)
	redirectMsg(w, r, "/admins", "Права администратора сохранены", "")
}

func (s *Server) adminAdminPassword(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/admins", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	id := r.FormValue("id")
	password := r.FormValue("password")
	password2 := r.FormValue("password2")
	if len(password) < 12 {
		redirectMsg(w, r, "/admins", "", "Пароль должен быть не короче 12 символов")
		return
	}
	if password != password2 {
		redirectMsg(w, r, "/admins", "", "Пароли не совпадают")
		return
	}
	if err := s.store.SetAdminPassword(id, security.HashSecret(password)); err != nil {
		redirectMsg(w, r, "/admins", "", "Не удалось сменить пароль")
		return
	}
	s.audit(r, "admin.password", id)
	redirectMsg(w, r, "/admins", "Пароль изменён", "")
}

func (s *Server) adminAdminDelete(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/admins", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	id := r.FormValue("id")
	current, _, _ := s.currentAdmin(r)
	if id == current.ID {
		redirectMsg(w, r, "/admins", "", "Нельзя удалить собственную учётную запись")
		return
	}
	target, err := s.store.GetAdmin(id)
	if err != nil {
		redirectMsg(w, r, "/admins", "", "Администратор не найден")
		return
	}
	if target.Role == "owner" && s.store.CountAdminsByRole("owner") <= 1 {
		redirectMsg(w, r, "/admins", "", "Нельзя удалить последнего владельца системы")
		return
	}
	if err := s.store.DeleteAdmin(id); err != nil {
		redirectMsg(w, r, "/admins", "", "Не удалось удалить администратора")
		return
	}
	s.audit(r, "admin.delete", target.Login)
	redirectMsg(w, r, "/admins", "Администратор удалён", "")
}

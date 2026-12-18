package web

import (
	"net/http"
	"strings"

	"hotspot/internal/store"
)

// adminSection describes one permission area shown in the administrator editor.
type adminSection struct {
	Code  string
	Title string
}

var adminSections = []adminSection{
	{"dashboard", "Обзор"},
	{"users", "Пользователи"},
	{"sessions", "Сессии"},
	{"pending", "Ожидают"},
	{"plans", "Тарифы"},
	{"vouchers", "Ваучеры"},
	{"coupons", "Купоны"},
	{"orders", "Заказы"},
	{"ads", "Реклама"},
	{"sip", "SIP"},
	{"logs", "Логи"},
	{"reports", "Отчёты"},
	{"netflow", "NetFlow"},
	{"clickhouse", "ClickHouse"},
	{"settings", "Настройки"},
	{"tls", "TLS"},
	{"hotspot", "Шаблон"},
	{"help", "Справка"},
	{"admins", "Администраторы"},
}

func allSectionPermissions(level string) map[string]string {
	out := make(map[string]string, len(adminSections))
	for _, s := range adminSections {
		out[s.Code] = level
	}
	return out
}

// roleDefaultPermissions returns the default access map for a built-in role.
func roleDefaultPermissions(role string) map[string]string {
	switch role {
	case "owner":
		return allSectionPermissions("edit")
	case "admin":
		perms := allSectionPermissions("edit")
		perms["admins"] = ""
		return perms
	case "operator":
		perms := allSectionPermissions("view")
		perms["users"] = "edit"
		perms["sessions"] = "edit"
		perms["pending"] = "edit"
		perms["vouchers"] = "edit"
		perms["ads"] = "edit"
		perms["settings"] = ""
		perms["tls"] = ""
		perms["hotspot"] = ""
		perms["sip"] = ""
		perms["admins"] = ""
		return perms
	case "viewer":
		perms := allSectionPermissions("view")
		perms["admins"] = ""
		perms["settings"] = ""
		perms["tls"] = ""
		perms["sip"] = ""
		return perms
	}
	return map[string]string{}
}

// resolvePermissions combines role defaults with explicit per-admin overrides.
func resolvePermissions(a store.AdminUser) map[string]string {
	if a.Role == "owner" {
		return roleDefaultPermissions("owner")
	}
	out := roleDefaultPermissions(a.Role)
	for code, level := range a.Permissions {
		if _, ok := out[code]; ok {
			if level != "view" && level != "edit" {
				level = ""
			}
			out[code] = level
		}
	}
	if a.Role == "operator" {
		out["sip"] = ""
	}
	return out
}

func permissionAllows(level, need string) bool {
	if need == "edit" {
		return level == "edit"
	}
	return level == "view" || level == "edit"
}

// adminSectionForPath maps an admin URL to a permission section.
func adminSectionForPath(path string) string {
	switch {
	case path == "" || path == "/":
		return "dashboard"
	case strings.HasPrefix(path, "/api/sessions"), strings.HasPrefix(path, "/sessions"):
		return "sessions"
	case strings.HasPrefix(path, "/api/plans"), strings.HasPrefix(path, "/plans"):
		return "plans"
	case strings.HasPrefix(path, "/api/reports"), strings.HasPrefix(path, "/reports"):
		return "reports"
	case strings.HasPrefix(path, "/api/help"), strings.HasPrefix(path, "/help"):
		return "help"
	case strings.HasPrefix(path, "/api/backup"), strings.HasPrefix(path, "/backup"):
		return "settings"
	case strings.HasPrefix(path, "/api/sip-trunks"), strings.HasPrefix(path, "/sip"):
		return "sip"
	case strings.HasPrefix(path, "/users"):
		return "users"
	case strings.HasPrefix(path, "/pending"):
		return "pending"
	case strings.HasPrefix(path, "/vouchers"):
		return "vouchers"
	case strings.HasPrefix(path, "/coupons"):
		return "coupons"
	case strings.HasPrefix(path, "/orders"):
		return "orders"
	case strings.HasPrefix(path, "/ads"):
		return "ads"
	case strings.HasPrefix(path, "/codes"), strings.HasPrefix(path, "/logs"):
		return "logs"
	case strings.HasPrefix(path, "/netflow"):
		return "netflow"
	case strings.HasPrefix(path, "/clickhouse"):
		return "clickhouse"
	case strings.HasPrefix(path, "/settings"), strings.HasPrefix(path, "/nas"):
		return "settings"
	case strings.HasPrefix(path, "/tls"):
		return "tls"
	case strings.HasPrefix(path, "/hotspot-template"), strings.HasPrefix(path, "/hotspot"):
		return "hotspot"
	case strings.HasPrefix(path, "/admins"):
		return "admins"
	}
	return ""
}

// adminAllowed enforces the section permission for a request: reads need view,
// writes need edit.
func (s *Server) adminAllowed(admin store.AdminUser, r *http.Request) bool {
	section := adminSectionForPath(r.URL.Path)
	if admin.Role == "operator" {
		if section == "sip" || r.URL.Path == "/plans/delete" || r.URL.Path == "/users/delete" {
			return false
		}
	}
	if section == "" {
		return false
	}
	need := "view"
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		need = "edit"
	}
	// Backups contain the full database, so even downloads require edit.
	if strings.HasPrefix(r.URL.Path, "/backup") || strings.HasPrefix(r.URL.Path, "/api/backup") {
		need = "edit"
	}
	return permissionAllows(resolvePermissions(admin)[section], need)
}

func (s *Server) forbidden(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`<!doctype html><html lang="ru"><meta charset="utf-8">` +
		`<title>Доступ запрещён</title><body style="font:16px system-ui;padding:40px">` +
		`<h1>Доступ запрещён</h1><p>У вашей учётной записи нет прав на это действие.</p>` +
		`<p><a href="/">Вернуться на главную</a></p></body></html>`))
}

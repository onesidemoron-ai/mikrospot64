package web

import (
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hotspot/internal/model"
	"hotspot/internal/phone"
)

// pageNames lists every template that defines a "page" block.
var pageNames = []string{
	"portal",
	"portal_help",
	"portal_status",
	"setup",
	"setup_done",
	"login",
	"admin_dashboard",
	"admin_plans",
	"admin_vouchers",
	"admin_vouchers_result",
	"admin_voucher_print",
	"admin_coupons",
	"admin_coupons_result",
	"admin_sms",
	"admin_codes",
	"admin_ads",
	"admin_sip",
	"admin_nas",
	"admin_sessions",
	"admin_session_logs",
	"admin_netflow",
	"admin_clickhouse",
	"admin_pending",
	"admin_users",
	"admin_diagnostics",
	"admin_admins",
	"admin_reports",
	"admin_settings",
	"admin_hotspot",
	"admin_tls",
	"admin_help",
}

func (s *Server) parseTemplates() (map[string]*template.Template, error) {
	funcs := template.FuncMap{
		"money":        func(minor int64, currency string) string { return formatMoney(minor, currency) },
		"bytes":        formatBytes,
		"traffic":      formatTraffic,
		"trafficInput": formatTrafficInput,
		"duration":     formatDuration,
		"durDays":      func(sec int64) int64 { return sec / 86400 },
		"durHours":     func(sec int64) int64 { return (sec % 86400) / 3600 },
		"durMinutes":   func(sec int64) int64 { return (sec % 3600) / 60 },
		"ts":           s.formatTime,
		"date":         s.formatDate,
		"mask":         phone.Mask,
		"upper":        strings.ToUpper,
		"lower":        strings.ToLower,
		"eq":           func(a, b string) bool { return a == b },
		"not":          func(v bool) bool { return !v },
		"trimPlus":     func(v string) string { return strings.TrimPrefix(v, "+") },
		"percent":      formatPercent,
		"multiply":     func(a, b int64) int64 { return a * b },
		"hasPrefix":    func(v, p string) bool { return strings.HasPrefix(v, p) },
		"statusName":   statusName,
		"allow": func(perms map[string]string, section string) bool {
			level := perms[section]
			return level == "view" || level == "edit"
		},
		"canEdit": func(perms map[string]string, section string) bool {
			return perms[section] == "edit"
		},
		"couponStatus": func(v any, now int64) string {
			var c model.Coupon
			switch x := v.(type) {
			case model.Coupon:
				c = x
			case couponRow:
				c = x.Coupon
			default:
				return ""
			}
			switch {
			case c.RevokedAt > 0:
				return "revoked"
			case c.UsedCount >= c.MaxUses:
				return "used"
			case c.ValidTo > 0 && c.ValidTo <= now:
				return "expired"
			default:
				return "active"
			}
		},
		"moneyInput": func(minor int64) string { return fmt.Sprintf("%.2f", float64(minor)/100) },
		"hoursInput": func(sec int64) string { return fmt.Sprintf("%g", float64(sec)/3600) },
		"gbInput":    func(b int64) string { return fmt.Sprintf("%g", float64(b)/1073741824) },
		"clock":      func(m int) string { return fmt.Sprintf("%02d:%02d", m/60, m%60) },
		"rate":       formatRateKbps,
		"ratePretty": formatRatePretty,
		"ratePair": func(down, up int) string {
			if down == up {
				return formatRatePretty(down)
			}
			return formatRatePretty(down) + "/" + formatRatePretty(up)
		},
		"rateHuman": formatRateHuman,
		"intValue":  func(v int64) int { return int(v) },
		"safeURL":   func(v string) template.URL { return template.URL(v) },
		"adHours": func(m int) string {
			return fmt.Sprintf("%g", float64(m)/60)
		},
		"dtinput":   s.formatDateTimeInput,
		"kindName":  kindName,
		"protoName": protoName,
		"si":        formatSI,
		"protoText": func(v string) string {
			n, _ := strconv.Atoi(v)
			return protoName(n)
		},
	}
	out := map[string]*template.Template{}
	for _, name := range pageNames {
		t, err := template.New("partials.html").Funcs(funcs).ParseFS(assets, "templates/partials.html", "templates/"+name+".html")
		if err != nil {
			return nil, fmt.Errorf("parse template %s: %w", name, err)
		}
		out[name] = t
	}
	return out, nil
}

func (s *Server) render(w http.ResponseWriter, page string, data map[string]any) error {
	t, ok := s.pages[page]
	if !ok {
		http.Error(w, "template not found: "+page, http.StatusInternalServerError)
		return fmt.Errorf("template %s not found", page)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, "page", data); err != nil {
		s.log.Error("render", "page", page, "err", err)
		return err
	}
	return nil
}

func (s *Server) formatTime(ts int64) string {
	if ts <= 0 {
		return "—"
	}
	loc := s.cfg.Location
	if loc == nil {
		loc = time.Local
	}
	return time.Unix(ts, 0).In(loc).Format("02.01.2006 15:04")
}

func (s *Server) formatDate(ts int64) string {
	if ts <= 0 {
		return "—"
	}
	loc := s.cfg.Location
	if loc == nil {
		loc = time.Local
	}
	return time.Unix(ts, 0).In(loc).Format("02.01.2006")
}

// formatDateTimeInput renders a timestamp for an HTML datetime-local input.
func (s *Server) formatDateTimeInput(ts int64) string {
	if ts <= 0 {
		return ""
	}
	loc := s.cfg.Location
	if loc == nil {
		loc = time.Local
	}
	return time.Unix(ts, 0).In(loc).Format("2006-01-02T15:04")
}

func kindName(v string) string {
	switch v {
	case model.UserPhone:
		return "телефон"
	case model.UserVoucher:
		return "ваучер"
	case model.UserLocal:
		return "локальный"
	default:
		return v
	}
}

func protoName(v int) string {
	switch v {
	case 0:
		return "HOPOPT (IPv6)"
	case 1:
		return "ICMP"
	case 2:
		return "IGMP"
	case 4:
		return "IP-in-IP"
	case 6:
		return "TCP"
	case 8:
		return "EGP"
	case 17:
		return "UDP"
	case 21:
		return "внутренний"
	case 41:
		return "IPv6"
	case 47:
		return "GRE"
	case 50:
		return "ESP"
	case 51:
		return "AH"
	case 58:
		return "ICMPv6"
	case 89:
		return "OSPF"
	case 103:
		return "PIM"
	case 112:
		return "VRRP"
	case 132:
		return "SCTP"
	}
	if v >= 240 && v <= 255 {
		return fmt.Sprintf("резерв (%d)", v)
	}
	return fmt.Sprintf("протокол %d", v)
}

// formatSI shortens large counters with SI prefixes (K, M, G, T).
func formatSI(v int64) string {
	if v < 1000 && v > -1000 {
		return strconv.FormatInt(v, 10)
	}
	units := []string{"", "K", "M", "G", "T", "P"}
	f := float64(v)
	i := 0
	for (f >= 1000 || f <= -1000) && i < len(units)-1 {
		f /= 1000
		i++
	}
	abs := f
	if abs < 0 {
		abs = -abs
	}
	if abs >= 100 {
		return fmt.Sprintf("%.1f %s", f, units[i])
	}
	return fmt.Sprintf("%.2f %s", f, units[i])
}

func formatMoney(minor int64, currency string) string {
	if currency == "" {
		currency = "RUB"
	}
	sign := ""
	if minor < 0 {
		sign = "-"
		minor = -minor
	}
	return fmt.Sprintf("%s%d,%02d %s", sign, minor/100, minor%100, currency)
}

func formatBytes(v int64) string {
	if v <= 0 {
		return "0 Б"
	}
	units := []string{"Б", "КБ", "МБ", "ГБ", "ТБ"}
	val := float64(v)
	idx := 0
	for val >= 1024 && idx < len(units)-1 {
		val /= 1024
		idx++
	}
	if idx == 0 {
		return fmt.Sprintf("%d %s", v, units[idx])
	}
	return fmt.Sprintf("%.1f %s", val, units[idx])
}

// formatTraffic renders traffic in full units: 100 Мб, 512 Мб, 1 Гб, 5 Гб,
// 1.5 Гб. The plan form accepts the same notation.
func formatTraffic(v int64) string {
	if v <= 0 {
		return "0"
	}
	units := []struct {
		name string
		size int64
	}{
		{"Тб", 1 << 40},
		{"Гб", 1 << 30},
		{"Мб", 1 << 20},
		{"Кб", 1 << 10},
	}
	for _, u := range units {
		if v >= u.size {
			return fmt.Sprintf("%g %s", float64(v)/float64(u.size), u.name)
		}
	}
	return fmt.Sprintf("%d Б", v)
}

// formatTrafficInput renders traffic in the short Latin notation used in the
// plan form: 100M, 512M, 1G, 5G, 1.5G.
func formatTrafficInput(v int64) string {
	if v <= 0 {
		return "0"
	}
	units := []struct {
		name string
		size int64
	}{
		{"T", 1 << 40},
		{"G", 1 << 30},
		{"M", 1 << 20},
		{"K", 1 << 10},
	}
	for _, u := range units {
		if v >= u.size {
			return fmt.Sprintf("%g%s", float64(v)/float64(u.size), u.name)
		}
	}
	return fmt.Sprintf("%dB", v)
}

func formatDuration(seconds int64) string {
	if seconds <= 0 {
		return "—"
	}
	days := seconds / 86400
	hours := (seconds % 86400) / 3600
	mins := (seconds % 3600) / 60
	switch {
	case days > 0:
		return fmt.Sprintf("%d д %d ч", days, hours)
	case hours > 0:
		return fmt.Sprintf("%d ч %d мин", hours, mins)
	default:
		return fmt.Sprintf("%d мин", mins)
	}
}

func formatPercent(part, total int64) string {
	if total <= 0 {
		return "0%"
	}
	return fmt.Sprintf("%.0f%%", float64(part)*100/float64(total))
}

func formatRateKbps(kbps int) string {
	if kbps <= 0 {
		return "0"
	}
	if kbps%1_000 == 0 {
		return fmt.Sprintf("%dM", kbps/1_000)
	}
	return fmt.Sprintf("%dK", kbps)
}

// formatRatePretty is used in tables. Speeds divisible by 1024 are shown in
// megabits, matching the values commonly used for tariff plans.
func formatRatePretty(kbps int) string {
	if kbps <= 0 {
		return "0"
	}
	if kbps >= 1024 && kbps%1024 == 0 {
		return fmt.Sprintf("%d Мбит", kbps/1024)
	}
	if kbps >= 1000 && kbps%1000 == 0 {
		return fmt.Sprintf("%d Мбит", kbps/1000)
	}
	return formatRateKbps(kbps)
}

func formatRateHuman(kbps int) string {
	if kbps <= 0 {
		return "0"
	}
	if kbps >= 1024 && kbps%1024 == 0 {
		return fmt.Sprintf("%d Мбит/с", kbps/1024)
	}
	if kbps >= 1000 && kbps%1000 == 0 {
		return fmt.Sprintf("%d Мбит/с", kbps/1000)
	}
	return fmt.Sprintf("%d Кбит/с", kbps)
}

func statusName(v string) string {
	switch v {
	case "active":
		return "активен"
	case "pending":
		return "ожидание"
	case "verified":
		return "подтверждён"
	case "expired":
		return "истёк"
	case "failed":
		return "ошибка"
	case "cancelled":
		return "отменён"
	case "call":
		return "звонок"
	case "sms":
		return "SMS"
	case "manual":
		return "ручная заявка"
	case "voucher":
		return "ваучер"
	case "used":
		return "использован"
	case "revoked":
		return "отозван"
	case "blocked":
		return "заблокирован"
	case "exhausted":
		return "исчерпан"
	case "confirmed":
		return "подтверждён"
	case "paid":
		return "оплачен"
	case "combo":
		return "комбинированный"
	case "queued":
		return "в очереди"
	case "sent":
		return "отправлено"
	case "delivered":
		return "доставлено"
	default:
		return v
	}
}

package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"

	"hotspot/internal/backup"
	"hotspot/internal/model"
	"hotspot/internal/netflow"
	"hotspot/internal/phone"
	"hotspot/internal/security"
	"hotspot/internal/store"
)

// ---------------------------------------------------------------------------
// shared admin helpers

func (s *Server) adminPage(w http.ResponseWriter, r *http.Request, page string, data map[string]any) {
	admin, sess, ok := s.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	d := s.baseData(r)
	d["Admin"] = admin
	d["CSRF"] = sess.CSRF
	perms := resolvePermissions(admin)
	d["Perms"] = perms
	d["IsOperator"] = admin.Role == "operator"
	d["SIPAccess"] = perms["sip"] != ""
	section := adminSectionForPath(r.URL.Path)
	d["ReadOnly"] = section != "" && perms[section] == "view"
	d["OK"] = r.URL.Query().Get("ok")
	d["Error"] = r.URL.Query().Get("err")
	for k, v := range data {
		d[k] = v
	}
	if err := s.render(w, page, d); err != nil {
		s.log.Error("admin render", "page", page, "err", err)
	}
}

func redirectMsg(w http.ResponseWriter, r *http.Request, path, ok, errText string) {
	q := ""
	if ok != "" {
		q = "?ok=" + urlQuery(ok)
	}
	if errText != "" {
		if q == "" {
			q = "?err=" + urlQuery(errText)
		} else {
			q += "&err=" + urlQuery(errText)
		}
	}
	http.Redirect(w, r, path+q, http.StatusFound)
}

func formInt(r *http.Request, name string, def int) int {
	v := strings.TrimSpace(r.FormValue(name))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func formInt64(r *http.Request, name string, def int64) int64 {
	v := strings.TrimSpace(r.FormValue(name))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return def
	}
	return n
}

func formFloat(r *http.Request, name string, def float64) float64 {
	v := strings.ReplaceAll(strings.TrimSpace(r.FormValue(name)), ",", ".")
	if v == "" {
		return def
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return def
	}
	return n
}

// formMoney converts a ruble amount ("199", "199,90") to minor units.
func formMoney(r *http.Request, name string) int64 {
	return int64(formFloat(r, name, 0)*100 + 0.5)
}

// formGB converts gigabytes to bytes. It accepts both numeric gigabytes and
// MikroTik-style values such as "1G", "1024M" or "500MB".
func formGB(r *http.Request, name string) int64 {
	gb := parseSizeGB(r.FormValue(name))
	if gb <= 0 {
		return 0
	}
	return int64(gb * 1024 * 1024 * 1024)
}

func parseSizeGB(raw string) float64 {
	b, err := parseSizeBytesStrict(raw)
	if err != nil {
		return 0
	}
	return float64(b) / (1024 * 1024 * 1024)
}

// parseSizeBytesStrict parses a traffic size and rejects invalid input.
// A bare number is interpreted as gigabytes, as in the admin form.
func parseSizeBytesStrict(raw string) (int64, error) {
	orig := strings.TrimSpace(raw)
	if orig == "" {
		return 0, nil
	}
	s := strings.ToLower(normalizeUnits(orig))
	s = strings.ReplaceAll(s, "byte", "")
	s = strings.ReplaceAll(s, " ", "")
	mult := float64(1024 * 1024 * 1024)
	switch {
	case strings.HasSuffix(s, "tb"):
		mult = 1024 * 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "tb")
	case strings.HasSuffix(s, "gb"):
		s = strings.TrimSuffix(s, "gb")
	case strings.HasSuffix(s, "g"):
		s = strings.TrimSuffix(s, "g")
	case strings.HasSuffix(s, "mb"):
		mult = 1024 * 1024
		s = strings.TrimSuffix(s, "mb")
	case strings.HasSuffix(s, "m"):
		mult = 1024 * 1024
		s = strings.TrimSuffix(s, "m")
	case strings.HasSuffix(s, "kb"):
		mult = 1024
		s = strings.TrimSuffix(s, "kb")
	case strings.HasSuffix(s, "k"):
		mult = 1024
		s = strings.TrimSuffix(s, "k")
	case strings.HasSuffix(s, "b"):
		mult = 1
		s = strings.TrimSuffix(s, "b")
	}
	n, err := strconv.ParseFloat(strings.ReplaceAll(s, ",", "."), 64)
	if err != nil || n < 0 || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0, fmt.Errorf("неверное значение %q: используйте 5G, 5120M или 0", orig)
	}
	return int64(n * mult), nil
}

func formClockMinutes(r *http.Request, name string) int {
	v := strings.TrimSpace(r.FormValue(name))
	parts := strings.Split(v, ":")
	if len(parts) != 2 {
		return 0
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0
	}
	return h*60 + m
}

// normalizeUnits maps Cyrillic lookalike letters to Latin ones and removes
// non-breaking spaces. Operators often type "30М" or "64К" by mistake.
func normalizeUnits(s string) string {
	return strings.NewReplacer(
		"К", "K", "к", "K",
		"М", "M", "м", "M",
		"Г", "G", "г", "G",
		"Т", "T", "т", "T",
		"Б", "B", "б", "B",
		"С", "C", "с", "C",
		"\u00a0", "",
	).Replace(s)
}

// parseRateKbps accepts MikroTik-style rates: 1G, 1M, 1K, 2048, 1.5M.
// Invalid input returns 0.
func parseRateKbps(raw string) int {
	n, err := parseRateKbpsStrict(raw)
	if err != nil {
		return 0
	}
	return n
}

// parseRateKbpsStrict parses a rate and rejects invalid input instead of
// silently treating it as zero. Cyrillic K/M/G are rejected: they look like
// Latin letters but are not recognized by RouterOS.
func parseRateKbpsStrict(raw string) (int, error) {
	orig := strings.TrimSpace(raw)
	if orig == "" {
		return 0, nil
	}
	if strings.ContainsAny(orig, "КкМмГгТт") {
		return 0, fmt.Errorf("неверное значение %q: используйте латинские K/M, например 64K или 30M", orig)
	}
	s := strings.ToLower(orig)
	s = strings.ReplaceAll(s, "bit", "")
	s = strings.ReplaceAll(s, "bps", "")
	s = strings.ReplaceAll(s, "/s", "")
	s = strings.ReplaceAll(s, " ", "")
	mult := 1.0
	switch {
	case strings.HasSuffix(s, "g"):
		mult = 1_000_000
		s = strings.TrimSuffix(s, "g")
	case strings.HasSuffix(s, "m"):
		mult = 1_000
		s = strings.TrimSuffix(s, "m")
	case strings.HasSuffix(s, "k"):
		mult = 1
		s = strings.TrimSuffix(s, "k")
	}
	n, err := strconv.ParseFloat(strings.ReplaceAll(s, ",", "."), 64)
	if err != nil || n < 0 || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0, fmt.Errorf("неверное значение %q: используйте 30M, 64K или 1000000", orig)
	}
	return int(n * mult), nil
}

func formRateKbps(r *http.Request, name string) int {
	return parseRateKbps(r.FormValue(name))
}

func slugCode(v string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(v) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if r == ' ' || r == '-' || r == '_' {
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 24 {
		out = out[:24]
	}
	return out
}

func (s *Server) audit(r *http.Request, action, entity string) {
	admin, _, _ := s.currentAdmin(r)
	actor := "system"
	if admin.Login != "" {
		actor = admin.Login
	}
	s.store.AddAudit(actor, action, entity, "", "{}", clientIP(r))
}

// ---------------------------------------------------------------------------
// dashboard

type dayBar struct {
	Label string
	Count int
	Pct   int
}

type authBacklogView struct {
	Pending        int64
	SessionPending int64
	TotalPending   int64
	Oldest         int64
	Hours          int
	Overdue        bool
}

func (s *Server) authBacklog() authBacklogView {
	v := authBacklogView{Hours: s.cfg.AuthLogBufferHours}
	if s.cfg.AuthExportURL == "" {
		return v
	}
	v.Pending, _ = s.store.PendingAuthEventCount()
	v.SessionPending, _ = s.store.PendingSessionLogCount()
	v.TotalPending = v.Pending + v.SessionPending
	limit := store.Now() - int64(v.Hours)*3600
	if oldest, ok, err := s.store.OldestPendingAuthEvent(); err == nil && ok {
		v.Oldest = oldest
		if v.Hours > 0 && oldest < limit {
			v.Overdue = true
		}
	}
	if oldest, ok, err := s.store.OldestPendingSessionLog(); err == nil && ok {
		if v.Oldest == 0 || oldest < v.Oldest {
			v.Oldest = oldest
		}
		if v.Hours > 0 && oldest < limit {
			v.Overdue = true
		}
	}
	return v
}

func (s *Server) adminDashboard(w http.ResponseWriter, r *http.Request) {
	loc := s.cfg.Location
	stats := s.store.DashboardStats(loc)
	sessions, _ := s.store.ListActiveSessions(8)
	audit, _ := s.store.ListAudit(8)
	trunks, _ := s.store.ListTrunks(false)
	gateways, _ := s.store.ListGateways(false)
	pendingAuth, _ := s.store.ListPendingAuthRequests(200)
	pendingCalls, _ := s.store.ListPendingCallAuth(200)
	smsSummary := s.store.SMSSummary(startOfToday(loc))
	funnel := s.store.AuthCounters(startOfToday(loc))
	start := startOfToday(loc) - 6*86400
	sessionDaily := s.store.DailySessions(start)
	grantDaily := s.store.DailyGrants(start)
	bars := func(m map[string]int) []dayBar {
		maxCount := 0
		counts := make([]int, 7)
		labels := make([]string, 7)
		for i := 0; i < 7; i++ {
			t := time.Unix(start+int64(i)*86400, 0).In(loc)
			labels[i] = t.Format("02.01")
			counts[i] = m[t.Format("2006-01-02")]
			if counts[i] > maxCount {
				maxCount = counts[i]
			}
		}
		out := make([]dayBar, 7)
		for i := range out {
			pct := 0
			if maxCount > 0 {
				pct = counts[i] * 100 / maxCount
			}
			out[i] = dayBar{Label: labels[i], Count: counts[i], Pct: pct}
		}
		return out
	}
	macs := s.store.RecentMACs(start)
	realMAC, randomMAC := 0, 0
	for _, m := range macs {
		valid, random := security.MACInfo(m)
		if !valid {
			continue
		}
		if random {
			randomMAC++
		} else {
			realMAC++
		}
	}
	macTotal := realMAC + randomMAC
	realPct, randomPct := 0, 0
	if macTotal > 0 {
		realPct = realMAC * 100 / macTotal
		randomPct = 100 - realPct
	}
	adViews, adClicks := s.store.AdTotals()
	adsList, _ := s.store.ListAllAds()
	adCTR := 0.0
	if adViews > 0 {
		adCTR = float64(adClicks) * 100 / float64(adViews)
	}
	data := map[string]any{
		"Title":        "Обзор",
		"Page":         "dashboard",
		"Stats":        stats,
		"Sessions":     sessions,
		"Audit":        audit,
		"Trunks":       trunks,
		"Gateways":     gateways,
		"SMSToday":     smsSummary,
		"Funnel":       funnel,
		"SessionBars":  bars(sessionDaily),
		"GrantBars":    bars(grantDaily),
		"MACReal":      realMAC,
		"MACRandom":    randomMAC,
		"MACTotal":     macTotal,
		"MACRealPct":   realPct,
		"MACRandomPct": randomPct,
		"AdViews":      adViews,
		"AdClicks":     adClicks,
		"AdCTR":        fmt.Sprintf("%.1f", adCTR),
		"Ads":          adsList,
		"SetupDone":    s.store.SetupComplete(),
		"Netflow":      s.cfg.NetflowEnabled && s.cfg.NetflowExportURL != "",
		"SIPEnabled":   s.cfg.SIPEnabled,
		"RadiusAuth":   s.cfg.RadiusAuthAddr,
		"RadiusAcct":   s.cfg.RadiusAcctAddr,
		"HTTPAddr":     s.cfg.HTTPAddr,
		"PortalURL":    s.cfg.PortalBaseURL,
		"PendingCount": len(pendingAuth) + len(pendingCalls),
		"AuthBacklog":  s.authBacklog(),
	}
	if s.sip != nil {
		data["SIPStatus"] = s.sip.Statuses()
	}
	s.adminPage(w, r, "admin_dashboard", data)
}

// ---------------------------------------------------------------------------
// plans

func (s *Server) adminPlans(w http.ResponseWriter, r *http.Request) {
	plans, _ := s.store.ListPlans(false)
	s.adminPage(w, r, "admin_plans", map[string]any{
		"Title": "Тарифы",
		"Page":  "plans",
		"Plans": plans,
	})
}

func formFloatStrict(r *http.Request, name, label string) (float64, error) {
	raw := strings.TrimSpace(r.FormValue(name))
	if raw == "" {
		return 0, nil
	}
	v, err := strconv.ParseFloat(strings.ReplaceAll(raw, ",", "."), 64)
	if err != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, fmt.Errorf("%s: неверное число %q", label, raw)
	}
	return v, nil
}

func formRateStrict(r *http.Request, name, label string) (int, error) {
	n, err := parseRateKbpsStrict(r.FormValue(name))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", label, err)
	}
	return n, nil
}

func formSizeBytes(r *http.Request, name, label string) (int64, error) {
	n, err := parseSizeBytesStrict(r.FormValue(name))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", label, err)
	}
	return n, nil
}

func (s *Server) planFromForm(r *http.Request, existing model.Plan) (model.Plan, error) {
	p := existing
	p.Code = strings.TrimSpace(r.FormValue("code"))
	p.Name = strings.TrimSpace(r.FormValue("name"))
	p.Type = strings.TrimSpace(r.FormValue("type"))

	days, err := formFloatStrict(r, "duration_days", "Длительность (дни)")
	if err != nil {
		return p, err
	}
	hours, err := formFloatStrict(r, "duration_hours", "Длительность (часы)")
	if err != nil {
		return p, err
	}
	minutes, err := formFloatStrict(r, "duration_minutes", "Длительность (минуты)")
	if err != nil {
		return p, err
	}
	p.DurationSec = int64(days*86400 + hours*3600 + minutes*60)

	if p.TrafficBytes, err = formSizeBytes(r, "traffic_gb", "Трафик"); err != nil {
		return p, err
	}
	if p.ThrottleBytes, err = formSizeBytes(r, "throttle_gb", "Трафик после лимита"); err != nil {
		return p, err
	}
	adHours, err := formFloatStrict(r, "ad_interval_hours", "Обрыв для рекламы")
	if err != nil {
		return p, err
	}
	p.AdIntervalMinutes = int(adHours * 60)
	p.RedirectURL = strings.TrimSpace(r.FormValue("redirect_url"))

	if p.ThrottleDownKbps, err = formRateStrict(r, "throttle_down", "Скорость после лимита (вх.)"); err != nil {
		return p, err
	}
	if p.ThrottleUpKbps, err = formRateStrict(r, "throttle_up", "Скорость после лимита (исх.)"); err != nil {
		return p, err
	}
	if p.SpeedDownKbps, err = formRateStrict(r, "speed_down", "Скорость (вх.)"); err != nil {
		return p, err
	}
	if p.SpeedUpKbps, err = formRateStrict(r, "speed_up", "Скорость (исх.)"); err != nil {
		return p, err
	}
	if p.ThrottleBytes > 0 && !p.HasThrottle() {
		return p, fmt.Errorf("укажите скорость после лимита, иначе дополнительный трафик не будет действовать")
	}

	p.AdRequired = r.FormValue("ad_required") != ""
	p.DenyReauth = r.FormValue("deny_reauth") != ""
	p.DailyReset = r.FormValue("daily_reset") != ""
	p.ResetMinute = formClockMinutes(r, "reset_time")
	reuseMinutes, err := formFloatStrict(r, "reuse_interval_minutes", "Повторная выдача тарифа")
	if err != nil {
		return p, err
	}
	p.ReuseIntervalMin = int(reuseMinutes)
	p.CountActiveTime = r.FormValue("count_active_time") != ""
	p.IdleTimeoutMin = -1
	if r.FormValue("idle_timeout_override") != "" {
		p.IdleTimeoutMin = formInt(r, "idle_timeout_minutes", 0)
		if p.IdleTimeoutMin < 0 {
			p.IdleTimeoutMin = 0
		}
	}
	if p.ReuseIntervalMin > 0 {
		// A recurring plan is reissued as a whole; a daily traffic reset would
		// contradict it.
		p.DailyReset = false
		p.ResetMinute = 0
	}
	if p.AdIntervalMinutes > 0 {
		p.AdRequired = true
	}
	p.Active = r.FormValue("active") != ""
	if p.Code == "" {
		p.Code = slugCode(p.Name)
	}
	if p.Type == "" {
		p.Type = model.PlanPaid
	}
	return p, nil
}

func (s *Server) adminPlanCreate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/plans", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	p, err := s.planFromForm(r, model.Plan{})
	if err != nil {
		redirectMsg(w, r, "/plans", "", err.Error())
		return
	}
	if p.Name == "" || p.Code == "" {
		redirectMsg(w, r, "/plans", "", "Укажите название и код тарифа")
		return
	}
	if err := s.store.InsertPlan(p); err != nil {
		redirectMsg(w, r, "/plans", "", "Не удалось создать тариф: "+err.Error())
		return
	}
	s.audit(r, "plan.create", p.Code)
	redirectMsg(w, r, "/plans", "Тариф создан", "")
}

func (s *Server) adminPlanSave(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/plans", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	id := r.FormValue("id")
	existing, err := s.store.GetPlan(id)
	if err != nil {
		redirectMsg(w, r, "/plans", "", "Тариф не найден")
		return
	}
	p, err := s.planFromForm(r, existing)
	if err != nil {
		redirectMsg(w, r, "/plans", "", err.Error())
		return
	}
	if err := s.store.UpdatePlan(p); err != nil {
		redirectMsg(w, r, "/plans", "", "Не удалось сохранить: "+err.Error())
		return
	}
	_ = s.store.SyncPlanLimits(p)
	if s.radius != nil && (existing.SpeedDownKbps != p.SpeedDownKbps ||
		existing.SpeedUpKbps != p.SpeedUpKbps ||
		existing.ThrottleDownKbps != p.ThrottleDownKbps ||
		existing.ThrottleUpKbps != p.ThrottleUpKbps) {
		s.radius.CoAAllActive()
	}
	s.audit(r, "plan.update", p.Code)
	redirectMsg(w, r, "/plans", "Тариф сохранён", "")
}

func (s *Server) adminPlanDelete(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/plans", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	if err := s.store.DeletePlan(r.FormValue("id")); err != nil {
		redirectMsg(w, r, "/plans", "", "Не удалось отключить тариф")
		return
	}
	s.audit(r, "plan.disable", r.FormValue("id"))
	redirectMsg(w, r, "/plans", "Тариф отключён", "")
}

// ---------------------------------------------------------------------------
// vouchers

func (s *Server) adminVouchers(w http.ResponseWriter, r *http.Request) {
	vouchers, _ := s.store.ListVouchers("", 200)
	plans, _ := s.store.ListPlans(true)
	s.adminPage(w, r, "admin_vouchers", map[string]any{
		"Title":    "Ваучеры",
		"Page":     "vouchers",
		"Vouchers": vouchers,
		"Plans":    plans,
	})
}

func (s *Server) adminVoucherCreate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/vouchers", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	planID := r.FormValue("plan_id")
	plan, err := s.store.GetPlan(planID)
	if err != nil {
		redirectMsg(w, r, "/vouchers", "", "Выберите тариф")
		return
	}
	count := formInt(r, "count", 1)
	if count < 1 {
		count = 1
	}
	if count > 500 {
		redirectMsg(w, r, "/vouchers", "", "За один раз можно создать не более 500 ваучеров")
		return
	}
	customLogin := strings.TrimSpace(r.FormValue("login"))
	customPassword := r.FormValue("password")
	if customLogin != "" && count > 1 {
		redirectMsg(w, r, "/vouchers", "", "Свой логин можно задать только для одного ваучера")
		return
	}
	prefix := strings.TrimSpace(r.FormValue("prefix"))
	if prefix == "" {
		prefix = "v-"
	}
	maxUses := formInt(r, "max_uses", 1)
	if maxUses < 1 {
		maxUses = 1
	}
	days := formInt(r, "expires_days", 0)
	expiresAt := int64(0)
	if days > 0 {
		expiresAt = store.Now() + int64(days)*86400
	}
	comment := strings.TrimSpace(r.FormValue("comment"))
	guestName := strings.TrimSpace(r.FormValue("guest_name"))
	room := strings.TrimSpace(r.FormValue("room"))
	passport := strings.TrimSpace(r.FormValue("passport"))
	guestPhone := strings.TrimSpace(r.FormValue("guest_phone"))
	extra := strings.TrimSpace(r.FormValue("extra"))
	name := "Ваучеры " + time.Now().Format("02.01.2006 15:04")
	batchID := "vb_" + security.RandomHex(10)

	type plainVoucher struct {
		ID        string
		Login     string
		Password  string
		GuestName string
		Room      string
		Passport  string
		Phone     string
		Extra     string
	}
	plain := make([]plainVoucher, 0, count)
	vouchers := make([]model.Voucher, 0, count)
	for i := 0; i < count; i++ {
		login := customLogin
		if login == "" {
			for attempt := 0; attempt < 20; attempt++ {
				candidate := prefix + strings.ToUpper(security.RandomHex(4))
				if _, err := s.store.GetVoucherByLogin(candidate); err != nil {
					login = candidate
					break
				}
			}
		}
		if login == "" {
			redirectMsg(w, r, "/vouchers", "", "Не удалось сгенерировать уникальный логин")
			return
		}
		if i == 0 && customLogin != "" {
			if _, err := s.store.GetVoucherByLogin(customLogin); err == nil {
				redirectMsg(w, r, "/vouchers", "", "Ваучер с таким логином уже существует")
				return
			}
		}
		password := customPassword
		if password == "" {
			password = security.RandomPassword(10)
		}
		passwordEnc, _ := security.Encrypt(s.cfg.MasterKey, password)
		voucherID := newVoucherID()
		vouchers = append(vouchers, model.Voucher{
			ID:           voucherID,
			Login:        login,
			PasswordHash: security.HashSecret(password),
			PasswordEnc:  passwordEnc,
			PlanID:       plan.ID,
			Status:       model.StateActive,
			MaxUses:      maxUses,
			ExpiresAt:    expiresAt,
			Comment:      comment,
			GuestName:    guestName,
			Room:         room,
			Passport:     passport,
			Phone:        guestPhone,
			Extra:        extra,
		})
		plain = append(plain, plainVoucher{
			ID: voucherID, Login: login, Password: password,
			GuestName: guestName, Room: room, Passport: passport, Phone: guestPhone, Extra: extra,
		})
	}
	batch := model.VoucherBatch{
		ID:        batchID,
		Name:      name,
		PlanID:    plan.ID,
		Count:     count,
		Prefix:    prefix,
		ExpiresAt: expiresAt,
		CreatedBy: func() string { a, _, _ := s.currentAdmin(r); return a.Login }(),
	}
	if err := s.store.CreateVoucherBatch(batch, vouchers); err != nil {
		redirectMsg(w, r, "/vouchers", "", "Не удалось создать ваучеры: "+err.Error())
		return
	}
	s.audit(r, "voucher.create", name)
	s.adminPage(w, r, "admin_vouchers_result", map[string]any{
		"Title":    "Ваучеры созданы",
		"Page":     "vouchers",
		"Plan":     plan,
		"Batch":    name,
		"BatchID":  batchID,
		"Vouchers": plain,
		"Expires":  expiresAt,
	})
}

func newVoucherID() string { return "v_" + security.RandomHex(10) }

func (s *Server) adminVoucherRevoke(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/vouchers", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	if err := s.store.RevokeVoucher(r.FormValue("id")); err != nil {
		redirectMsg(w, r, "/vouchers", "", "Не удалось отозвать ваучер")
		return
	}
	s.audit(r, "voucher.revoke", r.FormValue("id"))
	redirectMsg(w, r, "/vouchers", "Ваучер отозван", "")
}

// ---------------------------------------------------------------------------
// voucher printing

type voucherPrintCard struct {
	Login        string
	Password     string
	PlanName     string
	GuestName    string
	Room         string
	Passport     string
	Phone        string
	Extra        string
	VoucherQR    string
	WiFiQR       string
	WiFiSSID     string
	WiFiPassword string
	PortalURL    string
	PlanLimits   string
	IssuedAt     int64
	ExpiresAt    int64
	ExpiresDays  int64
	AdminCopy    bool
}

func planCardLimits(p model.Plan) string {
	parts := make([]string, 0, 3)
	if p.TrafficBytes > 0 {
		parts = append(parts, formatTraffic(p.TrafficBytes)+" трафика")
	} else {
		parts = append(parts, "без лимита трафика")
	}
	if p.SpeedDownKbps > 0 {
		if p.SpeedUpKbps > 0 && p.SpeedUpKbps != p.SpeedDownKbps {
			parts = append(parts, formatRateHuman(p.SpeedDownKbps)+" / "+formatRateHuman(p.SpeedUpKbps))
		} else {
			parts = append(parts, formatRateHuman(p.SpeedDownKbps))
		}
	} else {
		parts = append(parts, "скорость без ограничения")
	}
	if p.HasThrottle() {
		after := "после лимита " + formatRateHuman(p.ThrottleDownKbps)
		if p.ThrottleBytes > 0 {
			after += " + " + formatTraffic(p.ThrottleBytes)
		}
		parts = append(parts, after)
	}
	return strings.Join(parts, " · ")
}

func qrDataURI(text string) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	png, err := qrcode.Encode(text, qrcode.Medium, 240)
	if err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
}

func wifiQRPayload(ssid, password string) string {
	esc := func(s string) string {
		r := strings.NewReplacer(`\`, `\\`, `;`, `\;`, `,`, `\,`, `:`, `\:`)
		return r.Replace(s)
	}
	kind := "WPA"
	if password == "" {
		kind = "nopass"
	}
	return "WIFI:T:" + kind + ";S:" + esc(ssid) + ";P:" + esc(password) + ";H:false;;"
}

func (s *Server) adminVoucherPrint(w http.ResponseWriter, r *http.Request) {
	var vouchers []model.Voucher
	if id := strings.TrimSpace(r.URL.Query().Get("id")); id != "" {
		v, err := s.store.GetVoucher(id)
		if err != nil {
			redirectMsg(w, r, "/vouchers", "", "Ваучер не найден")
			return
		}
		vouchers = []model.Voucher{v}
	} else if batchID := strings.TrimSpace(r.URL.Query().Get("batch")); batchID != "" {
		vouchers, _ = s.store.ListVouchers(batchID, 500)
	}
	if len(vouchers) == 0 {
		redirectMsg(w, r, "/vouchers", "", "Нечего печатать")
		return
	}

	ssid := strings.TrimSpace(s.store.GetSetting(model.SettingWiFiSSID))
	wifiPassword := s.store.GetSetting(model.SettingWiFiPassword)
	wifiQR := ""
	if ssid != "" {
		wifiQR = qrDataURI(wifiQRPayload(ssid, wifiPassword))
	}
	portalURL := s.hotspotPortalURL()
	cards := make([]voucherPrintCard, 0, len(vouchers))
	for _, v := range vouchers {
		password := ""
		if v.PasswordEnc != "" {
			password, _ = security.Decrypt(s.cfg.MasterKey, v.PasswordEnc)
		}
		planName := v.PlanID
		planLimits := ""
		if plan, err := s.store.GetPlan(v.PlanID); err == nil {
			planName = plan.Name
			planLimits = planCardLimits(plan)
		}
		expiresDays := int64(0)
		if v.ExpiresAt > 0 && v.CreatedAt > 0 {
			expiresDays = (v.ExpiresAt - v.CreatedAt + 86399) / 86400
		}
		voucherQR := ""
		if portalURL != "" && password != "" {
			link := portalURL + "?voucher=" + url.QueryEscape(v.Login) + "&vpass=" + url.QueryEscape(password) + "&auto=1"
			voucherQR = qrDataURI(link)
		}
		cards = append(cards, voucherPrintCard{
			Login: v.Login, Password: password, PlanName: planName,
			GuestName: v.GuestName, Room: v.Room, Passport: v.Passport,
			Phone: v.Phone, Extra: v.Extra,
			VoucherQR: voucherQR, WiFiQR: wifiQR,
			WiFiSSID: ssid, WiFiPassword: wifiPassword,
			PortalURL: portalURL, PlanLimits: planLimits,
			IssuedAt: v.CreatedAt, ExpiresAt: v.ExpiresAt, ExpiresDays: expiresDays,
			AdminCopy: true,
		})
		cards = append(cards, voucherPrintCard{
			Login: v.Login, Password: password, PlanName: planName,
			Room:      v.Room,
			VoucherQR: voucherQR, WiFiQR: wifiQR,
			WiFiSSID: ssid, WiFiPassword: wifiPassword,
			PortalURL: portalURL, PlanLimits: planLimits,
			IssuedAt: v.CreatedAt, ExpiresAt: v.ExpiresAt, ExpiresDays: expiresDays,
			AdminCopy: false,
		})
	}
	s.adminPage(w, r, "admin_voucher_print", map[string]any{
		"Title": "Печать ваучеров",
		"Page":  "vouchers",
		"Cards": cards,
	})
}

// ---------------------------------------------------------------------------
// coupons

type couponRow struct {
	model.Coupon
	UsedBy     string
	UsedAt     int64
	UsedResult string
}

func (s *Server) userLabel(userID string) string {
	u, err := s.store.GetUser(userID)
	if err != nil {
		return userID
	}
	if u.Login != "" {
		return u.Login
	}
	if phone := s.displayPhone(u.PhoneEnc); phone != "—" {
		return phone
	}
	return u.ID
}

func (s *Server) adminCoupons(w http.ResponseWriter, r *http.Request) {
	allCoupons, _ := s.store.ListCoupons("", 200)
	coupons := make([]model.Coupon, 0, len(allCoupons))
	for _, c := range allCoupons {
		if c.Type != model.CouponBalance {
			coupons = append(coupons, c)
		}
	}
	redemptions, _ := s.store.ListCouponRedemptions(500)
	latest := map[string]model.CouponRedemption{}
	for _, red := range redemptions {
		if _, ok := latest[red.CouponID]; !ok {
			latest[red.CouponID] = red
		}
	}
	rows := make([]couponRow, 0, len(coupons))
	for _, c := range coupons {
		row := couponRow{Coupon: c}
		if red, ok := latest[c.ID]; ok {
			row.UsedAt = red.AppliedAt
			row.UsedResult = red.Result
			row.UsedBy = s.userLabel(red.UserID)
		}
		rows = append(rows, row)
	}
	plans, _ := s.store.ListPlans(true)
	s.adminPage(w, r, "admin_coupons", map[string]any{
		"Title":   "Купоны",
		"Page":    "coupons",
		"Coupons": rows,
		"Plans":   plans,
	})
}

func (s *Server) adminCouponCreate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/coupons", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	typ := r.FormValue("type")
	var value int64
	var addTime, addTraffic int64
	var speedDown, speedUp int
	planID := ""
	switch typ {
	case model.CouponTraffic:
		value = formGB(r, "value_gb")
	case model.CouponTime:
		value = int64(formFloat(r, "value_hours", 0) * 3600)
	case model.CouponSpeed:
		rate, err := parseRateKbpsStrict(r.FormValue("value_kbps"))
		if err != nil {
			redirectMsg(w, r, "/coupons", "", err.Error())
			return
		}
		value = int64(rate)
	case model.CouponCombo:
		addTime = int64(formFloat(r, "value_hours", 0) * 3600)
		addTraffic = formGB(r, "value_gb")
		rate, err := parseRateKbpsStrict(r.FormValue("value_kbps"))
		if err != nil {
			redirectMsg(w, r, "/coupons", "", err.Error())
			return
		}
		speedDown = rate
		speedUp = speedDown
		if addTime <= 0 && addTraffic <= 0 && speedDown <= 0 {
			redirectMsg(w, r, "/coupons", "", "Укажите время, трафик или скорость для комбинированного купона")
			return
		}
	case model.CouponPlan:
		planID = r.FormValue("plan_id")
		if _, err := s.store.GetPlan(planID); err != nil {
			redirectMsg(w, r, "/coupons", "", "Выберите тариф для купона")
			return
		}
	default:
		redirectMsg(w, r, "/coupons", "", "Неизвестный тип купона")
		return
	}
	if typ != model.CouponPlan && typ != model.CouponCombo && value <= 0 {
		redirectMsg(w, r, "/coupons", "", "Укажите положительное значение купона")
		return
	}
	count := formInt(r, "count", 1)
	if count < 1 {
		count = 1
	}
	if count > 500 {
		redirectMsg(w, r, "/coupons", "", "Не более 500 купонов за раз")
		return
	}
	days := formInt(r, "valid_days", 0)
	validTo := int64(0)
	if days > 0 {
		validTo = store.Now() + int64(days)*86400
	}
	name := strings.TrimSpace(r.FormValue("batch_name"))
	if name == "" {
		name = "Купоны " + time.Now().Format("02.01.2006 15:04")
	}
	type plainCoupon struct {
		Code string
		QR   string
	}
	portalURL := s.hotspotPortalURL()
	portalBase := strings.TrimRight(strings.TrimSpace(s.store.GetSetting(model.SettingPortalBaseURL)), "/")
	if portalBase == "" {
		portalBase = strings.TrimRight(strings.TrimSpace(s.cfg.PortalBaseURL), "/")
	}
	networkName := strings.TrimSpace(s.store.GetSetting(model.SettingWiFiSSID))
	if networkName == "" {
		networkName = strings.TrimSpace(s.store.GetSetting(model.SettingBrandName))
	}
	if networkName == "" {
		networkName = strings.TrimSpace(s.store.GetSetting(model.SettingSiteName))
	}
	if networkName == "" {
		networkName = strings.TrimSpace(s.cfg.SiteName)
	}
	plain := make([]plainCoupon, 0, count)
	coupons := make([]model.Coupon, 0, count)
	for i := 0; i < count; i++ {
		code := newCouponCode()
		coupons = append(coupons, model.Coupon{
			ID:              newCouponID(),
			CodeHMAC:        security.HMAC(s.cfg.MasterKey, code),
			CodeHash:        security.HashSecret(code),
			Type:            typ,
			Value:           value,
			PlanID:          planID,
			AddTimeSec:      addTime,
			AddTrafficBytes: addTraffic,
			SpeedDownKbps:   speedDown,
			SpeedUpKbps:     speedUp,
			MaxUses:         1,
			ValidTo:         validTo,
		})
		qr := ""
		if portalURL != "" {
			qr = qrDataURI(portalURL + "?coupon=" + url.QueryEscape(code) + "&auto=1")
		}
		plain = append(plain, plainCoupon{Code: code, QR: qr})
	}
	batch := model.CouponBatch{
		Name:      name,
		Type:      typ,
		Value:     value,
		PlanID:    planID,
		Count:     count,
		ValidTo:   validTo,
		CreatedBy: func() string { a, _, _ := s.currentAdmin(r); return a.Login }(),
	}
	if err := s.store.CreateCouponBatch(batch, coupons); err != nil {
		redirectMsg(w, r, "/coupons", "", "Не удалось создать купоны: "+err.Error())
		return
	}
	s.audit(r, "coupon.create", name)
	s.adminPage(w, r, "admin_coupons_result", map[string]any{
		"Title":           "Купоны созданы",
		"Page":            "coupons",
		"Batch":           name,
		"Type":            typ,
		"Value":           value,
		"AddTimeSec":      addTime,
		"AddTrafficBytes": addTraffic,
		"SpeedDownKbps":   speedDown,
		"SpeedUpKbps":     speedUp,
		"PortalURL":       portalURL,
		"PortalBase":      portalBase,
		"NetworkName":     networkName,
		"Coupons":         plain,
		"ValidTo":         validTo,
	})
}

func newCouponCode() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	raw := security.RandomString(9, alphabet)
	return raw[0:3] + "-" + raw[3:6] + "-" + raw[6:9]
}

func newCouponID() string { return "c_" + security.RandomHex(10) }

func (s *Server) adminCouponRevoke(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/coupons", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	if err := s.store.RevokeCoupon(r.FormValue("id")); err != nil {
		redirectMsg(w, r, "/coupons", "", "Не удалось отозвать купон")
		return
	}
	s.audit(r, "coupon.revoke", r.FormValue("id"))
	redirectMsg(w, r, "/coupons", "Купон отозван", "")
}

// ---------------------------------------------------------------------------
// portal advertising

// adNow returns the current time in the configured site timezone.
func (s *Server) adNow() time.Time {
	loc := s.cfg.Location
	if loc == nil {
		loc = time.Local
	}
	return time.Now().In(loc)
}

// normalizeAdClock validates an HH:MM value from a time input.
func normalizeAdClock(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	if len(v) > 5 {
		v = v[:5]
	}
	if _, err := time.Parse("15:04", v); err != nil {
		return "", fmt.Errorf("неверный формат времени")
	}
	return v, nil
}

// adScheduleForm reads the time-of-day window and weekday mask.
// Empty times mean the whole day, an empty mask means every day.
func adScheduleForm(r *http.Request) (string, string, int, error) {
	start, err := normalizeAdClock(r.FormValue("start_time"))
	if err != nil {
		return "", "", 0, err
	}
	end, err := normalizeAdClock(r.FormValue("end_time"))
	if err != nil {
		return "", "", 0, err
	}
	if (start == "") != (end == "") {
		return "", "", 0, fmt.Errorf("укажите оба времени показа или ни одного")
	}
	mask := 0
	for _, v := range r.Form["days"] {
		n, err := strconv.Atoi(v)
		if err == nil && n >= 0 && n < 7 {
			mask |= 1 << n
		}
	}
	return start, end, mask, nil
}

func (s *Server) adminAds(w http.ResponseWriter, r *http.Request) {
	ads, _ := s.store.ListAllAds()
	slots, _ := s.store.ListAdSlots()
	s.adminPage(w, r, "admin_ads", map[string]any{
		"Title": "Реклама на портале",
		"Page":  "ads",
		"Ads":   ads,
		"Slots": slots,
	})
}

func (s *Server) adminAdCreate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/ads", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	slot := strings.TrimSpace(r.FormValue("slot_code"))
	title := strings.TrimSpace(r.FormValue("title"))
	if slot == "" || title == "" {
		redirectMsg(w, r, "/ads", "", "Укажите слот и заголовок баннера")
		return
	}
	endsAt := int64(0)
	if days := formInt(r, "valid_days", 0); days > 0 {
		endsAt = store.Now() + int64(days)*86400
	}
	startTime, endTime, daysMask, err := adScheduleForm(r)
	if err != nil {
		redirectMsg(w, r, "/ads", "", err.Error())
		return
	}
	ad := model.Ad{
		SlotCode:  slot,
		Title:     title,
		Text:      strings.TrimSpace(r.FormValue("text")),
		ImageURL:  strings.TrimSpace(r.FormValue("image_url")),
		TargetURL: strings.TrimSpace(r.FormValue("target_url")),
		Weight:    formInt(r, "weight", 100),
		Enabled:   r.FormValue("enabled") != "",
		EndsAt:    endsAt,
		StartTime: startTime,
		EndTime:   endTime,
		DaysMask:  daysMask,
	}
	if _, err := s.store.CreateAd(ad); err != nil {
		redirectMsg(w, r, "/ads", "", "Не удалось сохранить баннер: "+err.Error())
		return
	}
	s.audit(r, "ad.create", slot)
	redirectMsg(w, r, "/ads", "Баннер добавлен", "")
}

func (s *Server) adminAdSave(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/ads", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	id := r.FormValue("id")
	ad, err := s.store.GetAd(id)
	if err != nil {
		redirectMsg(w, r, "/ads", "", "Баннер не найден")
		return
	}
	slot := strings.TrimSpace(r.FormValue("slot_code"))
	title := strings.TrimSpace(r.FormValue("title"))
	if slot == "" || title == "" {
		redirectMsg(w, r, "/ads", "", "Укажите слот и заголовок баннера")
		return
	}
	ad.SlotCode = slot
	ad.Title = title
	ad.Text = strings.TrimSpace(r.FormValue("text"))
	ad.ImageURL = strings.TrimSpace(r.FormValue("image_url"))
	ad.TargetURL = strings.TrimSpace(r.FormValue("target_url"))
	ad.Weight = formInt(r, "weight", ad.Weight)
	ad.Enabled = r.FormValue("enabled") != ""
	ad.EndsAt = 0
	if v := strings.TrimSpace(r.FormValue("ends_at")); v != "" {
		loc := s.cfg.Location
		if loc == nil {
			loc = time.Local
		}
		t, perr := time.ParseInLocation("2006-01-02T15:04", v, loc)
		if perr != nil {
			redirectMsg(w, r, "/ads", "", "Неверная дата окончания показа")
			return
		}
		ad.EndsAt = t.Unix()
	}
	startTime, endTime, daysMask, serr := adScheduleForm(r)
	if serr != nil {
		redirectMsg(w, r, "/ads", "", serr.Error())
		return
	}
	ad.StartTime = startTime
	ad.EndTime = endTime
	ad.DaysMask = daysMask
	if err := s.store.UpdateAd(ad); err != nil {
		redirectMsg(w, r, "/ads", "", "Не удалось сохранить баннер: "+err.Error())
		return
	}
	s.audit(r, "ad.update", id)
	redirectMsg(w, r, "/ads", "Баннер сохранён", "")
}

func (s *Server) adminAdToggle(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/ads", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	enabled := r.FormValue("enabled") == "1"
	if err := s.store.SetAdEnabled(r.FormValue("id"), enabled); err != nil {
		redirectMsg(w, r, "/ads", "", "Не удалось изменить баннер")
		return
	}
	s.audit(r, "ad.toggle", r.FormValue("id"))
	redirectMsg(w, r, "/ads", "Баннер обновлён", "")
}

func (s *Server) adminAdDelete(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/ads", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	if err := s.store.DeleteAd(r.FormValue("id")); err != nil {
		redirectMsg(w, r, "/ads", "", "Не удалось удалить баннер")
		return
	}
	s.audit(r, "ad.delete", r.FormValue("id"))
	redirectMsg(w, r, "/ads", "Баннер удалён", "")
}

// ---------------------------------------------------------------------------
// SMS gateways

func (s *Server) adminSMS(w http.ResponseWriter, r *http.Request) {
	gateways, _ := s.store.ListGateways(false)
	logRows, _ := s.store.ListSMSLog(100)
	type smsLogRow struct {
		model.SMSMessage
		Phone     string
		Attempts  int
		LastError string
	}
	messages := make([]smsLogRow, 0, len(logRows))
	for _, row := range logRows {
		phoneText := ""
		if plain, err := security.Decrypt(s.cfg.MasterKey, row.PhoneEnc); err == nil {
			phoneText = phone.FormatRU(plain)
		}
		messages = append(messages, smsLogRow{
			SMSMessage: row.SMSMessage,
			Phone:      phoneText,
			Attempts:   row.Attempts,
			LastError:  row.LastError,
		})
	}
	summary := s.store.SMSSummary(startOfToday(s.cfg.Location))
	s.adminPage(w, r, "admin_sms", map[string]any{
		"Title":    "SMS-шлюзы",
		"Page":     "sms",
		"Gateways": gateways,
		"Messages": messages,
		"Summary":  summary,
	})
}

func (s *Server) gatewayConfigMap(existing string) map[string]any {
	out := map[string]any{}
	if existing == "" {
		return out
	}
	plain, err := security.Decrypt(s.cfg.MasterKey, existing)
	if err != nil {
		return out
	}
	_ = json.Unmarshal([]byte(plain), &out)
	return out
}

func (s *Server) gatewayFromForm(r *http.Request, existing model.SMSGateway) (model.SMSGateway, error) {
	g := existing
	g.Name = strings.TrimSpace(r.FormValue("name"))
	if g.Name == "" {
		return g, fmt.Errorf("укажите название шлюза")
	}
	g.APIType = strings.TrimSpace(r.FormValue("api_type"))
	if g.APIType == "" {
		g.APIType = "generic"
	}
	g.BaseURL = strings.TrimSpace(r.FormValue("base_url"))
	g.Sender = strings.TrimSpace(r.FormValue("sender"))
	g.BodyTemplate = strings.TrimSpace(r.FormValue("body_template"))
	g.Priority = formInt(r, "priority", 100)
	g.Enabled = r.FormValue("enabled") != ""
	g.TestNumber = strings.TrimSpace(r.FormValue("test_number"))

	cfgMap := s.gatewayConfigMap(g.ConfigEnc)
	setIf := func(key, value string) {
		if strings.TrimSpace(value) != "" {
			cfgMap[key] = strings.TrimSpace(value)
		}
	}
	setIf("api_key", r.FormValue("api_key"))
	setIf("auth_type", r.FormValue("auth_type"))
	setIf("username", r.FormValue("username"))
	setIf("password", r.FormValue("password"))
	setIf("body", r.FormValue("body"))
	setIf("message_id_path", r.FormValue("message_id_path"))
	setIf("status_path", r.FormValue("status_path"))
	if len(cfgMap) > 0 {
		raw, _ := json.Marshal(cfgMap)
		enc, err := security.Encrypt(s.cfg.MasterKey, string(raw))
		if err != nil {
			return g, err
		}
		g.ConfigEnc = enc
	}
	if secret := r.FormValue("webhook_secret"); strings.TrimSpace(secret) != "" {
		enc, err := security.Encrypt(s.cfg.MasterKey, strings.TrimSpace(secret))
		if err != nil {
			return g, err
		}
		g.WebhookSecretEnc = enc
	}
	return g, nil
}

func (s *Server) uniqueGatewayCode(name string) string {
	base := slugCode(name)
	if base == "" {
		base = "gw"
	}
	code := base
	for attempt := 0; attempt < 10; attempt++ {
		if _, err := s.store.GetGatewayByCode(code); err != nil {
			return code
		}
		code = base + "-" + strings.ToLower(security.RandomHex(2))
	}
	return base + "-" + strings.ToLower(security.RandomHex(3))
}

func (s *Server) adminSMSCreate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/sms", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	g, err := s.gatewayFromForm(r, model.SMSGateway{})
	if err != nil {
		redirectMsg(w, r, "/sms", "", err.Error())
		return
	}
	if code := strings.TrimSpace(r.FormValue("code")); code != "" {
		g.Code = code
	} else {
		g.Code = s.uniqueGatewayCode(g.Name)
	}
	if _, err := s.store.CreateGateway(g); err != nil {
		redirectMsg(w, r, "/sms", "", "Не удалось сохранить шлюз: "+err.Error())
		return
	}
	s.audit(r, "sms_gateway.create", g.Code)
	redirectMsg(w, r, "/sms", "Шлюз добавлен", "")
}

func (s *Server) adminSMSUpdate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/sms", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	id := r.FormValue("id")
	existing, err := s.store.GetGateway(id)
	if err != nil {
		redirectMsg(w, r, "/sms", "", "Шлюз не найден")
		return
	}
	g, err := s.gatewayFromForm(r, existing)
	if err != nil {
		redirectMsg(w, r, "/sms", "", err.Error())
		return
	}
	if err := s.store.UpdateGateway(g); err != nil {
		redirectMsg(w, r, "/sms", "", "Не удалось сохранить шлюз")
		return
	}
	s.audit(r, "sms_gateway.update", g.Code)
	redirectMsg(w, r, "/sms", "Шлюз сохранён", "")
}

func (s *Server) adminSMSDelete(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/sms", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	if err := s.store.DeleteGateway(r.FormValue("id")); err != nil {
		redirectMsg(w, r, "/sms", "", "Не удалось удалить шлюз")
		return
	}
	s.audit(r, "sms_gateway.delete", r.FormValue("id"))
	redirectMsg(w, r, "/sms", "Шлюз удалён", "")
}

func (s *Server) sendTestSMS(r *http.Request, gatewayID, rawPhone string) error {
	e164, err := phone.Normalize(rawPhone, s.cfg.SMSDefaultCountry, s.cfg.SMSAllowedCountries)
	if err != nil {
		return fmt.Errorf("некорректный номер телефона")
	}
	if s.sms == nil {
		return fmt.Errorf("SMS-сервис не запущен")
	}
	_, err = s.sms.Test(context.Background(), gatewayID, e164)
	return err
}

func (s *Server) adminSMSTest(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/sms", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	if err := s.sendTestSMS(r, r.FormValue("id"), r.FormValue("phone")); err != nil {
		redirectMsg(w, r, "/sms", "", "Тест не удался: "+err.Error())
		return
	}
	redirectMsg(w, r, "/sms", "Тестовое SMS отправлено", "")
}

// ---------------------------------------------------------------------------
// SIP trunks

func (s *Server) adminSIP(w http.ResponseWriter, r *http.Request) {
	trunks, _ := s.store.ListTrunks(false)
	data := map[string]any{
		"Title":  "SIP-транки",
		"Page":   "sip",
		"Trunks": trunks,
	}
	if s.sip != nil {
		data["Statuses"] = s.sip.Statuses()
	}
	s.adminPage(w, r, "admin_sip", data)
}

func (s *Server) trunkFromForm(r *http.Request, existing model.SIPTrunk) (model.SIPTrunk, error) {
	t := existing
	t.Name = strings.TrimSpace(r.FormValue("name"))
	t.Host = strings.TrimSpace(r.FormValue("host"))
	if t.Name == "" || t.Host == "" {
		return t, fmt.Errorf("укажите название и хост оператора")
	}
	t.Port = formInt(r, "port", 5060)
	if t.Port <= 0 {
		t.Port = 5060
	}
	t.Transport = strings.ToLower(strings.TrimSpace(r.FormValue("transport")))
	if t.Transport == "" {
		t.Transport = "udp"
	}
	t.RegistrationMode = strings.TrimSpace(r.FormValue("registration_mode"))
	if t.RegistrationMode == "" {
		t.RegistrationMode = "digest"
	}
	t.Username = strings.TrimSpace(r.FormValue("username"))
	t.DID = strings.TrimSpace(r.FormValue("did"))
	t.Phone = strings.TrimSpace(r.FormValue("phone"))
	t.CallNote = strings.TrimSpace(r.FormValue("call_note"))
	t.OutboundProxy = strings.TrimSpace(r.FormValue("outbound_proxy"))
	t.ExternalIP = strings.TrimSpace(r.FormValue("external_ip"))
	t.ExpirySec = formInt(r, "expiry_sec", 300)
	if t.ExpirySec < 60 {
		t.ExpirySec = 60
	}
	t.HangupMode = strings.TrimSpace(r.FormValue("hangup_mode"))
	switch t.HangupMode {
	case "reject", "silent", "answer_then_bye":
	default:
		t.HangupMode = "reject"
	}
	t.AllowedCIDR = strings.TrimSpace(r.FormValue("allowed_cidr"))
	t.Enabled = r.FormValue("enabled") != ""
	if password := r.FormValue("password"); password != "" {
		enc, err := security.Encrypt(s.cfg.MasterKey, password)
		if err != nil {
			return t, err
		}
		t.PasswordEnc = enc
	}
	return t, nil
}

func (s *Server) adminSIPCreate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/sip", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	t, err := s.trunkFromForm(r, model.SIPTrunk{})
	if err != nil {
		redirectMsg(w, r, "/sip", "", err.Error())
		return
	}
	if _, err := s.store.CreateTrunk(t); err != nil {
		redirectMsg(w, r, "/sip", "", "Не удалось сохранить транк: "+err.Error())
		return
	}
	if s.sip != nil {
		_ = s.sip.Reload()
	}
	s.audit(r, "sip_trunk.create", t.Name)
	redirectMsg(w, r, "/sip", "Транк добавлен (для регистрации может потребоваться перезапуск)", "")
}

func (s *Server) adminSIPUpdate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/sip", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	existing, err := s.store.GetTrunk(r.FormValue("id"))
	if err != nil {
		redirectMsg(w, r, "/sip", "", "Транк не найден")
		return
	}
	t, err := s.trunkFromForm(r, existing)
	if err != nil {
		redirectMsg(w, r, "/sip", "", err.Error())
		return
	}
	if err := s.store.UpdateTrunk(t); err != nil {
		redirectMsg(w, r, "/sip", "", "Не удалось сохранить транк")
		return
	}
	if s.sip != nil {
		_ = s.sip.Reload()
	}
	s.audit(r, "sip_trunk.update", t.Name)
	redirectMsg(w, r, "/sip", "Транк сохранён", "")
}

func (s *Server) adminSIPDelete(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/sip", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	if err := s.store.DeleteTrunk(r.FormValue("id")); err != nil {
		redirectMsg(w, r, "/sip", "", "Не удалось удалить транк")
		return
	}
	if s.sip != nil {
		_ = s.sip.Reload()
	}
	s.audit(r, "sip_trunk.delete", r.FormValue("id"))
	redirectMsg(w, r, "/sip", "Транк удалён", "")
}

func (s *Server) adminSIPTest(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/sip", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	if s.sip == nil {
		redirectMsg(w, r, "/sip", "", "SIP-сервер не запущен")
		return
	}
	status, err := s.sip.TestRegistration(context.Background(), r.FormValue("id"))
	if err != nil {
		redirectMsg(w, r, "/sip", "", "Регистрация не удалась: "+err.Error())
		return
	}
	redirectMsg(w, r, "/sip", fmt.Sprintf("Регистрация успешна (код %d)", status.Code), "")
}

// ---------------------------------------------------------------------------
// sessions

type sessionRow struct {
	model.RadiusSession
	Phone            string
	PlanID           string
	PlanName         string
	NASName          string
	PlanIdleTimeout  int
	IdleTimeoutMin   int
	ROSIdleTimeout   int
	DropAt           int64
	DropReason       string
	DropTimeoutMin   int
	PlanTraffic      int64
	PlanSpeedDown    int
	PlanSpeedUp      int
	PlanHasThrottle  bool
	PlanThrottleSize int64
	PlanThrottleDown int
	PlanThrottleUp   int
	PlanDurationSec  int64
	HasQuota         bool
	TimeUnlimited    bool
	RemainingSec     int64
	TrafficLeft      int64
	TrafficUnlimited bool
	TrafficExhausted bool
	Throttled        bool
	SpeedLimited     bool
	ThrottleDown     int
	ThrottleUp       int
	ThrottleUntil    int64
	EndsAt           int64
	Manual           []string
	SpeedDown        int
	SpeedUp          int
	SpeedSource      string
}

func (r *sessionRow) applyPlan(plan model.Plan) {
	r.PlanName = plan.Name
	r.PlanIdleTimeout = plan.IdleTimeoutMin
	r.PlanTraffic = plan.TrafficBytes
	r.PlanSpeedDown = plan.SpeedDownKbps
	r.PlanSpeedUp = plan.SpeedUpKbps
	r.PlanHasThrottle = plan.HasThrottle()
	r.PlanThrottleSize = plan.ThrottleBytes
	r.PlanThrottleDown = plan.ThrottleDownKbps
	r.PlanThrottleUp = plan.ThrottleUpKbps
	r.PlanDurationSec = plan.DurationSec
}

func (s *Server) adminSessions(w http.ResponseWriter, r *http.Request) {
	sessions, _ := s.store.ListActiveSessions(200)
	globalIdle, _ := strconv.Atoi(strings.TrimSpace(s.store.GetSetting(model.SettingIdleTimeoutMinutes)))
	if globalIdle < 0 {
		globalIdle = 0
	}
	rosIdle, _ := strconv.Atoi(strings.TrimSpace(s.store.GetSetting(model.SettingHotspotIdleTimeoutMin)))
	if rosIdle < 0 {
		rosIdle = 0
	}
	rows := make([]sessionRow, 0, len(sessions))
	for _, sess := range sessions {
		row := sessionRow{RadiusSession: sess, NASName: s.store.NASNameByIP(sess.NASIP), PlanIdleTimeout: -1}
		if sess.UserID != "" {
			if u, uerr := s.store.GetUser(sess.UserID); uerr == nil {
				row.Phone = s.displayPhone(u.PhoneEnc)
			}
			_ = s.store.ActivateOfflineTime(sess.UserID, store.Now())
		}
		ent, err := s.store.GetActiveEntitlement(sess.UserID)
		if err != nil {
			ent, err = s.store.GetLatestEntitlement(sess.UserID)
		}
		if err == nil {
			row.HasQuota = true
			row.PlanID = ent.PlanID
			row.EndsAt = ent.EndsAt
			row.TrafficLeft = ent.TrafficLeft
			row.Throttled = ent.Throttled
			if ent.EndsAt > 0 {
				row.RemainingSec = ent.EndsAt - store.Now()
				if row.RemainingSec < 0 {
					row.RemainingSec = 0
				}
			} else {
				row.TimeUnlimited = true
			}
			if plan, perr := s.store.GetPlan(ent.PlanID); perr == nil {
				row.applyPlan(plan)
				row.TrafficUnlimited = !ent.TrafficExhausted(plan) && plan.TrafficBytes == 0 && ent.TrafficQuota == 0
				row.TrafficExhausted = ent.TrafficExhausted(plan)
				row.SpeedLimited, row.ThrottleDown, row.ThrottleUp, row.ThrottleUntil = s.throttleInfo(ent, plan)
				row.SpeedDown, row.SpeedUp = ent.EffectiveSpeeds(plan)
				row.SpeedSource = entitlementSpeedSource(ent, plan)
				row.Manual = manualOverrides(ent, plan)
			}
		} else if g, gerr := s.store.GetGrant(sess.GrantID); gerr == nil {
			row.PlanID = g.PlanID
			if plan, perr := s.store.GetPlan(g.PlanID); perr == nil {
				row.applyPlan(plan)
				row.TrafficUnlimited = plan.TrafficBytes == 0
			}
		}
		row.IdleTimeoutMin = row.PlanIdleTimeout
		if row.IdleTimeoutMin < 0 {
			row.IdleTimeoutMin = globalIdle
		}
		row.ROSIdleTimeout = rosIdle
		last := sess.LastTrafficAt
		if last <= 0 {
			last = sess.StartedAt
		}
		dropAt, dropReason, dropTimeout := int64(0), "", 0
		setDrop := func(ts int64, reason string, timeoutMin int) {
			if ts > 0 && (dropAt == 0 || ts < dropAt) {
				dropAt, dropReason, dropTimeout = ts, reason, timeoutMin
			}
		}
		if row.IdleTimeoutMin > 0 && last > 0 {
			setDrop(last+int64(row.IdleTimeoutMin)*60, "простой", row.IdleTimeoutMin)
		}
		if row.ROSIdleTimeout > 0 && last > 0 {
			setDrop(last+int64(row.ROSIdleTimeout)*60, "MikroTik", row.ROSIdleTimeout)
		}
		row.DropAt, row.DropReason, row.DropTimeoutMin = dropAt, dropReason, dropTimeout
		rows = append(rows, row)
	}
	s.adminPage(w, r, "admin_sessions", map[string]any{
		"Title":    "Сессии",
		"Page":     "sessions",
		"Sessions": rows,
	})
}

// ---------------------------------------------------------------------------
// netflow
// ---------------------------------------------------------------------------

// netflowRow enriches a flow record with UI links and the user's phone.
type netflowRow struct {
	netflow.Entry
	Phone  string
	SrcURL string
	DstURL string
}

func filterURL(base url.Values, key, value string) string {
	q := make(url.Values, len(base))
	for k, vs := range base {
		q[k] = append([]string(nil), vs...)
	}
	q.Set(key, value)
	q.Del("page")
	return "/netflow?" + q.Encode()
}

func (s *Server) adminNetflow(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.clickhouse(); ok {
		http.Redirect(w, r, "/clickhouse", http.StatusFound)
		return
	}
	s.adminPage(w, r, "admin_netflow", map[string]any{
		"Title":    "NetFlow",
		"Page":     "netflow",
		"Disabled": true,
		"Config":   s.cfg,
	})
}

func (s *Server) netflowFilter(r *http.Request) (netflow.Filter, string, string) {
	q := r.URL.Query()
	loc := s.cfg.Location
	if loc == nil {
		loc = time.Local
	}
	now := time.Now().In(loc)
	from, to := now.Add(-24*time.Hour), now
	if v := strings.TrimSpace(q.Get("from")); v != "" {
		if t, err := time.ParseInLocation("2006-01-02T15:04", v, loc); err == nil {
			from = t
		}
	}
	if v := strings.TrimSpace(q.Get("to")); v != "" {
		if t, err := time.ParseInLocation("2006-01-02T15:04", v, loc); err == nil {
			to = t
		}
	}
	if to.Before(from) {
		from, to = to, from
	}
	f := netflow.Filter{
		From:  from.Unix(),
		To:    to.Unix(),
		Query: strings.TrimSpace(q.Get("user")),
		MAC:   security.NormalizeMAC(q.Get("mac")),
		Src:   strings.TrimSpace(q.Get("src")),
		Dst:   strings.TrimSpace(q.Get("dst")),
	}
	if f.Query != "" && s.auth != nil {
		if e164, err := s.auth.NormalizePhone(f.Query); err == nil {
			if u, uerr := s.store.GetUserByPhoneHMAC(security.HMAC(s.cfg.MasterKey, e164)); uerr == nil {
				f.UserID = u.ID
			}
		}
	}
	f.Port, _ = strconv.Atoi(q.Get("port"))
	f.Protocol, _ = strconv.Atoi(q.Get("protocol"))
	if mb, err := strconv.ParseFloat(strings.ReplaceAll(q.Get("min_mb"), ",", "."), 64); err == nil && mb > 0 {
		f.MinBytes = int64(mb * 1024 * 1024)
	}
	return f, from.Format("2006-01-02T15:04"), to.Format("2006-01-02T15:04")
}

func pageURL(r *http.Request, page int) string {
	q := r.URL.Query()
	q.Set("page", strconv.Itoa(page))
	return "/netflow?" + q.Encode()
}

func (s *Server) adminNetflowExport(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/clickhouse/export?"+r.URL.RawQuery, http.StatusFound)
}

func (s *Server) adminSessionDisconnect(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/sessions", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	acctID := r.FormValue("acct_session_id")
	sess, err := s.store.GetSessionByAcctID(acctID)
	if err != nil {
		redirectMsg(w, r, "/sessions", "", "Сессия не найдена")
		return
	}
	if s.radius == nil {
		redirectMsg(w, r, "/sessions", "", "RADIUS-сервер не запущен")
		return
	}
	if sess.UserID != "" {
		if err := s.auth.ApplyCurrentPlan(sess.UserID); err != nil {
			s.log.Warn("apply current plan before disconnect", "user_id", sess.UserID, "err", err)
		}
	}
	if err := s.radius.DisconnectSessionCause(sess, "admin-disconnect"); err != nil {
		if sess.UserID != "" {
			_ = s.store.ResetUserGrantsAd(sess.UserID)
		}
		s.audit(r, "session.disconnect", acctID)
		redirectMsg(w, r, "/sessions", "", "Сессия закрыта в панели. NAS не подтвердил отключение: "+err.Error())
		return
	}
	if sess.UserID != "" {
		_ = s.store.ResetUserGrantsAd(sess.UserID)
	}
	s.audit(r, "session.disconnect", acctID)
	redirectMsg(w, r, "/sessions", "Сессия отключена", "")
}

// adminSessionResetAuth disconnects a session and also forgets the portal
// login, so the guest must authorize again with a phone, voucher or coupon.
func (s *Server) adminSessionResetAuth(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/sessions", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	acctID := r.FormValue("acct_session_id")
	sess, err := s.store.GetSessionByAcctID(acctID)
	if err != nil {
		redirectMsg(w, r, "/sessions", "", "Сессия не найдена")
		return
	}
	if s.radius != nil {
		if err := s.radius.DisconnectSessionCause(sess, "admin-reset"); err != nil {
			s.log.Warn("reset auth disconnect", "acct_session_id", acctID, "err", err)
		}
	}
	if sess.UserID != "" {
		_ = s.store.SetPortalReset(sess.UserID, store.Now())
		_ = s.store.ExpireUserGrants(sess.UserID)
		_ = s.store.ResetUserGrantsAd(sess.UserID)
	}
	s.audit(r, "session.reset_auth", acctID)
	redirectMsg(w, r, "/sessions", "Сессия сброшена: потребуется новый вход", "")
}

// ---------------------------------------------------------------------------
// paid plan orders

type orderRow struct {
	model.Order
	Phone    string
	PlanName string
}

func (s *Server) adminOrders(w http.ResponseWriter, r *http.Request) {
	orders, _ := s.store.ListOrders(300)
	rows := make([]orderRow, 0, len(orders))
	for _, o := range orders {
		row := orderRow{Order: o}
		if u, err := s.store.GetUser(o.UserID); err == nil {
			row.Phone = s.displayPhone(u.PhoneEnc)
			if row.Phone == "—" {
				row.Phone = u.Login
			}
		}
		if p, err := s.store.GetPlan(o.PlanID); err == nil {
			row.PlanName = p.Name
		}
		rows = append(rows, row)
	}
	s.adminPage(w, r, "admin_orders", map[string]any{
		"Title":       "Заказы",
		"Page":        "orders",
		"Orders":      rows,
		"PaidEnabled": s.paidPlansEnabled(),
	})
}

func (s *Server) adminOrderActivate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/orders", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	o, err := s.store.GetOrder(r.FormValue("id"))
	if err != nil {
		redirectMsg(w, r, "/orders", "", "Заказ не найден")
		return
	}
	plan, err := s.auth.ChangeUserPlan(o.UserID, o.PlanID)
	if err != nil {
		redirectMsg(w, r, "/orders", "", "Не удалось активировать тариф: "+err.Error())
		return
	}
	_ = s.store.SetOrderStatus(o.ID, "paid")
	if s.radius != nil {
		_ = s.radius.CoAUser(o.UserID)
	}
	s.audit(r, "order.activate", o.ID)
	redirectMsg(w, r, "/orders", "Тариф активирован: "+plan.Name, "")
}

func (s *Server) adminOrderCancel(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/orders", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	id := r.FormValue("id")
	if err := s.store.SetOrderStatus(id, "cancelled"); err != nil {
		redirectMsg(w, r, "/orders", "", "Не удалось отменить заказ")
		return
	}
	s.audit(r, "order.cancel", id)
	redirectMsg(w, r, "/orders", "Заказ отменён", "")
}

// ---------------------------------------------------------------------------
// OTP codes for manual delivery

type authLogRow struct {
	Time   int64
	Method string
	Phone  string
	Detail string
	Status string
	Extra  string
}

func (s *Server) adminCodes(w http.ResponseWriter, r *http.Request) {
	method := strings.TrimSpace(r.URL.Query().Get("method"))
	if method != "sms" && method != "call" {
		method = "all"
	}
	phoneText := func(enc string) string {
		if plain, err := security.Decrypt(s.cfg.MasterKey, enc); err == nil {
			return phone.FormatRU(plain)
		}
		return ""
	}
	var rows []authLogRow
	if method == "all" || method == "sms" {
		logRows, _ := s.store.ListSMSLog(300)
		for _, row := range logRows {
			if row.Template != "otp" {
				continue
			}
			rows = append(rows, authLogRow{
				Time: row.CreatedAt, Method: "sms", Phone: phoneText(row.PhoneEnc),
				Detail: row.Text, Status: row.Status, Extra: row.LastError,
			})
		}
	}
	if method == "all" || method == "call" {
		trunks, _ := s.store.ListTrunks(false)
		names := make(map[string]string, len(trunks))
		for _, t := range trunks {
			names[t.ID] = t.Name
		}
		calls, _ := s.store.ListCallAuth(300)
		for _, c := range calls {
			detail := c.DID
			if name := names[c.TrunkID]; name != "" {
				if detail != "" {
					detail += " · "
				}
				detail += name
			}
			caller := ""
			if plain, err := security.Decrypt(s.cfg.MasterKey, c.FromNumberEnc); err == nil && plain != "" {
				caller = phone.FormatRU(plain)
			}
			extra := c.IP
			if caller != "" {
				extra = "звонок с " + caller
				if c.CallID != "" {
					extra += " · " + c.CallID
				}
			} else if c.CallID != "" {
				extra = c.CallID
			}
			rows = append(rows, authLogRow{
				Time: c.CreatedAt, Method: "call", Phone: phoneText(c.PhoneEnc),
				Detail: detail, Status: c.Status, Extra: extra,
			})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Time > rows[j].Time })
	s.adminPage(w, r, "admin_codes", map[string]any{
		"Title":  "Логи авторизации",
		"Page":   "codes",
		"Rows":   rows,
		"Method": method,
	})
}

// ---------------------------------------------------------------------------
// pending manual approvals

type pendingRow struct {
	ID        string
	Kind      string
	Method    string
	Phone     string
	IP        string
	CreatedAt int64
	ExpiresAt int64
}

func (s *Server) displayPhone(enc string) string {
	plain, err := security.Decrypt(s.cfg.MasterKey, enc)
	if err != nil || plain == "" {
		return "—"
	}
	return phone.FormatRU(plain)
}

// enrichFlow links a stored flow with the RADIUS session that was active on
// its source address at the time of the flow. This also repairs records that
// were collected before session linkage worked or after a delayed export.
func (s *Server) enrichFlow(e netflow.Entry) netflow.Entry {
	if e.UserID != "" || e.SrcAddr == "" {
		return e
	}
	sess, err := s.store.FindSessionByIPAt(e.SrcAddr, e.LastSeen)
	if err != nil {
		return e
	}
	e.UserID, e.Username, e.MAC = sess.UserID, sess.Username, sess.MAC
	return e
}

// userPhone returns a formatted phone or an empty string (CSV friendly).
func (s *Server) userPhone(userID string) string {
	if userID == "" {
		return ""
	}
	u, err := s.store.GetUser(userID)
	if err != nil {
		return ""
	}
	v := s.displayPhone(u.PhoneEnc)
	if v == "—" {
		return ""
	}
	return v
}

func (s *Server) adminPending(w http.ResponseWriter, r *http.Request) {
	authReqs, _ := s.store.ListPendingAuthRequests(200)
	calls, _ := s.store.ListPendingCallAuth(200)
	rows := make([]pendingRow, 0, len(authReqs)+len(calls))
	for _, a := range authReqs {
		rows = append(rows, pendingRow{
			ID: a.ID, Kind: "auth", Method: a.Method, Phone: s.displayPhone(a.PhoneEnc),
			IP: a.IP, CreatedAt: a.CreatedAt, ExpiresAt: a.ExpiresAt,
		})
	}
	for _, c := range calls {
		rows = append(rows, pendingRow{
			ID: c.ID, Kind: "call", Method: model.MethodCall, Phone: s.displayPhone(c.PhoneEnc),
			IP: c.IP, CreatedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt,
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].CreatedAt > rows[j].CreatedAt })
	deduped := make([]pendingRow, 0, len(rows))
	seen := map[string]bool{}
	for _, row := range rows {
		key := row.Kind + "|" + row.Method + "|" + row.Phone
		if seen[key] {
			continue
		}
		seen[key] = true
		deduped = append(deduped, row)
	}
	rows = deduped
	plans, _ := s.store.ListPlans(true)
	s.adminPage(w, r, "admin_pending", map[string]any{
		"Title":   "Ожидают авторизации",
		"Page":    "pending",
		"Pending": rows,
		"Plans":   plans,
	})
}

func (s *Server) adminPendingApprove(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/pending", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	id := r.FormValue("id")
	kind := r.FormValue("kind")
	planID := r.FormValue("plan_id")
	var (
		grant model.Grant
		err   error
	)
	if kind == "call" {
		grant, err = s.auth.ApproveCall(id, planID)
	} else {
		grant, err = s.auth.ApproveAuthRequest(id, planID)
	}
	if err != nil {
		redirectMsg(w, r, "/pending", "", "Не удалось разрешить: "+err.Error())
		return
	}
	s.audit(r, "auth.manual_approve", id)
	redirectMsg(w, r, "/pending", "Доступ выдан: "+grant.Username, "")
}

func (s *Server) adminPendingReject(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/pending", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	id := r.FormValue("id")
	var err error
	if r.FormValue("kind") == "call" {
		err = s.auth.RejectCall(id)
	} else {
		err = s.auth.RejectAuthRequest(id)
	}
	if err != nil {
		redirectMsg(w, r, "/pending", "", "Не удалось отклонить заявку")
		return
	}
	s.audit(r, "auth.manual_reject", id)
	redirectMsg(w, r, "/pending", "Заявка отклонена", "")
}

// ---------------------------------------------------------------------------
// users and wallet

type userRow struct {
	ID               string
	Kind             string
	Login            string
	Phone            string
	MAC              string
	GrantUsername    string
	PlanID           string
	PlanName         string
	Status           string
	Orphan           bool
	CreatedAt        int64
	ActiveSessions   int
	HasQuota         bool
	LastUsedAt       int64
	RemainingSec     int64
	TimeUnlimited    bool
	TrafficLeft      int64
	TrafficUnlimited bool
	TrafficExhausted bool
	SpeedLimited     bool
	ThrottleDown     int
	ThrottleUp       int
	ThrottleUntil    int64
	SpeedDown        int
	SpeedUp          int
	SpeedSource      string
	EndsAt           int64
	Manual           []string
	AdExempt         bool
}

func entitlementSpeedSource(ent model.Entitlement, plan model.Plan) string {
	if ent.ManualSpeedDn > 0 || ent.ManualSpeedUp > 0 {
		if ent.CouponSpeed {
			return "купон"
		}
		return "вручную"
	}
	if ent.Throttled {
		return "после лимита"
	}
	if (ent.SpeedDownKbps > 0 || ent.SpeedUpKbps > 0) &&
		(ent.SpeedDownKbps != plan.SpeedDownKbps || ent.SpeedUpKbps != plan.SpeedUpKbps) {
		return "купон"
	}
	return ""
}

// manualOverrides lists manual changes made to an entitlement compared to its
// plan: extra traffic, a custom speed or an extended validity period.
func manualOverrides(ent model.Entitlement, plan model.Plan) []string {
	var out []string
	if ent.ManualTraffic > 0 {
		out = append(out, "трафик: +"+formatTraffic(ent.ManualTraffic))
	} else if ent.Throttled {
		if ent.TrafficQuota > 0 && ent.TrafficQuota != plan.ThrottleBytes {
			out = append(out, "трафик после лимита: "+formatTraffic(ent.TrafficQuota))
		}
	} else if ent.TrafficQuota > 0 && ent.TrafficQuota != plan.TrafficBytes {
		out = append(out, "трафик: "+formatTraffic(ent.TrafficQuota))
	}

	if ent.ManualSpeedDn > 0 || ent.ManualSpeedUp > 0 {
		label := "вручную"
		if ent.CouponSpeed {
			label = "купона"
		}
		out = append(out, "скорость "+label+": "+formatRateKbps(ent.ManualSpeedDn)+"/"+formatRateKbps(ent.ManualSpeedUp))
	} else if ent.Throttled {
		wantDown, wantUp := plan.ThrottleDownKbps, plan.ThrottleUpKbps
		if wantDown <= 0 {
			wantDown = plan.SpeedDownKbps
		}
		if wantUp <= 0 {
			wantUp = plan.SpeedUpKbps
		}
		if ent.SpeedDownKbps != wantDown || ent.SpeedUpKbps != wantUp {
			out = append(out, "скорость после лимита: "+formatRateKbps(ent.SpeedDownKbps)+"/"+formatRateKbps(ent.SpeedUpKbps))
		}
	} else if ent.SpeedDownKbps > 0 && (ent.SpeedDownKbps != plan.SpeedDownKbps || ent.SpeedUpKbps != plan.SpeedUpKbps) {
		out = append(out, "скорость купона: "+formatRateKbps(ent.SpeedDownKbps)+"/"+formatRateKbps(ent.SpeedUpKbps))
	}

	if plan.DurationSec > 0 && ent.EndsAt > 0 && ent.StartsAt > 0 {
		expected := ent.StartsAt + plan.DurationSec
		if ent.EndsAt != expected {
			diff := ent.EndsAt - expected
			if diff > 0 {
				out = append(out, "срок: +"+formatDuration(diff))
			} else if !plan.CountActiveTime {
				if ent.Source == "admin" {
					out = append(out, "срок: -"+formatDuration(-diff)+" (перенос с прошлого тарифа)")
				} else {
					out = append(out, "срок: -"+formatDuration(-diff))
				}
			}
		}
	}
	return out
}

// throttleInfo reports whether a throttle plan is currently limiting the
// subscriber and until when.
func (s *Server) throttleInfo(ent model.Entitlement, plan model.Plan) (bool, int, int, int64) {
	if plan.ThrottleDownKbps <= 0 && plan.ThrottleUpKbps <= 0 {
		return false, 0, 0, 0
	}
	if !ent.TrafficExhausted(plan) {
		return false, 0, 0, 0
	}
	down, up := ent.EffectiveSpeeds(plan)
	until := ent.EndsAt
	return true, down, up, until
}

func (s *Server) fillUserQuota(row *userRow, userID string) {
	_ = s.store.ActivateOfflineTime(userID, store.Now())
	if g, err := s.store.GetLatestGrantForUser(userID); err == nil {
		row.GrantUsername = g.Username
		row.PlanID = g.PlanID
		row.LastUsedAt = g.CreatedAt
	}
	ent, err := s.store.GetActiveEntitlement(userID)
	if err != nil {
		ent, err = s.store.GetLatestEntitlement(userID)
	}
	if err == nil {
		row.HasQuota = true
		row.PlanID = ent.PlanID
		row.EndsAt = ent.EndsAt
		row.TrafficLeft = ent.TrafficLeft
		if ent.EndsAt > 0 {
			row.RemainingSec = ent.EndsAt - store.Now()
			if row.RemainingSec < 0 {
				row.RemainingSec = 0
			}
		} else {
			row.TimeUnlimited = true
		}
		if plan, perr := s.store.GetPlan(ent.PlanID); perr == nil {
			row.PlanName = plan.Name
			row.TrafficUnlimited = !ent.TrafficExhausted(plan) && plan.TrafficBytes == 0 && ent.TrafficQuota == 0
			row.TrafficExhausted = ent.TrafficExhausted(plan)
			row.SpeedLimited, row.ThrottleDown, row.ThrottleUp, row.ThrottleUntil = s.throttleInfo(ent, plan)
			row.SpeedDown, row.SpeedUp = ent.EffectiveSpeeds(plan)
			row.SpeedSource = entitlementSpeedSource(ent, plan)
			row.Manual = manualOverrides(ent, plan)
		}
	}
	if row.PlanName == "" && row.PlanID != "" {
		if plan, perr := s.store.GetPlan(row.PlanID); perr == nil {
			row.PlanName = plan.Name
			row.TrafficUnlimited = plan.TrafficBytes == 0
		}
	}
	if sessions, err := s.store.SessionsForUser(userID); err == nil {
		row.ActiveSessions = len(sessions)
		if len(sessions) > 0 {
			row.MAC = sessions[0].MAC
			if sessions[0].UpdatedAt > row.LastUsedAt {
				row.LastUsedAt = sessions[0].UpdatedAt
			}
		}
	}
	if row.MAC == "" {
		if sess, err := s.store.LatestSessionForUser(userID); err == nil {
			row.MAC = sess.MAC
			if sess.UpdatedAt > row.LastUsedAt {
				row.LastUsedAt = sess.UpdatedAt
			}
		}
	}
}

func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	var users []model.User
	if q != "" {
		u, err := s.store.FindUser(q, "")
		if err != nil && s.auth != nil {
			if e164, nerr := s.auth.NormalizePhone(q); nerr == nil {
				u, err = s.store.FindUser("", security.HMAC(s.cfg.MasterKey, e164))
			}
		}
		if err == nil {
			users = []model.User{u}
		}
	} else {
		users, _ = s.store.ListUsers(200)
	}
	rows := make([]userRow, 0, len(users))
	for _, u := range users {
		row := userRow{
			ID: u.ID, Kind: u.Kind, Login: u.Login, Status: u.Status,
			Phone: s.displayPhone(u.PhoneEnc), MAC: u.MAC, CreatedAt: u.CreatedAt,
			AdExempt: u.AdExempt,
		}
		s.fillUserQuota(&row, u.ID)
		rows = append(rows, row)
	}
	if q != "" && len(rows) == 0 {
		if g, err := s.store.GetGrantByUsername(q); err == nil {
			row := userRow{
				ID: g.UserID, GrantUsername: g.Username, PlanID: g.PlanID,
				Status: "orphan", Orphan: true, CreatedAt: g.CreatedAt,
			}
			if u, uerr := s.store.GetUser(g.UserID); uerr == nil {
				row.Phone = s.displayPhone(u.PhoneEnc)
				row.Login = u.Login
				row.MAC = u.MAC
			}
			s.fillUserQuota(&row, g.UserID)
			rows = append(rows, row)
		}
	}
	// Remove duplicate rows for the same user or phone. Older databases may
	// contain duplicated phone users from past imports.
	deduped := make([]userRow, 0, len(rows))
	seenID := map[string]bool{}
	seenPhone := map[string]bool{}
	for _, row := range rows {
		if row.ID != "" && seenID[row.ID] {
			continue
		}
		if row.Phone != "" && row.Phone != "—" {
			if seenPhone[row.Phone] {
				continue
			}
			seenPhone[row.Phone] = true
		}
		if row.ID != "" {
			seenID[row.ID] = true
		}
		deduped = append(deduped, row)
	}
	rows = deduped
	sortBy := r.URL.Query().Get("sort")
	sort.SliceStable(rows, func(i, j int) bool {
		if sortBy == "created" {
			return rows[i].CreatedAt > rows[j].CreatedAt
		}
		if rows[i].LastUsedAt == rows[j].LastUsedAt {
			return rows[i].CreatedAt > rows[j].CreatedAt
		}
		return rows[i].LastUsedAt > rows[j].LastUsedAt
	})
	plans, _ := s.store.ListPlans(true)
	s.adminPage(w, r, "admin_users", map[string]any{
		"Title":      "Пользователи",
		"Page":       "users",
		"Users":      rows,
		"Plans":      plans,
		"Query":      q,
		"Sort":       sortBy,
		"SearchMiss": q != "" && len(rows) == 0,
	})
}

func (s *Server) adminUserCreateLocal(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/users", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	u, err := s.auth.CreateLocalUser(r.FormValue("login"), r.FormValue("password"), r.FormValue("plan_id"))
	if err != nil {
		redirectMsg(w, r, "/users", "", "Не удалось создать пользователя: "+err.Error())
		return
	}
	s.audit(r, "user.create_local", u.ID)
	redirectMsg(w, r, "/users", "Локальный пользователь создан: "+u.Login, "")
}

func (s *Server) adminUserPassword(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/users", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	userID := r.FormValue("user_id")
	if err := s.auth.SetUserPassword(userID, r.FormValue("password")); err != nil {
		redirectMsg(w, r, "/users", "", "Не удалось изменить пароль: "+err.Error())
		return
	}
	s.audit(r, "user.set_password", userID)
	redirectMsg(w, r, "/users", "Пароль изменён", "")
}

func (s *Server) adminUserExpiry(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/users", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	userID := r.FormValue("user_id")
	loc := s.cfg.Location
	if loc == nil {
		loc = time.Local
	}
	t, err := time.ParseInLocation("2006-01-02T15:04", strings.TrimSpace(r.FormValue("expires_at")), loc)
	if err != nil {
		redirectMsg(w, r, "/users", "", "Укажите дату и время окончания доступа")
		return
	}
	if err := s.auth.SetUserExpiry(userID, t.Unix()); err != nil {
		redirectMsg(w, r, "/users", "", "Не удалось изменить срок: "+err.Error())
		return
	}
	s.audit(r, "user.set_expiry", userID)
	redirectMsg(w, r, "/users", "Срок действия изменён", "")
}

func (s *Server) adminUserCoupon(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/users", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	userID := r.FormValue("user_id")
	result, err := s.auth.RedeemCoupon(userID, r.FormValue("code"), "")
	if err != nil {
		redirectMsg(w, r, "/users", "", "Не удалось применить купон: "+err.Error())
		return
	}
	s.audit(r, "user.redeem_coupon", userID)
	redirectMsg(w, r, "/users", "Купон применён: "+result, "")
}

func (s *Server) adminUserVIP(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/users", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	userID := r.FormValue("user_id")
	exempt := r.FormValue("exempt") == "1"
	if err := s.store.SetUserAdExempt(userID, exempt); err != nil {
		redirectMsg(w, r, "/users", "", "Не удалось изменить VIP-статус")
		return
	}
	s.audit(r, "user.vip", userID)
	if exempt {
		redirectMsg(w, r, "/users", "Пользователь отмечен как VIP: принудительная реклама отключена", "")
	} else {
		redirectMsg(w, r, "/users", "VIP-статус снят", "")
	}
}

func (s *Server) adminUserPlan(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/users", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	userID, planID := r.FormValue("user_id"), r.FormValue("plan_id")
	plan, err := s.auth.ChangeUserPlan(userID, planID)
	if err != nil {
		redirectMsg(w, r, "/users", "", "Не удалось сменить тариф: "+err.Error())
		return
	}
	if s.radius != nil {
		_ = s.radius.CoAUser(userID)
	}
	s.audit(r, "user.change_plan", userID)
	redirectMsg(w, r, "/users", "Тариф изменён: "+plan.Name, "")
}

func (s *Server) adminUserAddTraffic(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/users", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	userID := r.FormValue("user_id")
	bytes := formGB(r, "traffic_gb")
	if err := s.auth.AddUserTraffic(userID, bytes); err != nil {
		redirectMsg(w, r, "/users", "", "Не удалось добавить трафик: "+err.Error())
		return
	}
	if s.radius != nil {
		_ = s.radius.CoAUser(userID)
	}
	s.audit(r, "user.add_traffic", userID)
	redirectMsg(w, r, "/users", "Трафик добавлен", "")
}

func (s *Server) adminUserAddTime(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/users", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	userID := r.FormValue("user_id")
	seconds := int64(formFloat(r, "time_hours", 0) * 3600)
	if err := s.auth.AddUserTime(userID, seconds); err != nil {
		redirectMsg(w, r, "/users", "", "Не удалось добавить время: "+err.Error())
		return
	}
	if s.radius != nil {
		_ = s.radius.CoAUser(userID)
	}
	s.audit(r, "user.add_time", userID)
	redirectMsg(w, r, "/users", "Время добавлено", "")
}

func (s *Server) adminUserSetSpeed(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/users", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	userID := r.FormValue("user_id")
	kbps, err := parseRateKbpsStrict(r.FormValue("speed_kbps"))
	if err != nil {
		redirectMsg(w, r, "/users", "", "Скорость: "+err.Error())
		return
	}
	if err := s.auth.SetUserSpeed(userID, kbps); err != nil {
		redirectMsg(w, r, "/users", "", "Не удалось изменить скорость: "+err.Error())
		return
	}
	if s.radius != nil {
		if err := s.radius.CoAUser(userID); err != nil {
			s.audit(r, "user.set_speed", userID)
			redirectMsg(w, r, "/users", "", "Скорость сохранена, но CoA не применён: "+err.Error())
			return
		}
	}
	s.audit(r, "user.set_speed", userID)
	redirectMsg(w, r, "/users", "Скорость изменена", "")
}

func (s *Server) adminUserResetQuota(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/users", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	userID := r.FormValue("user_id")
	if err := s.auth.ResetUserQuota(userID, r.FormValue("plan_id")); err != nil {
		redirectMsg(w, r, "/users", "", "Не удалось сбросить тариф: "+err.Error())
		return
	}
	if s.radius != nil {
		_ = s.radius.CoAUser(userID)
	}
	s.audit(r, "user.reset_quota", userID)
	redirectMsg(w, r, "/users", "Тариф обнулён, пользователь может авторизоваться заново", "")
}

func (s *Server) adminUserAdReset(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/users", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	userID := r.FormValue("user_id")
	if err := s.store.ResetUserAdState(userID); err != nil {
		redirectMsg(w, r, "/users", "", "Не удалось сбросить показ рекламы")
		return
	}
	s.audit(r, "user.ad_reset", userID)
	redirectMsg(w, r, "/users", "Реклама снова будет показана при следующем входе", "")
}

func (s *Server) adminUserResetAuth(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/users", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	userID := r.FormValue("user_id")
	if userID == "" {
		redirectMsg(w, r, "/users", "", "Пользователь не указан")
		return
	}
	now := store.Now()
	if err := s.store.SetPortalReset(userID, now); err != nil {
		redirectMsg(w, r, "/users", "", "Не удалось сбросить авторизацию")
		return
	}
	_ = s.store.ExpireUserGrants(userID)
	if s.radius != nil {
		if err := s.radius.DisconnectUserCause(userID, "admin-reset"); err != nil {
			s.log.Warn("reset auth disconnect", "user_id", userID, "err", err)
		}
	}
	s.audit(r, "user.reset_auth", userID)
	redirectMsg(w, r, "/users", "Авторизация сброшена: клиенту нужно войти заново", "")
}

func (s *Server) adminUserStatus(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/users", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	userID := r.FormValue("user_id")
	status := r.FormValue("status")
	if status != "active" && status != "blocked" {
		redirectMsg(w, r, "/users", "", "Неизвестный статус пользователя")
		return
	}
	if err := s.store.SetUserStatus(userID, status); err != nil {
		redirectMsg(w, r, "/users", "", "Не удалось изменить пользователя")
		return
	}
	if status == "blocked" {
		_ = s.store.RevokeUserAccess(userID)
		_ = s.store.SetPortalReset(userID, store.Now())
		if s.radius != nil {
			if err := s.radius.DisconnectUserCause(userID, "admin-block"); err != nil {
				s.log.Warn("block user disconnect", "user_id", userID, "err", err)
			}
		}
	}
	s.audit(r, "user.status", userID)
	redirectMsg(w, r, "/users", "Статус пользователя изменён", "")
}

func (s *Server) adminUserRevoke(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/users", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	userID := r.FormValue("user_id")
	if userID == "" {
		redirectMsg(w, r, "/users", "", "Пользователь не указан")
		return
	}
	if err := s.store.RevokeUserAccess(userID); err != nil {
		redirectMsg(w, r, "/users", "", "Не удалось отозвать доступ: "+err.Error())
		return
	}
	_ = s.store.SetPortalReset(userID, store.Now())
	if s.radius != nil {
		if err := s.radius.DisconnectUserCause(userID, "admin-revoke"); err != nil {
			s.log.Warn("revoke user disconnect", "user_id", userID, "err", err)
		}
	}
	s.audit(r, "user.revoke_access", userID)
	redirectMsg(w, r, "/users", "Доступ, тариф и купоны пользователя отозваны", "")
}

func (s *Server) adminUserDelete(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/users", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	userID := r.FormValue("user_id")
	if userID == "" {
		redirectMsg(w, r, "/users", "", "Пользователь не указан")
		return
	}
	if s.radius != nil {
		_ = s.radius.DisconnectUserCause(userID, "admin-delete")
	}
	if err := s.store.DeleteUser(userID); err != nil {
		redirectMsg(w, r, "/users", "", "Не удалось удалить пользователя: "+err.Error())
		return
	}
	s.audit(r, "user.delete", userID)
	redirectMsg(w, r, "/users", "Пользователь удалён", "")
}

func adminLogin(r *http.Request) string {
	if a, ok := r.Context().Value(ctxAdmin).(store.AdminUser); ok {
		return a.Login
	}
	return "system"
}

// ---------------------------------------------------------------------------
// reports

func (s *Server) adminReports(w http.ResponseWriter, r *http.Request) {
	loc := s.cfg.Location
	today := startOfToday(loc)
	weekAgoDate := time.Unix(today-7*86400, 0).In(loc).Format("2006-01-02")
	topTraffic, _ := s.store.TrafficByUser(weekAgoDate, 20)
	audit, _ := s.store.ListAudit(50)
	funnel := s.store.AuthCounters(today)
	smsSummary := s.store.SMSSummary(today)
	data := map[string]any{
		"Title":      "Отчёты",
		"Page":       "reports",
		"TopTraffic": topTraffic,
		"Audit":      audit,
		"Funnel":     funnel,
		"SMS":        smsSummary,
		"AYesterday": startOfToday(loc) - 86400,
	}
	if s.sip != nil {
		data["SIPStatus"] = s.sip.Statuses()
	}
	s.adminPage(w, r, "admin_reports", data)
}

// ---------------------------------------------------------------------------
// settings

func timeoutWarnings(settings map[string]string) []string {
	num := func(key string) int {
		n, _ := strconv.Atoi(strings.TrimSpace(settings[key]))
		return n
	}
	appIdle := num(model.SettingIdleTimeoutMinutes)
	rosIdle := num(model.SettingHotspotIdleTimeoutMin)
	dhcp := num(model.SettingDHCPLeaseMinutes)
	interim := num(model.SettingRadiusInterimSeconds)
	if interim <= 0 {
		interim = 10
	}
	var out []string
	if appIdle > 0 && rosIdle > 0 {
		out = append(out, "Активны два таймаута простоя: в MikroSpot64 и в MikroTik. Оставьте один, иначе сессия завершится по более короткому.")
		if rosIdle < appIdle {
			out = append(out, "RouterOS отключит сессию раньше MikroSpot64: idle-timeout в MikroTik меньше.")
		}
	}
	maxIdle := appIdle
	if rosIdle > maxIdle {
		maxIdle = rosIdle
	}
	if maxIdle > 0 && dhcp > 0 && dhcp < maxIdle+5 {
		out = append(out, "DHCP lease меньше таймаута простоя. Увеличьте lease-time, иначе телефон может потерять IP раньше завершения сессии.")
	}
	if dhcp > 0 && dhcp < interim*3 {
		out = append(out, "DHCP lease слишком мал для выбранного RADIUS interim. Рекомендуется lease не меньше 3 интервалов accounting.")
	}
	return out
}

func (s *Server) adminSettings(w http.ResponseWriter, r *http.Request) {
	settings := s.store.Settings()
	trunks, _ := s.store.ListTrunks(false)
	plans, _ := s.store.ListPlans(true)
	tzOptions := timezoneOptions
	currentTZ := settings[model.SettingTimezone]
	found := false
	for _, o := range tzOptions {
		if o.Value == currentTZ {
			found = true
		}
	}
	if currentTZ != "" && !found {
		tzOptions = append(tzOptions, timezoneOption{Value: currentTZ, Label: currentTZ})
	}
	lastFTP, _ := strconv.ParseInt(settings[model.SettingBackupFTPLastAt], 10, 64)
	ftpLast := "—"
	if lastFTP > 0 {
		ftpLast = s.formatTime(lastFTP)
	}
	s.adminPage(w, r, "admin_settings", map[string]any{
		"Title":           "Настройки",
		"Page":            "settings",
		"Settings":        settings,
		"Trunks":          trunks,
		"Plans":           plans,
		"Timezones":       tzOptions,
		"Config":          s.cfg,
		"TrunkCount":      len(trunks),
		"FTPEnabled":      settings[model.SettingBackupFTPEnabled] == "true",
		"FTPLastAt":       ftpLast,
		"FTPPasswordSet":  settings[model.SettingBackupFTPPasswordEnc] != "",
		"TimeoutWarnings": timeoutWarnings(settings),
	})
}

type timezoneOption struct {
	Value string
	Label string
}

var timezoneOptions = []timezoneOption{
	{"UTC", "UTC+0"},
	{"Europe/Kaliningrad", "UTC+2 — Калининград"},
	{"Europe/Moscow", "UTC+3 — Москва"},
	{"Europe/Samara", "UTC+4 — Самара"},
	{"Asia/Yekaterinburg", "UTC+5 — Екатеринбург"},
	{"Asia/Omsk", "UTC+6 — Омск"},
	{"Asia/Krasnoyarsk", "UTC+7 — Красноярск"},
	{"Asia/Irkutsk", "UTC+8 — Иркутск"},
	{"Asia/Yakutsk", "UTC+9 — Якутск"},
	{"Asia/Vladivostok", "UTC+10 — Владивосток"},
	{"Asia/Magadan", "UTC+11 — Магадан"},
	{"Asia/Kamchatka", "UTC+12 — Камчатка"},
}

func (s *Server) adminSettingsSave(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/settings", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	smsOn := r.FormValue("sms_enabled") != ""
	updates := map[string]string{
		model.SettingSiteName:        strings.TrimSpace(r.FormValue("site_name")),
		model.SettingTimezone:        strings.TrimSpace(r.FormValue("timezone")),
		model.SettingPortalBaseURL:   strings.TrimRight(strings.TrimSpace(r.FormValue("portal_base_url")), "/"),
		model.SettingWiFiSSID:        strings.TrimSpace(r.FormValue("wifi_ssid")),
		model.SettingWiFiPassword:    strings.TrimSpace(r.FormValue("wifi_password")),
		model.SettingSIPNumber:       strings.TrimSpace(r.FormValue("sip_number")),
		model.SettingHotspotLoginURL: strings.TrimSpace(r.FormValue("hotspot_login_url")),
		model.SettingBrandName:       strings.TrimSpace(r.FormValue("brand_name")),
		model.SettingBrandIcon:       strings.TrimSpace(r.FormValue("brand_icon")),
		model.SettingRedirectURL:     strings.TrimSpace(r.FormValue("redirect_url")), model.SettingSMSOTPTemplate: strings.TrimSpace(r.FormValue("sms_template")),
		model.SettingPortalSession: func() string {
			days := strings.TrimSpace(r.FormValue("portal_session_days"))
			if days == "" {
				return "14"
			}
			n, err := strconv.Atoi(days)
			if err != nil || n < 1 || n > 365 {
				return "14"
			}
			return strconv.Itoa(n)
		}(),
		model.SettingPortalSliding: func() string {
			if r.FormValue("portal_session_sliding") != "" {
				return "true"
			}
			return "false"
		}(),
		model.SettingLogRetentionDays: func() string {
			days := strings.TrimSpace(r.FormValue("log_retention_days"))
			if days == "" {
				return "365"
			}
			n, err := strconv.Atoi(days)
			if err != nil || n < 1 || n > 3650 {
				return "365"
			}
			return strconv.Itoa(n)
		}(),
		model.SettingIdleTimeoutMinutes: func() string {
			v := strings.TrimSpace(r.FormValue("idle_timeout_minutes"))
			if v == "" {
				return "60"
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return "60"
			}
			if n > 1440 {
				n = 1440
			}
			return strconv.Itoa(n)
		}(),
		model.SettingIdleTrafficThresholdKB: func() string {
			v := strings.TrimSpace(r.FormValue("idle_traffic_threshold_kb"))
			if v == "" {
				return "1"
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return "4"
			}
			if n > 10240 {
				n = 10240
			}
			return strconv.Itoa(n)
		}(),
		model.SettingHotspotIdleTimeoutMin: func() string {
			v := strings.TrimSpace(r.FormValue("hotspot_idle_timeout_minutes"))
			if v == "" {
				return "0"
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return "0"
			}
			if n > 1440 {
				n = 1440
			}
			return strconv.Itoa(n)
		}(),
		model.SettingDHCPLeaseMinutes: func() string {
			v := strings.TrimSpace(r.FormValue("dhcp_lease_minutes"))
			if v == "" {
				return "480"
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return "480"
			}
			if n > 43200 {
				n = 43200
			}
			return strconv.Itoa(n)
		}(),
		model.SettingRadiusInterimSeconds: func() string {
			v := strings.TrimSpace(r.FormValue("radius_interim_seconds"))
			if v == "" {
				return "10"
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 5 {
				return "10"
			}
			if n > 300 {
				n = 300
			}
			return strconv.Itoa(n)
		}(),
	}
	tz := strings.TrimSpace(r.FormValue("timezone"))
	loc, err := time.LoadLocation(tz)
	if err != nil {
		redirectMsg(w, r, "/settings", "", "Неверный часовой пояс")
		return
	}
	updates[model.SettingTimezone] = tz
	if secret := strings.TrimSpace(r.FormValue("radius_secret")); secret != "" {
		if len(secret) < 8 {
			redirectMsg(w, r, "/settings", "", "RADIUS-секрет должен быть не короче 8 символов")
			return
		}
		updates[model.SettingRadiusSecret] = secret
	}
	planID := strings.TrimSpace(r.FormValue("default_plan"))
	if planID != "" {
		plan, err := s.store.GetPlan(planID)
		if err != nil || !plan.Active {
			redirectMsg(w, r, "/settings", "", "Выбранный тариф недоступен")
			return
		}
	}
	updates[model.SettingDefaultPlan] = planID
	if r.FormValue("block_random_mac") != "" {
		updates[model.SettingBlockRandomMAC] = "true"
	} else {
		updates[model.SettingBlockRandomMAC] = "false"
	}
	if smsOn {
		updates[model.SettingSMSEnabled] = "true"
	} else {
		updates[model.SettingSMSEnabled] = "false"
	}
	primary := r.FormValue("auth_primary")
	fallback := r.FormValue("auth_fallback")
	valid := func(v string) bool {
		return v == model.MethodCall || v == model.MethodSMS || v == "none"
	}
	if !smsOn {
		// SMS is disabled: never keep it as an auth method. Promote the
		// fallback if the primary was SMS, and clear SMS from the fallback.
		if primary == model.MethodSMS {
			primary = fallback
		}
		if primary == model.MethodSMS {
			primary = "none"
		}
		if fallback == model.MethodSMS {
			fallback = "none"
		}
	}
	if valid(primary) {
		updates[model.SettingAuthPrimary] = primary
	}
	if valid(fallback) {
		updates[model.SettingAuthFallback] = fallback
	}
	if err := s.store.SetSettings(updates); err != nil {
		redirectMsg(w, r, "/settings", "", "Не удалось сохранить настройки")
		return
	}
	s.cfg.Location = loc
	s.audit(r, "settings.update", "settings")
	redirectMsg(w, r, "/settings", "Настройки сохранены", "")
}

func (s *Server) adminSettingsResetData(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/settings", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	if strings.TrimSpace(r.FormValue("confirm")) != "УДАЛИТЬ" {
		redirectMsg(w, r, "/settings", "", "Введите слово УДАЛИТЬ для подтверждения")
		return
	}
	opts := store.ResetOptions{
		Users:         r.FormValue("reset_users") != "",
		Plans:         r.FormValue("reset_plans") != "",
		Coupons:       r.FormValue("reset_coupons") != "",
		Sessions:      r.FormValue("reset_sessions") != "",
		Audit:         r.FormValue("reset_audit") != "",
		Ads:           r.FormValue("reset_ads") != "",
		NAS:           r.FormValue("reset_nas") != "",
		SIP:           r.FormValue("reset_sip") != "",
		SMS:           r.FormValue("reset_sms") != "",
		RecreatePlans: r.FormValue("reset_recreate_plans") != "",
	}
	if !opts.Users && !opts.Plans && !opts.Coupons && !opts.Sessions &&
		!opts.Audit && !opts.Ads && !opts.NAS && !opts.SIP && !opts.SMS &&
		!opts.RecreatePlans {
		redirectMsg(w, r, "/settings", "", "Выберите, что удалить")
		return
	}
	var selected []string
	for _, item := range []struct {
		on    bool
		label string
	}{
		{opts.Users, "пользователи"},
		{opts.Plans || opts.RecreatePlans, "тарифы"},
		{opts.Coupons, "купоны и ваучеры"},
		{opts.Sessions, "сессии и события"},
		{opts.Audit, "журнал действий"},
		{opts.Ads, "реклама"},
		{opts.NAS, "NAS"},
		{opts.SIP, "SIP-транки"},
		{opts.SMS, "SMS-шлюзы"},
	} {
		if item.on {
			selected = append(selected, item.label)
		}
	}
	if err := s.store.ResetData(opts); err != nil {
		redirectMsg(w, r, "/settings", "", "Не удалось удалить данные: "+err.Error())
		return
	}
	msg := "Удалено: " + strings.Join(selected, ", ") + ". Настройки и администраторы сохранены."
	if opts.RecreatePlans {
		msg = "Удалено: " + strings.Join(selected, ", ") + ". Тарифы по умолчанию созданы."
	}
	s.audit(r, "settings.reset_data", strings.Join(selected, ", "))
	redirectMsg(w, r, "/settings", msg, "")
}

// ---------------------------------------------------------------------------
// help

func (s *Server) adminHelp(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	if kind == "" {
		if s.smsEnabled() {
			kind = "sms"
		} else {
			kind = "law"
		}
	}
	s.adminPage(w, r, "admin_help", map[string]any{
		"Title": "Справка",
		"Page":  "help",
		"Kind":  kind,
	})
}

// ---------------------------------------------------------------------------
// backup

func (s *Server) adminBackupCreate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/settings", "", "CSRF-токен неверен")
		return
	}
	path, err := s.store.Backup(s.cfg.BackupsDir)
	if err != nil {
		redirectMsg(w, r, "/settings", "", "Бэкап не удался: "+err.Error())
		return
	}
	s.audit(r, "backup.create", filepath.Base(path))
	redirectMsg(w, r, "/settings", "Бэкап создан: "+filepath.Base(path), "")
}

func (s *Server) adminSettingsFTPSave(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/settings", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	host := strings.TrimSpace(r.FormValue("backup_ftp_host"))
	enabled := r.FormValue("backup_ftp_enabled") != ""
	if enabled && host == "" {
		redirectMsg(w, r, "/settings", "", "Укажите FTP-сервер")
		return
	}
	port, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("backup_ftp_port")))
	if port <= 0 || port > 65535 {
		port = 21
	}
	keep, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("backup_ftp_keep")))
	if keep < 0 || keep > 365 {
		keep = 7
	}
	schedule := strings.TrimSpace(r.FormValue("backup_ftp_time"))
	if _, err := time.Parse("15:04", schedule); err != nil {
		schedule = "03:00"
	}
	dir := strings.TrimSpace(r.FormValue("backup_ftp_dir"))
	if dir == "" {
		dir = "/"
	}
	updates := map[string]string{
		model.SettingBackupFTPEnabled: strings.TrimSpace(strings.ToLower(strconv.FormatBool(enabled))),
		model.SettingBackupFTPHost:    host,
		model.SettingBackupFTPPort:    strconv.Itoa(port),
		model.SettingBackupFTPUser:    strings.TrimSpace(r.FormValue("backup_ftp_user")),
		model.SettingBackupFTPDir:     dir,
		model.SettingBackupFTPTime:    schedule,
		model.SettingBackupFTPKeep:    strconv.Itoa(keep),
	}
	if pw := r.FormValue("backup_ftp_password"); pw != "" {
		enc, err := security.Encrypt(s.cfg.MasterKey, pw)
		if err != nil {
			redirectMsg(w, r, "/settings", "", "Не удалось сохранить FTP-пароль")
			return
		}
		updates[model.SettingBackupFTPPasswordEnc] = enc
	}
	if r.FormValue("backup_ftp_clear_password") != "" {
		updates[model.SettingBackupFTPPasswordEnc] = ""
	}
	if err := s.store.SetSettings(updates); err != nil {
		redirectMsg(w, r, "/settings", "", err.Error())
		return
	}
	s.audit(r, "backup.ftp_settings", host)
	redirectMsg(w, r, "/settings", "Настройки FTP сохранены", "")
}

func (s *Server) adminBackupFTP(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/settings", "", "CSRF-токен неверен")
		return
	}
	if err := backup.Run(s.store, s.cfg, s.log); err != nil {
		redirectMsg(w, r, "/settings", "", "FTP: "+err.Error())
		return
	}
	s.audit(r, "backup.ftp_manual", "manual")
	redirectMsg(w, r, "/settings", "Бэкап выгружен на FTP", "")
}

func (s *Server) adminBackupDownload(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	if name == "" || name != filepath.Base(name) || !strings.HasPrefix(name, "auth-") || !strings.HasSuffix(name, ".db") {
		http.Error(w, "invalid file", http.StatusBadRequest)
		return
	}
	path := filepath.Join(s.cfg.BackupsDir, name)
	if _, err := os.Stat(path); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename="+name)
	http.ServeFile(w, r, path)
}

func startOfToday(loc *time.Location) int64 {
	if loc == nil {
		loc = time.Local
	}
	now := time.Now().In(loc)
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc).Unix()
}

package web

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"hotspot/internal/security"
	"hotspot/internal/store"
)

type sessionLogFilters struct {
	From      string
	To        string
	Q         string
	Status    string
	UserID    string
	PlanID    string
	FromUnix  int64
	ToUnix    int64
	PhoneHMAC string
}

func (f sessionLogFilters) values() url.Values {
	v := url.Values{}
	if f.From != "" {
		v.Set("from", f.From)
	}
	if f.To != "" {
		v.Set("to", f.To)
	}
	if f.Q != "" {
		v.Set("q", f.Q)
	}
	if f.Status != "" && f.Status != "all" {
		v.Set("status", f.Status)
	}
	if f.UserID != "" {
		v.Set("user_id", f.UserID)
	}
	if f.PlanID != "" {
		v.Set("plan_id", f.PlanID)
	}
	return v
}

func (s *Server) parseSessionLogFilters(r *http.Request) sessionLogFilters {
	f := sessionLogFilters{
		From:   strings.TrimSpace(r.URL.Query().Get("from")),
		To:     strings.TrimSpace(r.URL.Query().Get("to")),
		Q:      strings.TrimSpace(r.URL.Query().Get("q")),
		Status: strings.TrimSpace(r.URL.Query().Get("status")),
		UserID: strings.TrimSpace(r.URL.Query().Get("user_id")),
		PlanID: strings.TrimSpace(r.URL.Query().Get("plan_id")),
	}
	if f.Status != "active" && f.Status != "ended" {
		f.Status = "all"
	}
	loc := s.cfg.Location
	if loc == nil {
		loc = time.UTC
	}
	now := time.Now().In(loc)
	if f.To == "" {
		f.To = now.Format("2006-01-02")
	}
	if f.From == "" {
		f.From = now.AddDate(0, 0, -7).Format("2006-01-02")
	}
	if t, err := time.ParseInLocation("2006-01-02", f.From, loc); err == nil {
		f.FromUnix = t.Unix()
	}
	if t, err := time.ParseInLocation("2006-01-02", f.To, loc); err == nil {
		f.ToUnix = t.Add(24*time.Hour).Unix() - 1
	}
	if f.Q != "" && s.auth != nil {
		if e164, err := s.auth.NormalizePhone(f.Q); err == nil {
			f.PhoneHMAC = security.HMAC(s.cfg.MasterKey, e164)
		}
	}
	return f
}

type sessionLogView struct {
	store.SessionLogRow
	Phone      string
	Device     string
	NASName    string
	Duration   int64
	Download   int64
	Upload     int64
	Total      int64
	Terminate  string
	NetflowURL string
}

func (s *Server) adminSessionLogs(w http.ResponseWriter, r *http.Request) {
	f := s.parseSessionLogFilters(r)
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	const pageSize = 50
	res, err := s.store.ListSessionLogs(store.SessionLogFilter{
		From:      f.FromUnix,
		To:        f.ToUnix,
		Query:     f.Q,
		PhoneHMAC: f.PhoneHMAC,
		UserID:    f.UserID,
		Status:    f.Status,
		PlanID:    f.PlanID,
		Limit:     pageSize,
		Offset:    (page - 1) * pageSize,
	})
	if err != nil {
		s.log.Error("session logs", "err", err)
	}
	now := store.Now()
	rows := make([]sessionLogView, 0, len(res.Rows))
	for _, row := range res.Rows {
		v := sessionLogView{SessionLogRow: row}
		v.NASName = s.store.NASNameByIP(row.NASIP)
		v.Phone = s.displayPhone(row.PhoneEnc)
		if v.Phone == "-" || v.Phone == "" {
			if row.Login != "" {
				v.Phone = row.Login
			} else {
				v.Phone = row.Username
			}
		}
		v.Device = deviceName(row.UserAgent)
		dur := row.SessionTime
		if dur <= 0 {
			dur = row.UpdatedAt - row.StartedAt
		}
		if row.Active && row.StartedAt > 0 {
			if d := now - row.StartedAt; d > dur {
				dur = d
			}
		}
		if dur < 0 {
			dur = 0
		}
		v.Duration = dur
		v.Download = row.OutputOctets
		v.Upload = row.InputOctets
		v.Total = v.Download + v.Upload
		v.Terminate = terminateCauseText(row.TerminateCause)
		end := row.StartedAt + v.Duration
		if row.Active {
			end = now
		}
		if end <= row.StartedAt {
			end = row.StartedAt + 60
		}
		q := url.Values{}
		q.Set("from", s.netflowTime(row.StartedAt-60))
		q.Set("to", s.netflowTime(end+300))
		if v.Phone != "" && v.Phone != "—" {
			q.Set("user", v.Phone)
		} else if row.Login != "" {
			q.Set("user", row.Login)
		}
		if row.MAC != "" {
			q.Set("mac", row.MAC)
		}
		v.NetflowURL = "/netflow?" + q.Encode()
		rows = append(rows, v)
	}
	pages := (res.Total + pageSize - 1) / pageSize
	if pages < 1 {
		pages = 1
	}
	pageURL := func(n int) string {
		v := f.values()
		v.Set("page", strconv.Itoa(n))
		return "/logs?" + v.Encode()
	}
	prevURL, nextURL := "", ""
	if page > 1 {
		prevURL = pageURL(page - 1)
	}
	if page < pages {
		nextURL = pageURL(page + 1)
	}
	exportValues := f.values()
	s.adminPage(w, r, "admin_session_logs", map[string]any{
		"Title":         "Логи сессий",
		"Page":          "logs",
		"Filters":       f,
		"Rows":          rows,
		"Total":         res.Total,
		"TotalIn":       res.TotalIn,
		"TotalOut":      res.TotalOut,
		"TotalTime":     res.TotalTime,
		"PageNum":       page,
		"Pages":         pages,
		"PrevURL":       prevURL,
		"NextURL":       nextURL,
		"ExportURL":     "/logs/export?" + exportValues.Encode(),
		"RetentionDays": s.store.LogRetentionDays(),
		"ClickHouse":    s.cfg.AuthExportURL != "",
		"BufferHours":   s.cfg.AuthLogBufferHours,
	})
}

func (s *Server) adminSessionLogsExport(w http.ResponseWriter, r *http.Request) {
	f := s.parseSessionLogFilters(r)
	res, err := s.store.ListSessionLogs(store.SessionLogFilter{
		From:      f.FromUnix,
		To:        f.ToUnix,
		Query:     f.Q,
		PhoneHMAC: f.PhoneHMAC,
		UserID:    f.UserID,
		Status:    f.Status,
		PlanID:    f.PlanID,
		Limit:     50000,
	})
	if err != nil {
		http.Error(w, "cannot load sessions", http.StatusInternalServerError)
		return
	}
	now := store.Now()
	headers := []string{
		"Начало", "Телефон", "Логин", "MAC", "Устройство", "IP", "NAS",
		"Тариф", "Длительность, сек", "Длительность", "Скачано, байт", "Скачано",
		"Отдано, байт", "Всего, байт", "Статус", "Причина завершения", "User-Agent", "Session ID",
	}
	rows := make([][]any, 0, len(res.Rows))
	for _, row := range res.Rows {
		phone := s.displayPhone(row.PhoneEnc)
		if phone == "-" || phone == "" {
			if row.Login != "" {
				phone = row.Login
			} else {
				phone = row.Username
			}
		}
		dur := row.SessionTime
		if dur <= 0 {
			dur = row.UpdatedAt - row.StartedAt
		}
		if row.Active && row.StartedAt > 0 {
			if d := now - row.StartedAt; d > dur {
				dur = d
			}
		}
		if dur < 0 {
			dur = 0
		}
		status := "завершена"
		if row.Active {
			status = "активна"
		}
		nas := row.NASIP
		if name := s.store.NASNameByIP(row.NASIP); name != "" {
			nas = name + " (" + row.NASIP + ")"
		}
		rows = append(rows, []any{
			s.formatTime(row.StartedAt), phone, row.Login, row.MAC, deviceName(row.UserAgent),
			row.IP, nas, row.PlanName, dur, formatDuration(dur),
			row.OutputOctets, formatBytes(row.OutputOctets),
			row.InputOctets, row.InputOctets + row.OutputOctets,
			status, terminateCauseText(row.TerminateCause), row.UserAgent, row.AcctSessionID,
		})
	}
	loc := s.cfg.Location
	if loc == nil {
		loc = time.UTC
	}
	filename := "sessions-" + time.Now().In(loc).Format("20060102-1504") + ".xlsx"
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	if err := writeXLSX(w, "Sessions", headers, rows); err != nil {
		s.log.Error("session logs xlsx", "err", err)
		return
	}
	s.audit(r, "logs.export", fmt.Sprintf("%d rows", len(rows)))
}

func deviceName(ua string) string {
	raw := strings.TrimSpace(ua)
	if raw == "" {
		return "—"
	}
	lower := strings.ToLower(raw)
	osName := "Устройство"
	version := ""
	model := ""
	switch {
	case strings.Contains(lower, "android"):
		osName = "Android"
		if m := regexp.MustCompile(`Android\s+([^;)]+)`).FindStringSubmatch(raw); len(m) > 1 {
			version = strings.TrimSpace(m[1])
		}
		if i := strings.Index(raw, " Build/"); i > 0 {
			if start := strings.LastIndex(raw[:i], ";"); start >= 0 {
				model = strings.TrimSpace(raw[start+1 : i])
			}
		}
	case strings.Contains(lower, "iphone"):
		osName = "iPhone"
		if m := regexp.MustCompile(`OS\s+(\d+[_\d]*)`).FindStringSubmatch(raw); len(m) > 1 {
			version = strings.ReplaceAll(m[1], "_", ".")
		}
	case strings.Contains(lower, "ipad"):
		osName = "iPad"
		if m := regexp.MustCompile(`OS\s+(\d+[_\d]*)`).FindStringSubmatch(raw); len(m) > 1 {
			version = strings.ReplaceAll(m[1], "_", ".")
		}
	case strings.Contains(lower, "windows"):
		osName = "Windows"
		switch {
		case strings.Contains(lower, "windows nt 10.0"):
			version = "10/11"
		case strings.Contains(lower, "windows nt 6.3"):
			version = "8.1"
		case strings.Contains(lower, "windows nt 6.2"):
			version = "8"
		case strings.Contains(lower, "windows nt 6.1"):
			version = "7"
		}
	case strings.Contains(lower, "macintosh"), strings.Contains(lower, "mac os x"):
		osName = "macOS"
		if m := regexp.MustCompile(`Mac OS X\s+(\d+[_\d]*)`).FindStringSubmatch(raw); len(m) > 1 {
			version = strings.ReplaceAll(m[1], "_", ".")
		}
	case strings.Contains(lower, "linux"):
		osName = "Linux"
	}
	browser := ""
	browserVersion := ""
	switch {
	case strings.Contains(lower, "yabrowser"):
		browser = "Yandex"
		if m := regexp.MustCompile(`YaBrowser/(\d+)`).FindStringSubmatch(raw); len(m) > 1 {
			browserVersion = m[1]
		}
	case strings.Contains(lower, "opr/"), strings.Contains(lower, "opera"):
		browser = "Opera"
		if m := regexp.MustCompile(`(?:OPR|Opera)/(\d+)`).FindStringSubmatch(raw); len(m) > 1 {
			browserVersion = m[1]
		}
	case strings.Contains(lower, "edg/"), strings.Contains(lower, "edga/"), strings.Contains(lower, "edgios/"):
		browser = "Edge"
		if m := regexp.MustCompile(`(?:Edg|EdgA|EdgiOS)/(\d+)`).FindStringSubmatch(raw); len(m) > 1 {
			browserVersion = m[1]
		}
	case strings.Contains(lower, "crios/"), strings.Contains(lower, "chrome/"):
		browser = "Chrome"
		if m := regexp.MustCompile(`(?:Chrome|CriOS)/(\d+)`).FindStringSubmatch(raw); len(m) > 1 {
			browserVersion = m[1]
		}
	case strings.Contains(lower, "fxios/"), strings.Contains(lower, "firefox/"):
		browser = "Firefox"
		if m := regexp.MustCompile(`(?:Firefox|FxiOS)/(\d+)`).FindStringSubmatch(raw); len(m) > 1 {
			browserVersion = m[1]
		}
	case strings.Contains(lower, "safari/"):
		browser = "Safari"
		if m := regexp.MustCompile(`Version/(\d+)`).FindStringSubmatch(raw); len(m) > 1 {
			browserVersion = m[1]
		}
	}
	parts := []string{osName}
	if version != "" {
		parts[0] += " " + version
	}
	if model != "" {
		parts = append(parts, model)
	}
	if browser != "" {
		if browserVersion != "" {
			parts = append(parts, browser+" "+browserVersion)
		} else {
			parts = append(parts, browser)
		}
	}
	if strings.Contains(lower, "; wv)") || strings.Contains(lower, " wv)") {
		parts = append(parts, "WebView")
	}
	return strings.Join(parts, " · ")
}

func (s *Server) netflowTime(ts int64) string {
	loc := s.cfg.Location
	if loc == nil {
		loc = time.UTC
	}
	return time.Unix(ts, 0).In(loc).Format("2006-01-02T15:04")
}

func terminateCauseText(code string) string {
	switch strings.TrimSpace(code) {
	case "":
		return ""
	case "admin-disconnect":
		return "администратором"
	case "admin-reset":
		return "администратором (сброс авторизации)"
	case "admin-block":
		return "администратором (блокировка)"
	case "admin-revoke":
		return "администратором (отзыв доступа)"
	case "admin-delete":
		return "администратором (удаление пользователя)"
	case "idle-timeout":
		return "по таймауту (простой)"
	case "plan-timeout":
		return "по таймауту (тариф)"
	case "session-timeout":
		return "по таймауту (общий)"
	case "quota", "quota-exhausted":
		return "по лимиту трафика"
	case "coa-failed":
		return "из-за ошибки применения лимитов"
	case "user-logout":
		return "пользователем"
	case "replaced":
		return "новой сессией"
	case "stale":
		return "по таймауту (нет данных)"
	case "1":
		return "по запросу пользователя"
	case "2":
		return "из-за потери связи"
	case "3":
		return "из-за потери сервиса"
	case "4":
		return "по таймауту (простой)"
	case "5":
		return "по таймауту (общий)"
	case "6":
		return "администратором NAS"
	case "7":
		return "перезагрузкой администратора NAS"
	case "8":
		return "из-за ошибки порта"
	case "9":
		return "из-за ошибки NAS"
	case "10":
		return "по запросу NAS"
	case "11":
		return "перезагрузкой NAS"
	case "12":
		return "из-за ненужности порта"
	case "13":
		return "вытеснением порта"
	case "14":
		return "приостановкой порта"
	case "15":
		return "из-за недоступности сервиса"
	case "16":
		return "по callback"
	case "17":
		return "из-за ошибки пользователя"
	case "18":
		return "по запросу хоста"
	default:
		return "код " + code
	}
}

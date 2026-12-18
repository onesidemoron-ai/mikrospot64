package web

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"hotspot/internal/model"
)

var chTableRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)

type chClient struct {
	base  string
	table string
	user  string
	pass  string
}

func (s *Server) clickhouse() (chClient, bool) {
	base := strings.TrimRight(s.cfg.NetflowExportURL, "/")
	table := s.cfg.NetflowExportTable
	if base == "" || !chTableRe.MatchString(table) {
		return chClient{}, false
	}
	return chClient{base: base, table: table, user: s.cfg.NetflowExportUser, pass: s.cfg.NetflowExportPassword}, true
}

func (s *Server) authClickhouse() (chClient, bool) {
	base := strings.TrimRight(s.cfg.AuthExportURL, "/")
	table := s.cfg.AuthExportTable
	if base == "" || !chTableRe.MatchString(table) {
		return chClient{}, false
	}
	return chClient{base: base, table: table, user: s.cfg.AuthExportUser, pass: s.cfg.AuthExportPassword}, true
}

func (c chClient) request(ctx context.Context, sql string) (*http.Response, error) {
	u, err := url.Parse(c.base)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("query", sql)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), nil)
	if err != nil {
		return nil, err
	}
	if c.user != "" {
		req.Header.Set("X-ClickHouse-User", c.user)
	}
	if c.pass != "" {
		req.Header.Set("X-ClickHouse-Key", c.pass)
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, fmt.Errorf("ClickHouse %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return resp, nil
}

func (c chClient) columns(ctx context.Context) ([]string, error) {
	resp, err := c.request(ctx, "DESCRIBE TABLE "+c.table+" FORMAT TabSeparated")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" {
			continue
		}
		name := strings.Split(line, "\t")[0]
		if name != "" {
			out = append(out, name)
		}
	}
	return out, nil
}

func (c chClient) rows(ctx context.Context, sql string) ([]map[string]string, error) {
	resp, err := c.request(ctx, sql)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(resp.Body)
	var rows []map[string]string
	for {
		var raw map[string]json.RawMessage
		if err := dec.Decode(&raw); err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}
		row := make(map[string]string, len(raw))
		for k, v := range raw {
			row[k] = chCellText(v)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func chCellText(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "null" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		var v string
		if err := json.Unmarshal(raw, &v); err == nil {
			return v
		}
	}
	return s
}

func chQuote(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	return strings.ReplaceAll(v, `'`, `\'`)
}

type chFilter struct {
	From     string
	To       string
	FromTS   int64
	ToTS     int64
	User     string
	Src      string
	Dst      string
	Port     int
	Protocol int
	MinBytes int64
}

func (s *Server) chFilter(r *http.Request) chFilter {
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
	f := chFilter{
		From:   from.Format("2006-01-02 15:04:05"),
		To:     to.Format("2006-01-02 15:04:05"),
		FromTS: from.Unix(),
		ToTS:   to.Unix(),
		User:   strings.TrimSpace(q.Get("user")),
		Src:    strings.TrimSpace(q.Get("src")),
		Dst:    strings.TrimSpace(q.Get("dst")),
	}
	f.Port, _ = strconv.Atoi(q.Get("port"))
	f.Protocol, _ = strconv.Atoi(q.Get("protocol"))
	if mb, err := strconv.ParseFloat(strings.ReplaceAll(q.Get("min_mb"), ",", "."), 64); err == nil && mb > 0 {
		f.MinBytes = int64(mb * 1024 * 1024)
	}
	return f
}

func (f chFilter) where(hasPhone bool) string {
	conds := []string{"1=1"}
	if f.FromTS > 0 {
		conds = append(conds, fmt.Sprintf("received_at >= toDateTime(%d)", f.FromTS))
	}
	if f.ToTS > 0 {
		conds = append(conds, fmt.Sprintf("received_at <= toDateTime(%d)", f.ToTS))
	}
	if f.User != "" {
		q := chQuote(f.User)
		parts := []string{
			"username ILIKE '%" + q + "%'",
			"user_id ILIKE '%" + q + "%'",
			"mac ILIKE '%" + q + "%'",
		}
		if hasPhone {
			parts = append(parts, "phone ILIKE '%"+q+"%'")
		}
		conds = append(conds, "("+strings.Join(parts, " OR ")+")")
	}
	if f.Src != "" {
		conds = append(conds, "startsWith(src_addr, '"+chQuote(f.Src)+"')")
	}
	if f.Dst != "" {
		conds = append(conds, "startsWith(dst_addr, '"+chQuote(f.Dst)+"')")
	}
	if f.Port > 0 {
		conds = append(conds, fmt.Sprintf("(src_port = %d OR dst_port = %d)", f.Port, f.Port))
	}
	if f.Protocol > 0 {
		conds = append(conds, fmt.Sprintf("protocol = %d", f.Protocol))
	}
	if f.MinBytes > 0 {
		conds = append(conds, fmt.Sprintf("octets >= %d", f.MinBytes))
	}
	return strings.Join(conds, " AND ")
}

func (s *Server) adminClickHouse(w http.ResponseWriter, r *http.Request) {
	ch, ok := s.clickhouse()
	if !ok {
		s.adminPage(w, r, "admin_clickhouse", map[string]any{
			"Title":            "ClickHouse",
			"Page":             "clickhouse",
			"Disabled":         true,
			"Config":           s.cfg,
			"AuthBacklog":      s.authBacklog(),
			"LogRetentionDays": s.store.ClickHouseLogRetentionDays(),
		})
		return
	}
	ctx := r.Context()
	cols, err := ch.columns(ctx)
	if err != nil {
		s.adminPage(w, r, "admin_clickhouse", map[string]any{
			"Title":            "ClickHouse",
			"Page":             "clickhouse",
			"Disabled":         false,
			"Config":           s.cfg,
			"AuthBacklog":      s.authBacklog(),
			"Error":            err.Error(),
			"LogRetentionDays": s.store.ClickHouseLogRetentionDays(),
		})
		return
	}
	hasPhone := false
	for _, c := range cols {
		if c == "phone" {
			hasPhone = true
		}
	}
	f := s.chFilter(r)
	limit := 200
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && (v == 100 || v == 200 || v == 500 || v == 1000) {
		limit = v
	}
	page := 1
	if v, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && v > 0 {
		page = v
	}
	sql := "SELECT * FROM " + ch.table + " WHERE " + f.where(hasPhone) +
		" ORDER BY received_at DESC LIMIT " + strconv.Itoa(limit) +
		" OFFSET " + strconv.Itoa((page-1)*limit) + " FORMAT JSONEachRow"
	rows, err := ch.rows(ctx, sql)
	if err != nil {
		s.adminPage(w, r, "admin_clickhouse", map[string]any{
			"Title":            "ClickHouse",
			"Page":             "clickhouse",
			"Disabled":         false,
			"Config":           s.cfg,
			"AuthBacklog":      s.authBacklog(),
			"Error":            err.Error(),
			"Filter":           f,
			"LogRetentionDays": s.store.ClickHouseLogRetentionDays(),
		})
		return
	}
	order := []string{"received_at", "username", "phone", "mac", "src_addr", "dst_addr",
		"src_port", "dst_port", "protocol", "packets", "octets", "input_if", "output_if",
		"next_hop", "tcp_flags", "user_id", "exporter", "first_seen", "last_seen"}
	exists := map[string]bool{}
	for _, c := range cols {
		exists[c] = true
	}
	columns := make([]string, 0, len(order))
	for _, c := range order {
		if exists[c] {
			columns = append(columns, c)
		}
	}
	var extra []string
	for _, c := range cols {
		found := false
		for _, o := range order {
			if c == o {
				found = true
				break
			}
		}
		if !found {
			extra = append(extra, c)
		}
	}
	sort.Strings(extra)
	columns = append(columns, extra...)
	data := map[string]any{
		"Title":            "ClickHouse",
		"Page":             "clickhouse",
		"Disabled":         false,
		"Config":           s.cfg,
		"AuthBacklog":      s.authBacklog(),
		"LogRetentionDays": s.store.ClickHouseLogRetentionDays(),
		"Columns":          columns,
		"Rows":             rows,
		"Filter":           f,
		"Limit":            limit,
		"PageNo":           page,
		"Total":            len(rows),
		"MinMB":            float64(f.MinBytes) / (1024 * 1024),
		"FromVal":          strings.ReplaceAll(f.From[:16], " ", "T"),
		"ToVal":            strings.ReplaceAll(f.To[:16], " ", "T"),
		"Export":           "/clickhouse/export?" + r.URL.RawQuery,
	}
	if page > 1 {
		data["PrevURL"] = chPageURL(r, page-1, limit)
	}
	if len(rows) == limit {
		data["NextURL"] = chPageURL(r, page+1, limit)
	}
	s.adminPage(w, r, "admin_clickhouse", data)
}

func chPageURL(r *http.Request, page, limit int) string {
	q := r.URL.Query()
	q.Set("page", strconv.Itoa(page))
	q.Set("limit", strconv.Itoa(limit))
	return "/clickhouse?" + q.Encode()
}

func (s *Server) adminClickHouseExport(w http.ResponseWriter, r *http.Request) {
	ch, ok := s.clickhouse()
	if !ok {
		http.Error(w, "ClickHouse export is not configured", http.StatusNotFound)
		return
	}
	cols, err := ch.columns(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	hasPhone := false
	for _, c := range cols {
		if c == "phone" {
			hasPhone = true
		}
	}
	f := s.chFilter(r)
	sql := "SELECT * FROM " + ch.table + " WHERE " + f.where(hasPhone) +
		" ORDER BY received_at DESC LIMIT 100000 FORMAT CSVWithNames"
	resp, err := ch.request(r.Context(), sql)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	name := "clickhouse-" + time.Now().Format("20060102-1504") + ".csv"
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	if err := sanitizeCSVStream(w, resp.Body); err != nil {
		s.log.Warn("clickhouse export", "err", err)
		return
	}
	s.audit(r, "clickhouse.export", ch.table)
}

func sanitizeCSVCell(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}

// sanitizeCSVStream re-writes a CSV export with dangerous spreadsheet formula
// prefixes neutralized.
func sanitizeCSVStream(dst io.Writer, src io.Reader) error {
	cr := csv.NewReader(src)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cw := csv.NewWriter(dst)
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		for i := range rec {
			rec[i] = sanitizeCSVCell(rec[i])
		}
		if err := cw.Write(rec); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// applyClickHouseLogTTL sets the retention period on the exported auth and
// session tables. The value is stored in SQLite, so the container owns it.
func (s *Server) applyClickHouseLogTTL(ctx context.Context, days int) error {
	if strings.TrimSpace(s.cfg.AuthExportURL) == "" {
		return nil
	}
	if days < 1 {
		days = 365
	}
	if days > 3650 {
		days = 3650
	}
	targets := []struct {
		table  string
		column string
	}{
		{s.cfg.AuthExportTable, "created_at"},
		{s.cfg.SessionExportTable, "started_at"},
	}
	var errs []string
	for _, t := range targets {
		if !chTableRe.MatchString(t.table) {
			continue
		}
		c := chClient{
			base:  strings.TrimRight(s.cfg.AuthExportURL, "/"),
			table: t.table,
			user:  s.cfg.AuthExportUser,
			pass:  s.cfg.AuthExportPassword,
		}
		sql := fmt.Sprintf("ALTER TABLE %s MODIFY TTL %s + INTERVAL %d DAY", t.table, t.column, days)
		if _, err := c.request(ctx, sql); err != nil {
			errs = append(errs, t.table+": "+err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func (s *Server) adminSettingsClickHouseSave(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/settings", "", "CSRF-токен неверен")
		return
	}
	_ = r.ParseForm()
	days := formInt(r, "clickhouse_log_retention_days", 365)
	if days < 1 {
		days = 365
	}
	if days > 3650 {
		days = 3650
	}
	if err := s.store.SetSetting(model.SettingClickHouseLogRetention, strconv.Itoa(days)); err != nil {
		redirectMsg(w, r, "/settings", "", "Не удалось сохранить настройку ClickHouse")
		return
	}
	s.audit(r, "settings.clickhouse_retention", strconv.Itoa(days))
	errText := ""
	if err := s.applyClickHouseLogTTL(r.Context(), days); err != nil {
		errText = "Настройка сохранена, но TTL в ClickHouse не применён: " + err.Error()
	}
	redirectMsg(w, r, "/settings", "Хранение логов в ClickHouse: "+strconv.Itoa(days)+" дн.", errText)
}

func (s *Server) adminClickHouseFlush(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		redirectMsg(w, r, "/clickhouse", "", "CSRF-токен неверен")
		return
	}
	if s.flusher == nil {
		redirectMsg(w, r, "/clickhouse", "", "Выгрузка в ClickHouse не настроена")
		return
	}
	authRows, sessionRows, err := s.flusher.Flush(r.Context())
	msg := fmt.Sprintf("Выгружено: авторизации %d, сессии %d", authRows, sessionRows)
	if err != nil {
		redirectMsg(w, r, "/clickhouse", msg, "Ошибка выгрузки: "+err.Error())
		return
	}
	s.audit(r, "clickhouse.flush", fmt.Sprintf("auth=%d sessions=%d", authRows, sessionRows))
	redirectMsg(w, r, "/clickhouse", msg, "")
}

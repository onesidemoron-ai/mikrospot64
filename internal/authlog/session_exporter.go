package authlog

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"hotspot/internal/config"
	"hotspot/internal/phone"
	"hotspot/internal/security"
	"hotspot/internal/store"
)

// SessionExporter sends ended RADIUS sessions to ClickHouse.
type SessionExporter struct {
	store       *store.Store
	baseURL     string
	table       string
	user        string
	password    string
	batch       int
	interval    time.Duration
	bufferHours int
	masterKey   []byte
	log         *slog.Logger
	client      *http.Client
	ensured     bool
	lastWarn    time.Time
	mu          sync.Mutex
}

type sessionExportRow struct {
	SessionID      string `json:"session_id"`
	AcctSessionID  string `json:"acct_session_id"`
	Username       string `json:"username"`
	Phone          string `json:"phone"`
	UserID         string `json:"user_id"`
	MAC            string `json:"mac"`
	IP             string `json:"ip"`
	NASIP          string `json:"nas_ip"`
	NASName        string `json:"nas_name"`
	PlanName       string `json:"plan_name"`
	StartedAt      string `json:"started_at"`
	EndedAt        string `json:"ended_at"`
	SessionTime    int64  `json:"session_time"`
	InputOctets    int64  `json:"input_octets"`
	OutputOctets   int64  `json:"output_octets"`
	TerminateCause string `json:"terminate_cause"`
	UserAgent      string `json:"user_agent"`
}

var sessionTableRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)

// NewSessionExporter builds an exporter for ended sessions.
func NewSessionExporter(st *store.Store, cfg *config.Config, log *slog.Logger) (*SessionExporter, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.AuthExportURL), "/")
	if base == "" {
		return nil, fmt.Errorf("AUTH_EXPORT_URL is empty")
	}
	if _, err := url.Parse(base); err != nil {
		return nil, fmt.Errorf("AUTH_EXPORT_URL: %w", err)
	}
	table := strings.TrimSpace(cfg.SessionExportTable)
	if !sessionTableRe.MatchString(table) {
		return nil, fmt.Errorf("invalid SESSION_EXPORT_TABLE %q", table)
	}
	batch := cfg.AuthExportBatch
	if batch <= 0 {
		batch = 500
	}
	interval := cfg.AuthExportInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &SessionExporter{
		store:       st,
		baseURL:     base,
		table:       table,
		user:        cfg.AuthExportUser,
		password:    cfg.AuthExportPassword,
		batch:       batch,
		interval:    interval,
		bufferHours: cfg.AuthLogBufferHours,
		masterKey:   cfg.MasterKey,
		log:         log,
		client:      &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (e *SessionExporter) Run(ctx context.Context) {
	if err := e.exportOnce(ctx); err != nil {
		e.log.Warn("session export", "err", err)
	}
	e.checkBacklog()
	ticker := time.NewTicker(e.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := e.exportOnce(ctx); err != nil {
				e.log.Warn("session export", "err", err)
			}
			e.checkBacklog()
		}
	}
}

func (e *SessionExporter) exportOnce(ctx context.Context) error {
	_, err := e.exportBatch(ctx)
	return err
}

// Flush sends all pending sessions in batches.
func (e *SessionExporter) Flush(ctx context.Context) (int, error) {
	total := 0
	for i := 0; i < 1000; i++ {
		n, err := e.exportBatch(ctx)
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, nil
		}
		total += n
	}
	return total, fmt.Errorf("session flush: too many batches")
}

func (e *SessionExporter) exportBatch(ctx context.Context) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.ensured {
		if err := e.ensureTable(ctx); err != nil {
			e.log.Warn("session export ensure table", "err", err)
		}
	}
	rows, err := e.store.PendingSessionLogs(e.batch)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		rec := sessionExportRow{
			SessionID:      row.ID,
			AcctSessionID:  row.AcctSessionID,
			Username:       row.Username,
			Phone:          phoneFromEnc(e.masterKey, row.PhoneEnc),
			UserID:         row.UserID,
			MAC:            row.MAC,
			IP:             row.IP,
			NASIP:          row.NASIP,
			NASName:        e.store.NASNameByIP(row.NASIP),
			PlanName:       row.PlanName,
			StartedAt:      time.Unix(row.StartedAt, 0).UTC().Format("2006-01-02 15:04:05"),
			EndedAt:        time.Unix(row.UpdatedAt, 0).UTC().Format("2006-01-02 15:04:05"),
			SessionTime:    row.SessionTime,
			InputOctets:    row.InputOctets,
			OutputOctets:   row.OutputOctets,
			TerminateCause: row.TerminateCause,
			UserAgent:      row.UserAgent,
		}
		if err := enc.Encode(rec); err != nil {
			return 0, err
		}
		ids = append(ids, row.ID)
	}
	if err := e.insert(ctx, &body); err != nil {
		return 0, err
	}
	e.ensured = true
	if err := e.store.MarkSessionLogsExported(ids); err != nil {
		return 0, err
	}
	e.log.Debug("sessions exported", "rows", len(ids), "table", e.table)
	return len(ids), nil
}

func (e *SessionExporter) ensureTable(ctx context.Context) error {
	db, table := splitTable(e.table)
	if db != "" {
		if err := e.query(ctx, "", "CREATE DATABASE IF NOT EXISTS "+db, nil, ""); err != nil {
			return err
		}
	}
	ddl := `CREATE TABLE IF NOT EXISTS ` + table + ` (
		session_id String,
		acct_session_id String,
		username String,
		phone String,
		user_id String,
		mac String,
		ip String,
		nas_ip String,
		nas_name String,
		plan_name String,
		started_at DateTime('UTC'),
		ended_at DateTime('UTC'),
		session_time Int64,
		input_octets Int64,
		output_octets Int64,
		terminate_cause String,
		user_agent String
	) ENGINE = ReplacingMergeTree
	ORDER BY (started_at, session_id)
	TTL started_at + INTERVAL ` + strconv.Itoa(e.store.ClickHouseLogRetentionDays()) + ` DAY`
	if err := e.query(ctx, db, ddl, nil, ""); err != nil {
		return err
	}
	e.ensured = true
	return nil
}

func (e *SessionExporter) insert(ctx context.Context, body io.Reader) error {
	db, table := splitTable(e.table)
	return e.query(ctx, db, "INSERT INTO "+table+" FORMAT JSONEachRow", body, "application/x-ndjson")
}

func (e *SessionExporter) query(ctx context.Context, database, query string, body io.Reader, contentType string) error {
	u, err := url.Parse(e.baseURL)
	if err != nil {
		return err
	}
	q := u.Query()
	q.Set("query", query)
	if database != "" {
		q.Set("database", database)
	}
	if contentType == "application/x-ndjson" {
		q.Set("input_format_skip_unknown_fields", "1")
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), body)
	if err != nil {
		return err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if e.user != "" {
		req.Header.Set("X-ClickHouse-User", e.user)
	}
	if e.password != "" {
		req.Header.Set("X-ClickHouse-Key", e.password)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("ClickHouse %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (e *SessionExporter) checkBacklog() {
	if e.bufferHours <= 0 {
		return
	}
	oldest, ok, err := e.store.OldestPendingSessionLog()
	if err != nil || !ok {
		return
	}
	if time.Since(time.Unix(oldest, 0)) <= time.Duration(e.bufferHours)*time.Hour {
		return
	}
	if time.Since(e.lastWarn) < time.Hour {
		return
	}
	e.lastWarn = time.Now()
	count, _ := e.store.PendingSessionLogCount()
	e.log.Warn("session export backlog",
		"pending", count,
		"oldest", time.Unix(oldest, 0).Format(time.RFC3339),
		"buffer_hours", e.bufferHours)
}

func phoneFromEnc(key []byte, enc string) string {
	if enc == "" {
		return ""
	}
	plain, err := security.Decrypt(key, enc)
	if err != nil || plain == "" {
		return ""
	}
	return phone.FormatRU(plain)
}

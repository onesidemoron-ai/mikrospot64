// Package authlog exports authorization events from SQLite to ClickHouse.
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
	"hotspot/internal/store"
)

var tableNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)

// Exporter sends auth_events rows to ClickHouse in batches.
type Exporter struct {
	store       *store.Store
	baseURL     string
	table       string
	user        string
	password    string
	batch       int
	interval    time.Duration
	bufferHours int
	log         *slog.Logger
	client      *http.Client
	ensured     bool
	lastWarn    time.Time
	mu          sync.Mutex
}

type exportEvent struct {
	EventID   string `json:"event_id"`
	CreatedAt string `json:"created_at"`
	UserID    string `json:"user_id"`
	Username  string `json:"username"`
	Kind      string `json:"kind"`
	Reason    string `json:"reason"`
	Detail    string `json:"detail"`
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
}

// New builds an exporter. An empty AuthExportURL means ClickHouse is not
// configured and the caller should not start the exporter.
func New(st *store.Store, cfg *config.Config, log *slog.Logger) (*Exporter, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.AuthExportURL), "/")
	if base == "" {
		return nil, fmt.Errorf("AUTH_EXPORT_URL is empty")
	}
	if _, err := url.Parse(base); err != nil {
		return nil, fmt.Errorf("AUTH_EXPORT_URL: %w", err)
	}
	table := strings.TrimSpace(cfg.AuthExportTable)
	if !tableNameRe.MatchString(table) {
		return nil, fmt.Errorf("invalid AUTH_EXPORT_TABLE %q", table)
	}
	batch := cfg.AuthExportBatch
	if batch <= 0 {
		batch = 500
	}
	interval := cfg.AuthExportInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &Exporter{
		store:       st,
		baseURL:     base,
		table:       table,
		user:        cfg.AuthExportUser,
		password:    cfg.AuthExportPassword,
		batch:       batch,
		interval:    interval,
		bufferHours: cfg.AuthLogBufferHours,
		log:         log,
		client:      &http.Client{Timeout: 30 * time.Second},
	}, nil
}

// Run flushes pending events at startup and then on every interval.
func (e *Exporter) Run(ctx context.Context) {
	if err := e.exportOnce(ctx); err != nil {
		e.log.Warn("auth export", "err", err)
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
				e.log.Warn("auth export", "err", err)
			}
			e.checkBacklog()
		}
	}
}

func (e *Exporter) checkBacklog() {
	if e.bufferHours <= 0 {
		return
	}
	oldest, ok, err := e.store.OldestPendingAuthEvent()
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
	count, _ := e.store.PendingAuthEventCount()
	e.log.Warn("auth export backlog",
		"pending", count,
		"oldest", time.Unix(oldest, 0).Format(time.RFC3339),
		"buffer_hours", e.bufferHours)
}

func (e *Exporter) exportOnce(ctx context.Context) error {
	_, err := e.exportBatch(ctx)
	return err
}

// Flush sends all pending auth events in batches.
func (e *Exporter) Flush(ctx context.Context) (int, error) {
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
	return total, fmt.Errorf("auth flush: too many batches")
}

func (e *Exporter) exportBatch(ctx context.Context) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.ensured {
		// A pre-created table may be writable even when CREATE DATABASE or
		// CREATE TABLE is not granted. Log the DDL error and still try INSERT.
		if err := e.ensureTable(ctx); err != nil {
			e.log.Warn("auth export ensure table", "err", err)
		}
	}
	events, err := e.store.PendingAuthEvents(e.batch)
	if err != nil || len(events) == 0 {
		return 0, err
	}
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	ids := make([]string, 0, len(events))
	for _, ev := range events {
		row := exportEvent{
			EventID:   ev.ID,
			CreatedAt: time.Unix(ev.CreatedAt, 0).UTC().Format("2006-01-02 15:04:05"),
			UserID:    ev.UserID,
			Username:  ev.Username,
			Kind:      ev.Kind,
			Reason:    ev.Reason,
			Detail:    ev.Detail,
			IP:        ev.IP,
			MAC:       ev.MAC,
		}
		if err := enc.Encode(row); err != nil {
			return 0, err
		}
		ids = append(ids, ev.ID)
	}
	if err := e.insert(ctx, &body); err != nil {
		return 0, err
	}
	e.ensured = true
	if err := e.store.MarkAuthEventsExported(ids); err != nil {
		return 0, err
	}
	e.log.Debug("auth events exported", "rows", len(ids), "table", e.table)
	return len(ids), nil
}

func (e *Exporter) ensureTable(ctx context.Context) error {
	db, table := splitTable(e.table)
	if db != "" {
		if err := e.query(ctx, "", "CREATE DATABASE IF NOT EXISTS "+db, nil, ""); err != nil {
			return err
		}
	}
	ddl := `CREATE TABLE IF NOT EXISTS ` + table + ` (
		event_id String,
		created_at DateTime('UTC'),
		user_id String,
		username String,
		kind String,
		reason String,
		detail String,
		ip String,
		mac String
	) ENGINE = ReplacingMergeTree
	ORDER BY (created_at, event_id)
	TTL created_at + INTERVAL ` + strconv.Itoa(e.store.ClickHouseLogRetentionDays()) + ` DAY`
	if err := e.query(ctx, db, ddl, nil, ""); err != nil {
		return err
	}
	e.ensured = true
	return nil
}

func (e *Exporter) insert(ctx context.Context, body io.Reader) error {
	db, table := splitTable(e.table)
	return e.query(ctx, db, "INSERT INTO "+table+" FORMAT JSONEachRow", body, "application/x-ndjson")
}

func (e *Exporter) query(ctx context.Context, database, query string, body io.Reader, contentType string) error {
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

func splitTable(v string) (database, table string) {
	if i := strings.IndexByte(v, '.'); i > 0 {
		return v[:i], v[i+1:]
	}
	return "", v
}

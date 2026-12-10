package netflow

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
	"strings"
	"sync"
	"time"
)

// exporter sends flow records to a ClickHouse-compatible HTTP endpoint
// (JSONEachRow). Records live only in memory: NetFlow is not stored on disk.
type exporter struct {
	baseURL  string
	table    string
	user     string
	password string
	batch    int
	interval time.Duration
	maxQueue int

	client  *http.Client
	log     *slog.Logger
	phone   func(string) string
	ensured bool

	mu    sync.Mutex
	queue []Record
}

var tableNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)

func newExporter(baseURL, table, user, password string, batch int, interval time.Duration, maxQueue int, log *slog.Logger) (*exporter, error) {
	if _, err := url.Parse(baseURL); err != nil {
		return nil, err
	}
	if !tableNameRe.MatchString(table) {
		return nil, fmt.Errorf("invalid NETFLOW_EXPORT_TABLE %q", table)
	}
	if batch <= 0 {
		batch = 1000
	}
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if maxQueue <= 0 {
		maxQueue = 50000
	}
	return &exporter{
		baseURL:  baseURL,
		table:    table,
		user:     user,
		password: password,
		batch:    batch,
		interval: interval,
		maxQueue: maxQueue,
		client:   &http.Client{Timeout: 30 * time.Second},
		log:      log,
	}, nil
}

func (e *exporter) run(ctx context.Context) {
	ticker := time.NewTicker(e.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			e.exportOnce(context.Background())
			return
		case <-ticker.C:
			if err := e.exportOnce(ctx); err != nil {
				e.log.Warn("netflow export", "err", err)
			}
		}
	}
}

// enqueue adds records to the bounded in-memory queue. If ClickHouse is down
// for a long time, the oldest records are dropped and a warning is logged.
func (e *exporter) enqueue(records []Record) {
	if len(records) == 0 {
		return
	}
	e.mu.Lock()
	e.queue = append(e.queue, records...)
	dropped := 0
	if len(e.queue) > e.maxQueue {
		dropped = len(e.queue) - e.maxQueue
		e.queue = e.queue[dropped:]
	}
	e.mu.Unlock()
	if dropped > 0 {
		e.log.Warn("netflow queue overflow", "dropped", dropped, "max", e.maxQueue)
	}
}

func (e *exporter) take(n int) []Record {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.queue) == 0 {
		return nil
	}
	if n > len(e.queue) {
		n = len(e.queue)
	}
	out := e.queue[:n]
	e.queue = e.queue[n:]
	return out
}

func (e *exporter) requeue(records []Record) {
	if len(records) == 0 {
		return
	}
	e.mu.Lock()
	e.queue = append(records, e.queue...)
	if len(e.queue) > e.maxQueue {
		e.queue = e.queue[len(e.queue)-e.maxQueue:]
	}
	e.mu.Unlock()
}

func (e *exporter) exportOnce(ctx context.Context) error {
	if !e.ensured {
		if err := e.ensureTable(ctx); err != nil {
			e.log.Warn("netflow ensure table", "err", err)
		}
	}
	records := e.take(e.batch)
	if len(records) == 0 {
		return nil
	}
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	phones := map[string]string{}
	for _, r := range records {
		if e.phone != nil && r.UserID != "" {
			if v, ok := phones[r.UserID]; ok {
				r.Phone = v
			} else {
				r.Phone = e.phone(r.UserID)
				phones[r.UserID] = r.Phone
			}
		}
		if err := enc.Encode(r); err != nil {
			e.requeue(records)
			return err
		}
	}
	db, table := splitTable(e.table)
	if err := e.send(ctx, db, "INSERT INTO "+table+" FORMAT JSONEachRow", &body, "application/x-ndjson"); err != nil {
		e.requeue(records)
		return err
	}
	e.ensured = true
	e.log.Debug("netflow exported", "records", len(records))
	return nil
}

func (e *exporter) ensureTable(ctx context.Context) error {
	db, table := splitTable(e.table)
	if db != "" {
		if err := e.send(ctx, "", "CREATE DATABASE IF NOT EXISTS "+db, nil, ""); err != nil {
			return err
		}
	}
	ddl := `CREATE TABLE IF NOT EXISTS ` + table + ` (
		received_at DateTime,
		first_seen  DateTime,
		last_seen   DateTime,
		exporter    String,
		src_addr    String,
		dst_addr    String,
		src_port    UInt16,
		dst_port    UInt16,
		protocol    UInt8,
		packets     UInt64,
		octets      UInt64,
		input_if    UInt32,
		output_if   UInt32,
		next_hop    String,
		tcp_flags   UInt8,
		user_id     String,
		username    String,
		phone       String,
		mac         String
	) ENGINE = MergeTree
	PARTITION BY toYYYYMM(received_at)
	ORDER BY (received_at, src_addr, dst_addr)`
	if err := e.send(ctx, db, ddl, nil, ""); err != nil {
		return err
	}
	e.ensured = true
	return nil
}

func (e *exporter) send(ctx context.Context, database, query string, body io.Reader, contentType string) error {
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
		return fmt.Errorf("clickhouse status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func splitTable(v string) (database, table string) {
	if i := strings.IndexByte(v, '.'); i > 0 {
		return v[:i], v[i+1:]
	}
	return "", v
}

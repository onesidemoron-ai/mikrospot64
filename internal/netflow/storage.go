package netflow

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Record is one flow observation stored for subscriber identification
// (Russian Wi-Fi logging requirements). The JSON tags are used for the
// ClickHouse JSONEachRow export.
type Record struct {
	ID         int64  `json:"-"`
	ReceivedAt int64  `json:"received_at"`
	FirstSeen  int64  `json:"first_seen"`
	LastSeen   int64  `json:"last_seen"`
	Exporter   string `json:"exporter"`
	SrcAddr    string `json:"src_addr"`
	DstAddr    string `json:"dst_addr"`
	SrcPort    int    `json:"src_port"`
	DstPort    int    `json:"dst_port"`
	Protocol   int    `json:"protocol"`
	Packets    int64  `json:"packets"`
	Octets     int64  `json:"octets"`
	InputIf    int    `json:"input_if"`
	OutputIf   int    `json:"output_if"`
	NextHop    string `json:"next_hop"`
	TCPFlags   int    `json:"tcp_flags"`
	UserID     string `json:"user_id"`
	Username   string `json:"username"`
	Phone      string `json:"phone"`
	MAC        string `json:"mac"`
}

// flowStorage is an independent SQLite file. Keeping flow records out of the
// main database makes retention and backups independent from billing data.
type flowStorage struct {
	db   *sql.DB
	path string
}

func openFlowStorage(path string) (*flowStorage, error) {
	if path == "" {
		return nil, fmt.Errorf("netflow db path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.ToSlash(path) +
		"?_pragma=busy_timeout(5000)" +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := &flowStorage{db: db, path: path}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`
CREATE TABLE IF NOT EXISTS netflow_records (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	received_at INTEGER NOT NULL,
	first_seen INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	exporter TEXT NOT NULL DEFAULT '',
	src_addr TEXT NOT NULL DEFAULT '',
	dst_addr TEXT NOT NULL DEFAULT '',
	src_port INTEGER NOT NULL DEFAULT 0,
	dst_port INTEGER NOT NULL DEFAULT 0,
	protocol INTEGER NOT NULL DEFAULT 0,
	packets INTEGER NOT NULL DEFAULT 0,
	octets INTEGER NOT NULL DEFAULT 0,
	input_if INTEGER NOT NULL DEFAULT 0,
	output_if INTEGER NOT NULL DEFAULT 0,
	next_hop TEXT NOT NULL DEFAULT '',
	tcp_flags INTEGER NOT NULL DEFAULT 0,
	user_id TEXT NOT NULL DEFAULT '',
	username TEXT NOT NULL DEFAULT '',
	mac TEXT NOT NULL DEFAULT '',
	exported INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_netflow_received ON netflow_records(received_at);
CREATE INDEX IF NOT EXISTS idx_netflow_exported ON netflow_records(exported, id);
CREATE INDEX IF NOT EXISTS idx_netflow_src ON netflow_records(src_addr, received_at);`); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *flowStorage) close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *flowStorage) insertBatch(records []Record) error {
	if len(records) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO netflow_records(
		received_at, first_seen, last_seen, exporter, src_addr, dst_addr,
		src_port, dst_port, protocol, packets, octets, input_if, output_if,
		next_hop, tcp_flags, user_id, username, mac)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range records {
		if _, err := stmt.Exec(r.ReceivedAt, r.FirstSeen, r.LastSeen, r.Exporter,
			r.SrcAddr, r.DstAddr, r.SrcPort, r.DstPort, r.Protocol, r.Packets,
			r.Octets, r.InputIf, r.OutputIf, r.NextHop, r.TCPFlags,
			r.UserID, r.Username, r.MAC); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *flowStorage) pending(limit int) ([]Record, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := s.db.Query(`SELECT id, received_at, first_seen, last_seen, exporter,
		src_addr, dst_addr, src_port, dst_port, protocol, packets, octets,
		input_if, output_if, next_hop, tcp_flags, user_id, username, mac
		FROM netflow_records WHERE exported = 0 ORDER BY id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		var r Record
		if err := rows.Scan(&r.ID, &r.ReceivedAt, &r.FirstSeen, &r.LastSeen,
			&r.Exporter, &r.SrcAddr, &r.DstAddr, &r.SrcPort, &r.DstPort,
			&r.Protocol, &r.Packets, &r.Octets, &r.InputIf, &r.OutputIf,
			&r.NextHop, &r.TCPFlags, &r.UserID, &r.Username, &r.MAC); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *flowStorage) markExported(ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	_, err := s.db.Exec(`UPDATE netflow_records SET exported = 1 WHERE id IN (`+
		strings.Join(placeholders, ",")+`)`, args...)
	return err
}

func (s *flowStorage) purgeBefore(cutoff int64) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM netflow_records WHERE received_at < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *flowStorage) count() (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT COUNT(1) FROM netflow_records`).Scan(&n)
	return n, err
}

func retentionCutoff(days int) int64 {
	if days <= 0 {
		days = 365
	}
	return time.Now().Add(-time.Duration(days) * 24 * time.Hour).Unix()
}

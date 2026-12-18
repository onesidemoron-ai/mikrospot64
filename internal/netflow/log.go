package netflow

import (
	"context"
	"database/sql"
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Filter selects NetFlow records for the admin viewer and CSV export.
type Filter struct {
	From     int64
	To       int64
	Query    string // username, user id or MAC (substring), or a phone for display
	UserID   string // exact user id resolved from a phone
	MAC      string // MAC address filter (substring)
	Src      string // source address prefix
	Dst      string // destination address prefix
	Port     int
	Protocol int
	MinBytes int64
	Limit    int
	Offset   int
}

// Entry is one NetFlow record as shown in the admin UI.
type Entry struct {
	ID         int64
	ReceivedAt int64
	FirstSeen  int64
	LastSeen   int64
	Exporter   string
	SrcAddr    string
	DstAddr    string
	SrcPort    int
	DstPort    int
	Protocol   int
	Packets    int64
	Octets     int64
	InputIf    int
	OutputIf   int
	NextHop    string
	TCPFlags   int
	UserID     string
	Username   string
	MAC        string
}

// TopItem is one row of a top-N statistics list.
type TopItem struct {
	Name    string
	Link    string
	Src     string
	User    string
	Bytes   int64
	Packets int64
	Count   int64
}

// Stats summarizes the filtered selection.
type Stats struct {
	Records     int64
	Bytes       int64
	Packets     int64
	UniqueSrc   int64
	UniqueUsers int64
	TopUsers    []TopItem
	TopDest     []TopItem
	TopPorts    []TopItem
	Protocols   []TopItem
}

// Log provides read access to the separate NetFlow SQLite file.
type Log struct {
	db  *sql.DB
	loc *time.Location
}

// OpenLog opens an existing NetFlow database for reading.
func OpenLog(path string, loc *time.Location) (*Log, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.ToSlash(path) + "?_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(2)
	var n int
	if err := db.QueryRow(`SELECT COUNT(1) FROM sqlite_master WHERE type='table' AND name='netflow_records'`).Scan(&n); err != nil {
		db.Close()
		return nil, err
	}
	if n == 0 {
		db.Close()
		return nil, fmt.Errorf("netflow table not found")
	}
	if loc == nil {
		loc = time.UTC
	}
	return &Log{db: db, loc: loc}, nil
}

// Close closes the read handle.
func (l *Log) Close() error {
	if l == nil || l.db == nil {
		return nil
	}
	return l.db.Close()
}

func (f Filter) where() (string, []any) {
	conds := []string{
		"octets BETWEEN 0 AND 1125899906842624",
		"packets BETWEEN 0 AND 1099511627776",
	}
	args := []any{}
	if f.From > 0 {
		conds = append(conds, "received_at >= ?")
		args = append(args, f.From)
	}
	if f.To > 0 {
		conds = append(conds, "received_at <= ?")
		args = append(args, f.To)
	}
	if f.UserID != "" {
		conds = append(conds, "user_id = ?")
		args = append(args, f.UserID)
	} else if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + q + "%"
		conds = append(conds, "(username LIKE ? OR user_id LIKE ? OR mac LIKE ?)")
		args = append(args, like, like, like)
	}
	if v := strings.TrimSpace(f.MAC); v != "" {
		conds = append(conds, "mac LIKE ?")
		args = append(args, "%"+v+"%")
	}
	if v := strings.TrimSpace(f.Src); v != "" {
		conds = append(conds, "src_addr LIKE ?")
		args = append(args, v+"%")
	}
	if v := strings.TrimSpace(f.Dst); v != "" {
		conds = append(conds, "dst_addr LIKE ?")
		args = append(args, v+"%")
	}
	if f.Port > 0 {
		conds = append(conds, "(src_port = ? OR dst_port = ?)")
		args = append(args, f.Port, f.Port)
	}
	if f.Protocol > 0 {
		conds = append(conds, "protocol = ?")
		args = append(args, f.Protocol)
	}
	if f.MinBytes > 0 {
		conds = append(conds, "octets >= ?")
		args = append(args, f.MinBytes)
	}
	return strings.Join(conds, " AND "), args
}

// Query returns one page of records together with statistics for the whole
// filtered selection.
func (l *Log) Query(ctx context.Context, f Filter) ([]Entry, Stats, int64, error) {
	where, args := f.where()
	var total int64
	var bytesF, packetsF float64
	var st Stats
	if err := l.db.QueryRowContext(ctx, `SELECT COUNT(1), TOTAL(octets),
		TOTAL(packets), COUNT(DISTINCT src_addr),
		COUNT(DISTINCT CASE WHEN username <> '' THEN username || '|' || src_addr END)
		FROM netflow_records WHERE `+where, args...).
		Scan(&total, &bytesF, &packetsF, &st.UniqueSrc, &st.UniqueUsers); err != nil {
		return nil, st, 0, err
	}
	st.Records = total
	st.Bytes = int64(bytesF)
	st.Packets = int64(packetsF)
	st.TopUsers = l.topUsers(ctx, where, args)
	st.TopDest = l.top(ctx, where, args, "dst_addr")
	st.TopPorts = l.top(ctx, where, args, "CAST(dst_port AS TEXT)")
	st.Protocols = l.top(ctx, where, args, "CAST(protocol AS TEXT)")

	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	rows, err := l.db.QueryContext(ctx, `SELECT id, received_at, first_seen, last_seen, exporter,
		src_addr, dst_addr, src_port, dst_port, protocol, packets, octets,
		input_if, output_if, next_hop, tcp_flags, user_id, username, mac
		FROM netflow_records WHERE `+where+`
		ORDER BY received_at DESC, id DESC LIMIT ? OFFSET ?`, append(args, limit, f.Offset)...)
	if err != nil {
		return nil, st, total, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.ReceivedAt, &e.FirstSeen, &e.LastSeen, &e.Exporter,
			&e.SrcAddr, &e.DstAddr, &e.SrcPort, &e.DstPort, &e.Protocol,
			&e.Packets, &e.Octets, &e.InputIf, &e.OutputIf, &e.NextHop,
			&e.TCPFlags, &e.UserID, &e.Username, &e.MAC); err != nil {
			return nil, st, total, err
		}
		out = append(out, e)
	}
	return out, st, total, rows.Err()
}

func (l *Log) topUsers(ctx context.Context, where string, args []any) []TopItem {
	rows, err := l.db.QueryContext(ctx, `SELECT src_addr, username, TOTAL(octets),
		TOTAL(packets), COUNT(1) FROM netflow_records
		WHERE `+where+` AND username <> ''
		GROUP BY src_addr, username ORDER BY TOTAL(octets) DESC LIMIT 10`, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []TopItem
	for rows.Next() {
		var it TopItem
		var src, user string
		var bytesF, packetsF float64
		if err := rows.Scan(&src, &user, &bytesF, &packetsF, &it.Count); err != nil {
			return out
		}
		it.Bytes = int64(bytesF)
		it.Packets = int64(packetsF)
		it.Name = src
		it.Src = src
		if user != "" {
			it.Name = src + " / " + user
			it.Link = user
			it.User = user
		}
		out = append(out, it)
	}
	return out
}

func (l *Log) top(ctx context.Context, where string, args []any, expr string) []TopItem {
	rows, err := l.db.QueryContext(ctx, `SELECT `+expr+`, TOTAL(octets),
		TOTAL(packets), COUNT(1) FROM netflow_records WHERE `+where+`
		GROUP BY `+expr+` ORDER BY TOTAL(octets) DESC LIMIT 10`, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []TopItem
	for rows.Next() {
		var it TopItem
		var bytesF, packetsF float64
		if err := rows.Scan(&it.Name, &bytesF, &packetsF, &it.Count); err != nil {
			return out
		}
		it.Bytes = int64(bytesF)
		it.Packets = int64(packetsF)
		if it.Name == "" {
			it.Name = "—"
		}
		out = append(out, it)
	}
	return out
}

// RowResolver enriches a stored record before export. It returns the user
// identity and phone to write into the CSV.
type RowResolver func(Entry) (userID, username, mac, phone string)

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

// ExportCSV writes all matching records as semicolon-separated CSV. A
// semicolon opens correctly in Russian Excel.
func (l *Log) ExportCSV(ctx context.Context, f Filter, w io.Writer, resolve RowResolver) (int64, error) {
	where, args := f.where()
	rows, err := l.db.QueryContext(ctx, `SELECT received_at, first_seen, last_seen, exporter,
		src_addr, dst_addr, src_port, dst_port, protocol, packets, octets,
		input_if, output_if, next_hop, tcp_flags,
		user_id, username, mac
		FROM netflow_records WHERE `+where+`
		ORDER BY received_at DESC, id DESC`, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	if _, err := io.WriteString(w, "\xEF\xBB\xBF"); err != nil {
		return 0, err
	}
	cw := csv.NewWriter(w)
	cw.Comma = ';'
	if err := cw.Write([]string{"received_at", "username", "phone", "mac", "src_addr", "dst_addr",
		"src_port", "dst_port", "protocol", "packets", "octets", "input_if", "output_if",
		"next_hop", "tcp_flags", "user_id", "exporter", "first_seen", "last_seen"}); err != nil {
		return 0, err
	}
	var n int64
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ReceivedAt, &e.FirstSeen, &e.LastSeen, &e.Exporter,
			&e.SrcAddr, &e.DstAddr, &e.SrcPort, &e.DstPort, &e.Protocol,
			&e.Packets, &e.Octets, &e.InputIf, &e.OutputIf, &e.NextHop,
			&e.TCPFlags, &e.UserID, &e.Username, &e.MAC); err != nil {
			return n, err
		}
		var phoneText string
		if resolve != nil {
			uid, uname, mac, phone := resolve(e)
			e.UserID, e.Username, e.MAC = uid, uname, mac
			phoneText = phone
		}
		row := []string{
			l.timeString(e.ReceivedAt), sanitizeCSVCell(e.Username), sanitizeCSVCell(phoneText), sanitizeCSVCell(e.MAC),
			sanitizeCSVCell(e.SrcAddr), sanitizeCSVCell(e.DstAddr), strconv.Itoa(e.SrcPort), strconv.Itoa(e.DstPort),
			strconv.Itoa(e.Protocol), strconv.FormatInt(e.Packets, 10), strconv.FormatInt(e.Octets, 10),
			strconv.Itoa(e.InputIf), strconv.Itoa(e.OutputIf), sanitizeCSVCell(e.NextHop), strconv.Itoa(e.TCPFlags),
			sanitizeCSVCell(e.UserID), sanitizeCSVCell(e.Exporter), l.timeString(e.FirstSeen), l.timeString(e.LastSeen),
		}
		if err := cw.Write(row); err != nil {
			return n, err
		}
		n++
	}
	cw.Flush()
	return n, cw.Error()
}

// Clear removes all stored NetFlow records.
func (l *Log) Clear() error {
	if l == nil || l.db == nil {
		return nil
	}
	_, err := l.db.Exec(`DELETE FROM netflow_records`)
	return err
}

func (l *Log) timeString(ts int64) string {
	if ts <= 0 {
		return ""
	}
	return time.Unix(ts, 0).In(l.loc).Format("2006-01-02 15:04:05")
}

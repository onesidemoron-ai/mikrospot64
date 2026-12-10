package store

import (
	"database/sql"
	"errors"
	"strings"
)

// SessionLogFilter selects rows for the session history page and export.
type SessionLogFilter struct {
	From      int64
	To        int64
	Query     string
	PhoneHMAC string
	UserID    string
	Status    string
	PlanID    string
	Limit     int
	Offset    int
}

// SessionLogRow is one RADIUS accounting session joined with the user, plan
// and portal device information.
type SessionLogRow struct {
	ID             string
	AcctSessionID  string
	Username       string
	UserID         string
	GrantID        string
	MAC            string
	IP             string
	NASIP          string
	StartedAt      int64
	UpdatedAt      int64
	InputOctets    int64
	OutputOctets   int64
	SessionTime    int64
	TerminateCause string
	Active         bool
	PhoneEnc       string
	Login          string
	UserKind       string
	UserAgent      string
	PlanName       string
}

// SessionLogResult is a filtered page of sessions with totals.
type SessionLogResult struct {
	Rows      []SessionLogRow
	Total     int
	TotalIn   int64
	TotalOut  int64
	TotalTime int64
}

const sessionLogFrom = ` FROM radius_sessions rs
	LEFT JOIN users u ON u.id = rs.user_id
	LEFT JOIN grants g ON g.id = rs.grant_id
	LEFT JOIN plans p ON p.id = g.plan_id`

// ListSessionLogs returns session history with server-side filters.
// PendingSessionLogs returns ended sessions not yet delivered to ClickHouse.
func (s *Store) PendingSessionLogs(limit int) ([]SessionLogRow, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.Query(`SELECT rs.id, rs.acct_session_id, rs.username, rs.user_id, rs.grant_id,
		rs.mac, rs.ip, rs.nas_ip, rs.started_at, rs.updated_at, rs.input_octets, rs.output_octets,
		rs.session_time, rs.terminate_cause, rs.active,
		COALESCE(u.phone_enc, ''), COALESCE(u.login, ''), COALESCE(u.kind, ''),
		COALESCE(g.user_agent, ''), COALESCE(p.name, '')`+sessionLogFrom+`
		WHERE rs.active = 0 AND rs.exported = 0
		ORDER BY rs.updated_at, rs.id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionLogRow
	for rows.Next() {
		var row SessionLogRow
		var active int
		if err := rows.Scan(&row.ID, &row.AcctSessionID, &row.Username, &row.UserID, &row.GrantID,
			&row.MAC, &row.IP, &row.NASIP, &row.StartedAt, &row.UpdatedAt, &row.InputOctets,
			&row.OutputOctets, &row.SessionTime, &row.TerminateCause, &active,
			&row.PhoneEnc, &row.Login, &row.UserKind, &row.UserAgent, &row.PlanName); err != nil {
			return nil, err
		}
		row.Active = intBool(active)
		out = append(out, row)
	}
	return out, rows.Err()
}

// MarkSessionLogsExported marks ended sessions as delivered to ClickHouse.
func (s *Store) MarkSessionLogsExported(ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	_, err := s.db.Exec(`UPDATE radius_sessions SET exported = 1 WHERE id IN (`+placeholders+`)`, args...)
	return err
}

// OldestPendingSessionLog returns the oldest ended session not exported.
func (s *Store) OldestPendingSessionLog() (int64, bool, error) {
	var ts int64
	err := s.db.QueryRow(`SELECT updated_at FROM radius_sessions
		WHERE active = 0 AND exported = 0 ORDER BY updated_at LIMIT 1`).Scan(&ts)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return ts, true, nil
}

// PendingSessionLogCount returns the number of ended sessions waiting for ClickHouse.
func (s *Store) PendingSessionLogCount() (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT COUNT(1) FROM radius_sessions WHERE active = 0 AND exported = 0`).Scan(&n)
	return n, err
}

// CleanupExportedSessionLogs removes already delivered sessions older than cutoff.
func (s *Store) CleanupExportedSessionLogs(cutoff int64) {
	_, _ = s.db.Exec(`DELETE FROM radius_sessions WHERE active = 0 AND exported = 1 AND updated_at < ?`, cutoff)
}

func (s *Store) ListSessionLogs(f SessionLogFilter) (SessionLogResult, error) {
	var out SessionLogResult
	conds := make([]string, 0, 6)
	args := make([]any, 0, 8)
	if f.From > 0 {
		conds = append(conds, "rs.started_at >= ?")
		args = append(args, f.From)
	}
	if f.To > 0 {
		conds = append(conds, "rs.started_at <= ?")
		args = append(args, f.To)
	}
	if f.UserID != "" {
		conds = append(conds, "rs.user_id = ?")
		args = append(args, f.UserID)
	}
	switch f.Status {
	case "active":
		conds = append(conds, "rs.active = 1")
	case "ended":
		conds = append(conds, "rs.active = 0")
	}
	if f.PlanID != "" {
		conds = append(conds, "g.plan_id = ?")
		args = append(args, f.PlanID)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + q + "%"
		if f.PhoneHMAC != "" {
			conds = append(conds, "(rs.username LIKE ? OR rs.mac LIKE ? OR u.login LIKE ? OR u.phone_hmac = ?)")
			args = append(args, like, like, like, f.PhoneHMAC)
		} else {
			conds = append(conds, "(rs.username LIKE ? OR rs.mac LIKE ? OR u.login LIKE ?)")
			args = append(args, like, like, like)
		}
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}

	if err := s.db.QueryRow(`SELECT COUNT(1),
		COALESCE(SUM(rs.input_octets), 0),
		COALESCE(SUM(rs.output_octets), 0),
		COALESCE(SUM(rs.session_time), 0)`+sessionLogFrom+where, args...).
		Scan(&out.Total, &out.TotalIn, &out.TotalOut, &out.TotalTime); err != nil {
		return out, err
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 50000 {
		limit = 50000
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	rows, err := s.db.Query(`SELECT rs.id, rs.acct_session_id, rs.username, rs.user_id, rs.grant_id,
		rs.mac, rs.ip, rs.nas_ip, rs.started_at, rs.updated_at, rs.input_octets, rs.output_octets,
		rs.session_time, rs.terminate_cause, rs.active,
		COALESCE(u.phone_enc, ''), COALESCE(u.login, ''), COALESCE(u.kind, ''),
		COALESCE(g.user_agent, ''), COALESCE(p.name, '')`+sessionLogFrom+where+`
		ORDER BY rs.started_at DESC, rs.id DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var row SessionLogRow
		var active int
		if err := rows.Scan(&row.ID, &row.AcctSessionID, &row.Username, &row.UserID, &row.GrantID,
			&row.MAC, &row.IP, &row.NASIP, &row.StartedAt, &row.UpdatedAt, &row.InputOctets,
			&row.OutputOctets, &row.SessionTime, &row.TerminateCause, &active,
			&row.PhoneEnc, &row.Login, &row.UserKind, &row.UserAgent, &row.PlanName); err != nil {
			return out, err
		}
		row.Active = intBool(active)
		out.Rows = append(out.Rows, row)
	}
	return out, rows.Err()
}

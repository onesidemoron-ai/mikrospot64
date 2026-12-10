package store

import (
	"database/sql"
	"errors"
	"strings"

	"hotspot/internal/model"
	"hotspot/internal/security"
)

// AuthEvent is one authorization or accounting event shown on the user
// diagnostics page.
type AuthEvent struct {
	ID        string
	UserID    string
	Username  string
	Kind      string
	Reason    string
	Detail    string
	IP        string
	MAC       string
	CreatedAt int64
}

// AddAuthEvent records a diagnostic event. Errors are intentionally ignored:
// diagnostics must never break authorization.
func (s *Store) AddAuthEvent(e AuthEvent) {
	if e.ID == "" {
		e.ID = security.RandomHex(12)
	}
	if e.CreatedAt == 0 {
		e.CreatedAt = Now()
	}
	_, _ = s.db.Exec(`INSERT INTO auth_events(id, user_id, username, kind, reason, detail, ip, mac, created_at)
		VALUES(?,?,?,?,?,?,?,?,?)`,
		e.ID, e.UserID, e.Username, e.Kind, e.Reason, e.Detail, e.IP, e.MAC, e.CreatedAt)
}

// ListAuthEvents returns recent events for a user. An empty userID returns the
// latest events for all users.
func (s *Store) ListAuthEvents(userID string, limit int) ([]AuthEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := `SELECT id, user_id, username, kind, reason, detail, ip, mac, created_at
		FROM auth_events`
	args := []any{}
	if userID != "" {
		q += ` WHERE user_id = ?`
		args = append(args, userID)
	}
	q += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuthEvent
	for rows.Next() {
		var e AuthEvent
		if err := rows.Scan(&e.ID, &e.UserID, &e.Username, &e.Kind, &e.Reason,
			&e.Detail, &e.IP, &e.MAC, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PendingAuthEvents returns events that have not been sent to ClickHouse yet.
func (s *Store) PendingAuthEvents(limit int) ([]AuthEvent, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.Query(`SELECT id, user_id, username, kind, reason, detail, ip, mac, created_at
		FROM auth_events WHERE exported = 0 ORDER BY created_at LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuthEvent
	for rows.Next() {
		var e AuthEvent
		if err := rows.Scan(&e.ID, &e.UserID, &e.Username, &e.Kind, &e.Reason,
			&e.Detail, &e.IP, &e.MAC, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// OldestPendingAuthEvent returns the oldest event not yet sent to ClickHouse.
func (s *Store) OldestPendingAuthEvent() (int64, bool, error) {
	var ts int64
	err := s.db.QueryRow(`SELECT created_at FROM auth_events WHERE exported = 0
		ORDER BY created_at LIMIT 1`).Scan(&ts)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return ts, true, nil
}

// PendingAuthEventCount returns the number of events waiting for ClickHouse.
func (s *Store) PendingAuthEventCount() (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT COUNT(1) FROM auth_events WHERE exported = 0`).Scan(&n)
	return n, err
}

// CleanupExportedAuthEvents removes already delivered rows older than cutoff.
func (s *Store) CleanupExportedAuthEvents(cutoff int64) {
	_, _ = s.db.Exec(`DELETE FROM auth_events WHERE exported = 1 AND created_at < ?`, cutoff)
}

// MarkAuthEventsExported marks events as delivered to ClickHouse.
func (s *Store) MarkAuthEventsExported(ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	_, err := s.db.Exec(`UPDATE auth_events SET exported = 1 WHERE id IN (`+placeholders+`)`, args...)
	return err
}

// CleanupAuthEvents removes old diagnostic rows.
func (s *Store) CleanupAuthEvents(cutoff int64) {
	_, _ = s.db.Exec(`DELETE FROM auth_events WHERE created_at < ?`, cutoff)
}

// SetPortalReset invalidates all portal identity cookies issued before ts.
func (s *Store) SetPortalReset(userID string, ts int64) error {
	_, err := s.db.Exec(`INSERT INTO portal_resets(user_id, reset_at) VALUES(?,?)
		ON CONFLICT(user_id) DO UPDATE SET reset_at = excluded.reset_at`, userID, ts)
	return err
}

// GetPortalReset returns the last forced portal reset timestamp.
func (s *Store) GetPortalReset(userID string) int64 {
	var ts int64
	_ = s.db.QueryRow(`SELECT reset_at FROM portal_resets WHERE user_id = ?`, userID).Scan(&ts)
	return ts
}

// ListGrantsForUser returns recent access credentials for diagnostics.
func (s *Store) ListGrantsForUser(userID string, limit int) ([]model.Grant, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT `+grantColumns+` FROM grants
		WHERE user_id = ? ORDER BY created_at DESC LIMIT ?`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Grant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ListSessionsForUser returns recent RADIUS sessions for diagnostics.
func (s *Store) ListSessionsForUser(userID string, limit int) ([]model.RadiusSession, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT `+sessionColumns+` FROM radius_sessions
		WHERE user_id = ? ORDER BY started_at DESC LIMIT ?`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.RadiusSession
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// ListAuditForEntity returns audit rows for one entity (usually a user ID).
func (s *Store) ListAuditForEntity(entity string, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id, actor, action, entity, before_json, after_json, ip, ts
		FROM audit_log WHERE entity = ? ORDER BY ts DESC LIMIT ?`, entity, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var a AuditEntry
		if err := rows.Scan(&a.ID, &a.Actor, &a.Action, &a.Entity, &a.Before, &a.After, &a.IP, &a.TS); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

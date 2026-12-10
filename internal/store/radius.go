package store

import (
	"hotspot/internal/model"
)

const sessionColumns = `id, acct_session_id, username, user_id, grant_id, mac_hash, mac, ip, nas_ip,
	started_at, updated_at, input_octets, output_octets, session_time, terminate_cause, active,
	last_input, last_output, last_traffic_at`

func scanSession(row scanner) (model.RadiusSession, error) {
	var s model.RadiusSession
	var active int
	err := row.Scan(&s.ID, &s.AcctSessionID, &s.Username, &s.UserID, &s.GrantID, &s.MACHash,
		&s.MAC, &s.IP, &s.NASIP, &s.StartedAt, &s.UpdatedAt, &s.InputOctets, &s.OutputOctets,
		&s.SessionTime, &s.TerminateCause, &active, &s.LastInput, &s.LastOutput, &s.LastTrafficAt)
	s.Active = intBool(active)
	return s, err
}

// ApplyAccounting persists an accounting update and returns byte deltas.
func (s *Store) ApplyAccounting(in model.RadiusSession, date string) (model.RadiusSession, int64, int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return in, 0, 0, err
	}
	defer tx.Rollback()
	now := Now()
	existing, err := scanSession(tx.QueryRow(`SELECT `+sessionColumns+` FROM radius_sessions WHERE acct_session_id = ?`, in.AcctSessionID))
	var deltaIn, deltaOut int64
	if IsNotFound(err) {
		if in.ID == "" {
			in.ID = newID("rs")
		}
		// A new session for the same subscriber or device replaces any older
		// active session. This removes duplicates left by re-authorization.
		if in.UserID != "" || in.MACHash != "" {
			if _, err := tx.Exec(`UPDATE radius_sessions SET active = 0, terminate_cause = 'replaced', updated_at = ?
				WHERE active = 1 AND acct_session_id != ?
				  AND ((? != '' AND user_id = ?) OR (? != '' AND mac_hash = ?))`,
				now, in.AcctSessionID, in.UserID, in.UserID, in.MACHash, in.MACHash); err != nil {
				return in, 0, 0, err
			}
		}
		in.StartedAt = now
		in.LastInput = in.InputOctets
		in.LastOutput = in.OutputOctets
		in.LastTrafficAt = now
		if in.StartedAt == 0 {
			in.StartedAt = now
		}
		if _, err := tx.Exec(`INSERT INTO radius_sessions(`+sessionColumns+`)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			in.ID, in.AcctSessionID, in.Username, in.UserID, in.GrantID, in.MACHash, in.MAC,
			in.IP, in.NASIP, in.StartedAt, now, in.InputOctets, in.OutputOctets, in.SessionTime,
			in.TerminateCause, boolInt(in.Active), in.LastInput, in.LastOutput, in.LastTrafficAt); err != nil {
			return in, 0, 0, err
		}
	} else if err != nil {
		return in, 0, 0, err
	} else {
		deltaIn = in.InputOctets - existing.LastInput
		deltaOut = in.OutputOctets - existing.LastOutput
		if deltaIn < 0 {
			deltaIn = 0
		}
		if deltaOut < 0 {
			deltaOut = 0
		}
		if in.StartedAt == 0 {
			in.StartedAt = existing.StartedAt
		}
		if in.UserID == "" {
			in.UserID = existing.UserID
		}
		if in.GrantID == "" {
			in.GrantID = existing.GrantID
		}
		in.LastInput = in.InputOctets
		in.LastOutput = in.OutputOctets
		in.LastTrafficAt = existing.LastTrafficAt
		trafficDelta := deltaIn + deltaOut
		threshold := s.IdleTrafficThresholdBytes()
		if trafficDelta > 0 && (threshold == 0 || trafficDelta >= threshold) {
			in.LastTrafficAt = now
		}
		if in.LastTrafficAt == 0 {
			in.LastTrafficAt = in.StartedAt
		}
		if _, err := tx.Exec(`UPDATE radius_sessions SET username = ?, user_id = ?, grant_id = ?,
			mac_hash = ?, mac = ?, ip = ?, nas_ip = ?, updated_at = ?, input_octets = ?, output_octets = ?,
			session_time = ?,
			terminate_cause = CASE
				WHEN terminate_cause IN ('admin-disconnect',
					'admin-reset','admin-block','admin-revoke','admin-delete','idle-timeout',
					'plan-timeout','quota','coa-failed','user-logout','replaced','stale')
				THEN terminate_cause
				ELSE ?
			END,
			active = CASE
				WHEN terminate_cause IN ('replaced','admin-disconnect','admin-reset',
					'user-logout','idle-timeout','plan-timeout','quota','stale')
				THEN 0
				ELSE ?
			END,
			last_input = ?, last_output = ?, last_traffic_at = ?
			WHERE acct_session_id = ?`,
			in.Username, in.UserID, in.GrantID, in.MACHash, in.MAC, in.IP, in.NASIP, now,
			in.InputOctets, in.OutputOctets, in.SessionTime, in.TerminateCause,
			boolInt(in.Active), in.LastInput, in.LastOutput, in.LastTrafficAt, in.AcctSessionID); err != nil {
			return in, 0, 0, err
		}
		in.ID = existing.ID
	}
	if in.UserID != "" && (deltaIn > 0 || deltaOut > 0) {
		if _, err := tx.Exec(`INSERT INTO usage_daily(user_id, date, bytes_in, bytes_out) VALUES(?,?,?,?)
			ON CONFLICT(user_id, date) DO UPDATE SET
				bytes_in = bytes_in + excluded.bytes_in,
				bytes_out = bytes_out + excluded.bytes_out`,
			in.UserID, date, deltaIn, deltaOut); err != nil {
			return in, 0, 0, err
		}
	}
	return in, deltaIn, deltaOut, tx.Commit()
}

// DeactivateStaleSessions marks sessions that stopped sending accounting
// updates as inactive. Returns the number of closed sessions.
func (s *Store) DeactivateStaleSessions(cutoff int64) (int64, error) {
	res, err := s.db.Exec(`UPDATE radius_sessions SET active = 0, terminate_cause = 'stale'
		WHERE active = 1 AND updated_at < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// IdleSession is an active RADIUS session with its plan-level idle timeout.
type IdleSession struct {
	Session  model.RadiusSession
	PlanIdle int
}

// ListActiveSessionsWithPlanIdle returns active sessions for the idle-timeout
// enforcer. PlanIdle is -1 when the plan inherits the global setting.
func (s *Store) ListActiveSessionsWithPlanIdle() ([]IdleSession, error) {
	rows, err := s.db.Query(`SELECT rs.id, rs.acct_session_id, rs.username, rs.user_id, rs.grant_id,
		rs.mac_hash, rs.mac, rs.ip, rs.nas_ip, rs.started_at, rs.updated_at,
		rs.input_octets, rs.output_octets, rs.session_time, rs.terminate_cause, rs.active,
		rs.last_input, rs.last_output,
		CASE WHEN rs.last_traffic_at > 0 THEN rs.last_traffic_at ELSE rs.started_at END,
		COALESCE(
			(SELECT p2.idle_timeout_min
			 FROM entitlements e2 JOIN plans p2 ON p2.id = e2.plan_id
			 WHERE e2.user_id = rs.user_id AND e2.active = 1
			   AND (e2.ends_at = 0 OR e2.ends_at > unixepoch())
			 ORDER BY e2.starts_at DESC, e2.rowid DESC
			 LIMIT 1),
			p.idle_timeout_min,
			-1
		)
		FROM radius_sessions rs
		LEFT JOIN grants g ON g.id = rs.grant_id
		LEFT JOIN plans p ON p.id = g.plan_id
		WHERE rs.active = 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IdleSession
	for rows.Next() {
		var item IdleSession
		var active int
		if err := rows.Scan(&item.Session.ID, &item.Session.AcctSessionID, &item.Session.Username,
			&item.Session.UserID, &item.Session.GrantID, &item.Session.MACHash, &item.Session.MAC,
			&item.Session.IP, &item.Session.NASIP, &item.Session.StartedAt, &item.Session.UpdatedAt,
			&item.Session.InputOctets, &item.Session.OutputOctets, &item.Session.SessionTime,
			&item.Session.TerminateCause, &active, &item.Session.LastInput, &item.Session.LastOutput,
			&item.Session.LastTrafficAt, &item.PlanIdle); err != nil {
			return nil, err
		}
		item.Session.Active = intBool(active)
		out = append(out, item)
	}
	return out, rows.Err()
}

// DeactivateSession closes a session after a RADIUS disconnect or an idle
// timeout, so the portal does not keep showing it as active.
func (s *Store) DeactivateSession(acctID, cause string) {
	_, _ = s.db.Exec(`UPDATE radius_sessions SET active = 0, terminate_cause = ?, updated_at = ?
		WHERE acct_session_id = ? AND active = 1`, cause, Now(), acctID)
}
func (s *Store) FindActiveSessionByIP(ip string) (model.RadiusSession, error) {
	return scanSession(s.db.QueryRow(`SELECT `+sessionColumns+` FROM radius_sessions
		WHERE ip = ? AND active = 1 ORDER BY updated_at DESC LIMIT 1`, ip))
}

// FindSessionByIPAt returns the session that was active on an IP at a given
// time. Delayed NetFlow exports are matched with a two-minute grace period.
func (s *Store) FindSessionByIPAt(ip string, at int64) (model.RadiusSession, error) {
	if at <= 0 {
		at = Now()
	}
	return scanSession(s.db.QueryRow(`SELECT `+sessionColumns+` FROM radius_sessions
		WHERE ip = ? AND started_at <= ? AND (active = 1 OR updated_at >= ?)
		ORDER BY updated_at DESC LIMIT 1`, ip, at, at-120))
}

// LatestSessionByIP returns the most recent session seen on an IP.
func (s *Store) LatestSessionByIP(ip string) (model.RadiusSession, error) {
	return scanSession(s.db.QueryRow(`SELECT `+sessionColumns+` FROM radius_sessions
		WHERE ip = ? ORDER BY updated_at DESC LIMIT 1`, ip))
}

// GetSessionByAcctID returns a session by accounting id.
func (s *Store) GetSessionByAcctID(acctID string) (model.RadiusSession, error) {
	return scanSession(s.db.QueryRow(`SELECT `+sessionColumns+` FROM radius_sessions WHERE acct_session_id = ?`, acctID))
}

// ListActiveSessions returns sessions currently online.
func (s *Store) ListActiveSessions(limit int) ([]model.RadiusSession, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.db.Query(`SELECT `+sessionColumns+` FROM radius_sessions WHERE active = 1
		ORDER BY started_at ASC, rowid ASC LIMIT ?`, limit)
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

// ListSessions returns recent sessions including closed ones.
func (s *Store) ListSessions(limit int) ([]model.RadiusSession, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT `+sessionColumns+` FROM radius_sessions ORDER BY updated_at DESC LIMIT ?`, limit)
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

// MarkSessionClosed marks a session inactive.
func (s *Store) MarkSessionClosed(acctID, cause string) error {
	_, err := s.db.Exec(`UPDATE radius_sessions SET active = 0, terminate_cause = ?, updated_at = ?
		WHERE acct_session_id = ?`, cause, Now(), acctID)
	return err
}

// LatestSessionForUser returns the newest session regardless of active state.
func (s *Store) LatestSessionForUser(userID string) (model.RadiusSession, error) {
	return scanSession(s.db.QueryRow(`SELECT `+sessionColumns+` FROM radius_sessions
		WHERE user_id = ? ORDER BY updated_at DESC LIMIT 1`, userID))
}

// SessionsForUser returns active sessions for a user.
func (s *Store) SessionsForUser(userID string) ([]model.RadiusSession, error) {
	rows, err := s.db.Query(`SELECT `+sessionColumns+` FROM radius_sessions
		WHERE user_id = ? AND active = 1 ORDER BY updated_at DESC`, userID)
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

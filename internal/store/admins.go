package store

import (
	"database/sql"
	"encoding/json"

	"hotspot/internal/security"
)

// AdminUser is an administrator account.
type AdminUser struct {
	ID            string
	Login         string
	PasswordHash  string
	TOTPSecretEnc string
	Role          string
	Permissions   map[string]string
	Disabled      bool
	CreatedAt     int64
}

func parseAdminPermissions(raw string) map[string]string {
	out := map[string]string{}
	if raw == "" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func encodeAdminPermissions(perms map[string]string) string {
	if len(perms) == 0 {
		return ""
	}
	b, err := json.Marshal(perms)
	if err != nil {
		return ""
	}
	return string(b)
}

// CreateAdmin inserts an administrator.
func (s *Store) CreateAdmin(login, passwordHash, totpSecretEnc string) (AdminUser, error) {
	return s.CreateAdminAccount(login, passwordHash, totpSecretEnc, "owner", nil)
}

// CreateAdminAccount inserts an administrator with an explicit role and
// permission overrides.
func (s *Store) CreateAdminAccount(login, passwordHash, totpSecretEnc, role string, perms map[string]string) (AdminUser, error) {
	if role == "" {
		role = "operator"
	}
	a := AdminUser{
		ID:            security.RandomHex(12),
		Login:         login,
		PasswordHash:  passwordHash,
		TOTPSecretEnc: totpSecretEnc,
		Role:          role,
		Permissions:   perms,
		CreatedAt:     Now(),
	}
	_, err := s.db.Exec(`INSERT INTO admin_users(id, login, password_hash, totp_secret_enc, role, permissions, created_at)
		VALUES(?,?,?,?,?,?,?)`, a.ID, a.Login, a.PasswordHash, a.TOTPSecretEnc, a.Role,
		encodeAdminPermissions(a.Permissions), a.CreatedAt)
	return a, err
}

// ListAdmins returns all administrator accounts.
func (s *Store) ListAdmins() ([]AdminUser, error) {
	rows, err := s.db.Query(`SELECT id, login, password_hash, totp_secret_enc, role, permissions, disabled, created_at
		FROM admin_users ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdminUser
	for rows.Next() {
		a, err := scanAdmin(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpdateAdminAccess changes the role, permission overrides and disabled flag.
func (s *Store) UpdateAdminAccess(id, role string, perms map[string]string, disabled bool) error {
	_, err := s.db.Exec(`UPDATE admin_users SET role = ?, permissions = ?, disabled = ? WHERE id = ?`,
		role, encodeAdminPermissions(perms), boolInt(disabled), id)
	return err
}

// SetAdminPassword replaces an administrator password hash.
func (s *Store) SetAdminPassword(id, passwordHash string) error {
	_, err := s.db.Exec(`UPDATE admin_users SET password_hash = ? WHERE id = ?`, passwordHash, id)
	return err
}

// DeleteAdmin removes an administrator and all of its sessions.
func (s *Store) DeleteAdmin(id string) error {
	if _, err := s.db.Exec(`DELETE FROM admin_sessions WHERE admin_id = ?`, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM admin_users WHERE id = ?`, id)
	return err
}

// CountAdminsByRole counts accounts with the given role.
func (s *Store) CountAdminsByRole(role string) int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM admin_users WHERE role = ? AND disabled = 0`, role).Scan(&n)
	return n
}

// GetAdminByLogin returns an administrator by login.
func (s *Store) GetAdminByLogin(login string) (AdminUser, error) {
	return scanAdmin(s.db.QueryRow(`SELECT id, login, password_hash, totp_secret_enc, role, permissions, disabled, created_at
		FROM admin_users WHERE login = ?`, login))
}

// GetAdmin returns an administrator by id.
func (s *Store) GetAdmin(id string) (AdminUser, error) {
	return scanAdmin(s.db.QueryRow(`SELECT id, login, password_hash, totp_secret_enc, role, permissions, disabled, created_at
		FROM admin_users WHERE id = ?`, id))
}

// SetAdminTOTP stores an encrypted TOTP secret.
func (s *Store) SetAdminTOTP(id, enc string) error {
	_, err := s.db.Exec(`UPDATE admin_users SET totp_secret_enc = ? WHERE id = ?`, enc, id)
	return err
}

func scanAdmin(row scanner) (AdminUser, error) {
	var a AdminUser
	var disabled int
	var perms string
	err := row.Scan(&a.ID, &a.Login, &a.PasswordHash, &a.TOTPSecretEnc, &a.Role, &perms, &disabled, &a.CreatedAt)
	a.Disabled = intBool(disabled)
	a.Permissions = parseAdminPermissions(perms)
	return a, err
}

// CreateAdminSession creates a session and returns its id and CSRF token.
func (s *Store) CreateAdminSession(adminID string, ttl int64) (string, string, error) {
	id := security.RandomHex(24)
	csrf := security.RandomHex(24)
	now := Now()
	_, err := s.db.Exec(`INSERT INTO admin_sessions(id, admin_id, csrf, expires_at, created_at) VALUES(?,?,?,?,?)`,
		id, adminID, csrf, now+ttl, now)
	return id, csrf, err
}

// AdminSession is a resolved admin session.
type AdminSession struct {
	ID        string
	AdminID   string
	CSRF      string
	ExpiresAt int64
}

// GetAdminSession returns a non-expired session.
func (s *Store) GetAdminSession(id string) (AdminSession, error) {
	var out AdminSession
	err := s.db.QueryRow(`SELECT id, admin_id, csrf, expires_at FROM admin_sessions
		WHERE id = ? AND expires_at > ?`, id, Now()).Scan(&out.ID, &out.AdminID, &out.CSRF, &out.ExpiresAt)
	return out, err
}

// DeleteAdminSession removes a session.
func (s *Store) DeleteAdminSession(id string) error {
	_, err := s.db.Exec(`DELETE FROM admin_sessions WHERE id = ?`, id)
	return err
}

// CleanupAdminSessions removes expired rows.
func (s *Store) CleanupAdminSessions() {
	_, _ = s.db.Exec(`DELETE FROM admin_sessions WHERE expires_at <= ?`, Now())
}

// AddAudit records an administrative action.
func (s *Store) AddAudit(actor, action, entity, before, after, ip string) {
	_, _ = s.db.Exec(`INSERT INTO audit_log(id, actor, action, entity, before_json, after_json, ip, ts)
		VALUES(?,?,?,?,?,?,?,?)`,
		security.RandomHex(12), actor, action, entity, before, after, ip, Now())
}

// AuditEntry is one audit row.
type AuditEntry struct {
	ID     string
	Actor  string
	Action string
	Entity string
	Before string
	After  string
	IP     string
	TS     int64
}

// ListAudit returns recent audit rows.
func (s *Store) ListAudit(limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id, actor, action, entity, before_json, after_json, ip, ts
		FROM audit_log ORDER BY ts DESC LIMIT ?`, limit)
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

var _ = sql.ErrNoRows

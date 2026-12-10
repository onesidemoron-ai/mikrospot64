package store

import (
	"database/sql"

	"hotspot/internal/model"
	"hotspot/internal/security"
)

const userColumns = `id, kind, COALESCE(login,''), COALESCE(phone_hmac,''), phone_enc, COALESCE(last_mac,''), status, consent_at, created_at, COALESCE(password_hash,''), COALESCE(ad_exempt,0)`

func scanUser(row scanner) (model.User, error) {
	var u model.User
	var exempt int
	err := row.Scan(&u.ID, &u.Kind, &u.Login, &u.PhoneHMAC, &u.PhoneEnc, &u.MAC,
		&u.Status, &u.ConsentAt, &u.CreatedAt, &u.PasswordHash, &exempt)
	u.AdExempt = exempt != 0
	return u, err
}

// UpsertPhoneUser returns the user for a phone hash, creating it if needed.
func (s *Store) UpsertPhoneUser(phoneHMAC, phoneEnc string) (model.User, error) {
	if u, err := s.GetUserByPhoneHMAC(phoneHMAC); err == nil {
		return u, nil
	}
	u := model.User{
		ID:        security.RandomHex(12),
		Kind:      model.UserPhone,
		PhoneHMAC: phoneHMAC,
		PhoneEnc:  phoneEnc,
		Status:    "active",
		ConsentAt: Now(),
		CreatedAt: Now(),
	}
	// SIP retransmissions can call this concurrently. ON CONFLICT DO NOTHING
	// makes the insert idempotent; the following lookup returns the winner.
	if _, err := s.db.Exec(`INSERT INTO users(id, kind, login, phone_hmac, phone_enc, status, consent_at, created_at)
		VALUES(?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING`,
		u.ID, u.Kind, nil, u.PhoneHMAC, u.PhoneEnc, u.Status, u.ConsentAt, u.CreatedAt); err != nil {
		return model.User{}, err
	}
	return s.GetUserByPhoneHMAC(phoneHMAC)
}

// EnsureVoucherUser returns the user record bound to a voucher login.
func (s *Store) EnsureVoucherUser(login string) (model.User, error) {
	if u, err := s.GetUserByLogin(login); err == nil {
		return u, nil
	}
	u := model.User{
		ID:        security.RandomHex(12),
		Kind:      model.UserVoucher,
		Login:     login,
		Status:    "active",
		CreatedAt: Now(),
	}
	_, err := s.db.Exec(`INSERT INTO users(id, kind, login, phone_enc, status, created_at)
		VALUES(?,?,?,?,?,?)`, u.ID, u.Kind, u.Login, "", u.Status, u.CreatedAt)
	return u, err
}

// GetUser returns a user by id.
func (s *Store) GetUser(id string) (model.User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userColumns+` FROM users WHERE id = ?`, id))
}

// GetUserByPhoneHMAC looks up a phone user.
func (s *Store) GetUserByPhoneHMAC(hmac string) (model.User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userColumns+` FROM users WHERE phone_hmac = ?`, hmac))
}

// GetUserByLastMAC finds the most recent active user seen on a device MAC.
func (s *Store) GetUserByLastMAC(mac string) (model.User, error) {
	mac = security.NormalizeMAC(mac)
	if mac == "" {
		return model.User{}, sql.ErrNoRows
	}
	return scanUser(s.db.QueryRow(`SELECT `+userColumns+` FROM users
		WHERE last_mac = ? AND status = 'active'
		ORDER BY created_at DESC LIMIT 1`, mac))
}

// GetUserByLogin looks up a login (voucher/guest) user.
func (s *Store) GetUserByLogin(login string) (model.User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userColumns+` FROM users WHERE login = ?`, login))
}

// GetUserByGrantUsername resolves the user behind a HotSpot grant username
// such as g_c7c55f9f6062e436.
func (s *Store) GetUserByGrantUsername(username string) (model.User, error) {
	return scanUser(s.db.QueryRow(`SELECT u.id, u.kind, COALESCE(u.login,''), COALESCE(u.phone_hmac,''),
		u.phone_enc, COALESCE(u.last_mac,''), u.status, u.consent_at, u.created_at,
		COALESCE(u.password_hash,''), COALESCE(u.ad_exempt,0)
		FROM users u JOIN grants g ON g.user_id = u.id
		WHERE g.username = ? ORDER BY g.created_at DESC LIMIT 1`, username))
}

// FindUser resolves an admin-supplied identifier: login, grant username,
// phone hash or id.
func (s *Store) FindUser(identifier, phoneHMAC string) (model.User, error) {
	if identifier != "" {
		if u, err := s.GetUser(identifier); err == nil {
			return u, nil
		}
		if u, err := s.GetUserByLogin(identifier); err == nil {
			return u, nil
		}
		if u, err := s.GetUserByGrantUsername(identifier); err == nil {
			return u, nil
		}
	}
	if phoneHMAC != "" {
		return s.GetUserByPhoneHMAC(phoneHMAC)
	}
	return model.User{}, ErrNotFound
}

// ListUsers returns the most recent users.
func (s *Store) ListUsers(limit int) ([]model.User, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT `+userColumns+` FROM users ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CreateLocalUser inserts an admin-managed login with a password hash.
func (s *Store) CreateLocalUser(login, passwordHash string) (model.User, error) {
	u := model.User{
		ID:           security.RandomHex(12),
		Kind:         model.UserLocal,
		Login:        login,
		PasswordHash: passwordHash,
		Status:       "active",
		CreatedAt:    Now(),
	}
	_, err := s.db.Exec(`INSERT INTO users(id, kind, login, phone_enc, status, password_hash, created_at)
		VALUES(?,?,?,?,?,?,?)`, u.ID, u.Kind, u.Login, "", u.Status, u.PasswordHash, u.CreatedAt)
	return u, err
}

// SetUserPassword replaces the password hash of a user.
func (s *Store) SetUserPassword(id, passwordHash string) error {
	_, err := s.db.Exec(`UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, id)
	return err
}

// SetUserAdExempt marks a user as VIP: forced ads are disabled for them.
func (s *Store) SetUserAdExempt(id string, exempt bool) error {
	_, err := s.db.Exec(`UPDATE users SET ad_exempt = ? WHERE id = ?`, boolInt(exempt), id)
	return err
}

// SetUserStatus changes a user status (active/blocked).
func (s *Store) SetUserStatus(id, status string) error {
	_, err := s.db.Exec(`UPDATE users SET status = ? WHERE id = ?`, status, id)
	return err
}

// SetUserMAC records the last MAC seen for a user.
func (s *Store) SetUserMAC(id, mac string) error {
	if id == "" || mac == "" {
		return nil
	}
	_, err := s.db.Exec(`UPDATE users SET last_mac = ? WHERE id = ?`, mac, id)
	return err
}

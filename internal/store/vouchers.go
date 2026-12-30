package store

import (
	"database/sql"

	"hotspot/internal/model"
)

// CreateVoucherBatch inserts a batch and its vouchers atomically.
func (s *Store) CreateVoucherBatch(batch model.VoucherBatch, vouchers []model.Voucher) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := Now()
	if batch.ID == "" {
		batch.ID = newID("vb")
	}
	if batch.CreatedAt == 0 {
		batch.CreatedAt = now
	}
	if _, err := tx.Exec(`INSERT INTO voucher_batches(id, name, plan_id, count, prefix, expires_at, created_by, created_at)
		VALUES(?,?,?,?,?,?,?,?)`, batch.ID, batch.Name, batch.PlanID, batch.Count, batch.Prefix,
		batch.ExpiresAt, batch.CreatedBy, batch.CreatedAt); err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT INTO vouchers(id, batch_id, login, password_hash, password_enc, plan_id, status,
		max_uses, used_count, expires_at, bound_mac_hash, comment, guest_name, room, passport, phone, extra,
		created_at, last_used_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, v := range vouchers {
		if _, err := stmt.Exec(v.ID, batch.ID, v.Login, v.PasswordHash, v.PasswordEnc, v.PlanID, v.Status,
			v.MaxUses, v.UsedCount, v.ExpiresAt, v.BoundMACHash, v.Comment,
			v.GuestName, v.Room, v.Passport, v.Phone, v.Extra, now, 0); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const voucherColumns = `id, batch_id, login, password_hash, password_enc, plan_id, status, max_uses, used_count,
	expires_at, bound_mac_hash, comment, guest_name, room, passport, phone, extra, created_at, last_used_at`

func scanVoucher(row scanner) (model.Voucher, error) {
	var v model.Voucher
	err := row.Scan(&v.ID, &v.BatchID, &v.Login, &v.PasswordHash, &v.PasswordEnc, &v.PlanID, &v.Status,
		&v.MaxUses, &v.UsedCount, &v.ExpiresAt, &v.BoundMACHash, &v.Comment,
		&v.GuestName, &v.Room, &v.Passport, &v.Phone, &v.Extra, &v.CreatedAt, &v.LastUsedAt)
	return v, err
}

// GetVoucherByLogin returns a voucher by login. Logins are matched
// case-insensitively because generated voucher codes contain uppercase hex
// characters while guests usually type them in lowercase on a phone.
func (s *Store) GetVoucherByLogin(login string) (model.Voucher, error) {
	return scanVoucher(s.db.QueryRow(`SELECT `+voucherColumns+` FROM vouchers WHERE login = ? COLLATE NOCASE`, login))
}

// GetVoucher returns a voucher by id.
func (s *Store) GetVoucher(id string) (model.Voucher, error) {
	return scanVoucher(s.db.QueryRow(`SELECT `+voucherColumns+` FROM vouchers WHERE id = ?`, id))
}

// ConsumeVoucherUse atomically checks and increments the usage counter.
func (s *Store) ConsumeVoucherUse(id string) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var status string
	var used, maxUses int
	var expiresAt int64
	if err := tx.QueryRow(`SELECT status, used_count, max_uses, expires_at FROM vouchers WHERE id = ?`, id).
		Scan(&status, &used, &maxUses, &expiresAt); err != nil {
		return false, err
	}
	now := Now()
	if status != model.StateActive || used >= maxUses || (expiresAt > 0 && expiresAt <= now) {
		if expiresAt > 0 && expiresAt <= now {
			_, _ = tx.Exec(`UPDATE vouchers SET status = ? WHERE id = ?`, model.StateExpired, id)
			_ = tx.Commit()
		}
		return false, nil
	}
	used++
	newStatus := model.StateActive
	if used >= maxUses {
		newStatus = model.StateUsed
	}
	if _, err := tx.Exec(`UPDATE vouchers SET used_count = ?, status = ?, last_used_at = ? WHERE id = ?`,
		used, newStatus, now, id); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// RevokeVoucher marks a voucher as revoked.
func (s *Store) RevokeVoucher(id string) error {
	_, err := s.db.Exec(`UPDATE vouchers SET status = ? WHERE id = ?`, model.StateRevoked, id)
	return err
}

// ListVouchers returns vouchers, optionally filtered by batch.
func (s *Store) ListVouchers(batchID string, limit int) ([]model.Voucher, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := `SELECT ` + voucherColumns + ` FROM vouchers`
	args := []any{}
	if batchID != "" {
		q += ` WHERE batch_id = ?`
		args = append(args, batchID)
	}
	q += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Voucher
	for rows.Next() {
		v, err := scanVoucher(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ListVoucherBatches returns recent batches.
func (s *Store) ListVoucherBatches(limit int) ([]model.VoucherBatch, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT id, name, plan_id, count, prefix, expires_at, created_by, created_at
		FROM voucher_batches ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.VoucherBatch
	for rows.Next() {
		var b model.VoucherBatch
		if err := rows.Scan(&b.ID, &b.Name, &b.PlanID, &b.Count, &b.Prefix, &b.ExpiresAt,
			&b.CreatedBy, &b.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

var _ = sql.ErrNoRows

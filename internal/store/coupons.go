package store

import (
	"database/sql"

	"hotspot/internal/model"
)

// CreateCouponBatch inserts a batch and its coupons atomically.
func (s *Store) CreateCouponBatch(batch model.CouponBatch, coupons []model.Coupon) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := Now()
	if batch.ID == "" {
		batch.ID = newID("cb")
	}
	if batch.CreatedAt == 0 {
		batch.CreatedAt = now
	}
	if _, err := tx.Exec(`INSERT INTO coupon_batches(id, name, type, value, plan_id, count,
		valid_from, valid_to, created_by, created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		batch.ID, batch.Name, batch.Type, batch.Value, batch.PlanID, batch.Count,
		batch.ValidFrom, batch.ValidTo, batch.CreatedBy, batch.CreatedAt); err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT INTO coupons(id, batch_id, code_hmac, code_hash, type, value,
		plan_id, add_time_sec, add_traffic_bytes, speed_down_kbps, speed_up_kbps,
		max_uses, used_count, valid_from, valid_to, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, c := range coupons {
		if _, err := stmt.Exec(c.ID, batch.ID, c.CodeHMAC, c.CodeHash, c.Type, c.Value,
			c.PlanID, c.AddTimeSec, c.AddTrafficBytes, c.SpeedDownKbps, c.SpeedUpKbps,
			c.MaxUses, c.UsedCount, c.ValidFrom, c.ValidTo, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const couponColumns = `id, batch_id, code_hmac, code_hash, type, value, plan_id,
	add_time_sec, add_traffic_bytes, speed_down_kbps, speed_up_kbps,
	max_uses, used_count, valid_from, valid_to, revoked_at, created_at`

func scanCoupon(row scanner) (model.Coupon, error) {
	var c model.Coupon
	err := row.Scan(&c.ID, &c.BatchID, &c.CodeHMAC, &c.CodeHash, &c.Type, &c.Value,
		&c.PlanID, &c.AddTimeSec, &c.AddTrafficBytes, &c.SpeedDownKbps, &c.SpeedUpKbps,
		&c.MaxUses, &c.UsedCount, &c.ValidFrom, &c.ValidTo, &c.RevokedAt, &c.CreatedAt)
	return c, err
}

// GetCouponByHMAC looks up a coupon by its deterministic keyed hash.
func (s *Store) GetCouponByHMAC(hmac string) (model.Coupon, error) {
	return scanCoupon(s.db.QueryRow(`SELECT `+couponColumns+` FROM coupons WHERE code_hmac = ?`, hmac))
}

// GetCoupon returns a coupon by id.
func (s *Store) GetCoupon(id string) (model.Coupon, error) {
	return scanCoupon(s.db.QueryRow(`SELECT `+couponColumns+` FROM coupons WHERE id = ?`, id))
}

// ConsumeCoupon atomically validates and increments a coupon.
func (s *Store) ConsumeCoupon(id string) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	now := Now()
	res, err := tx.Exec(`UPDATE coupons SET used_count = used_count + 1
		WHERE id = ? AND revoked_at = 0 AND used_count < max_uses
		AND (valid_from = 0 OR valid_from <= ?)
		AND (valid_to = 0 OR valid_to > ?)`, id, now, now)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	return true, tx.Commit()
}

// ReleaseCoupon rolls back one consumption when applying the coupon failed.
func (s *Store) ReleaseCoupon(id string) error {
	_, err := s.db.Exec(`UPDATE coupons SET used_count = used_count - 1 WHERE id = ? AND used_count > 0`, id)
	return err
}

// RevokeCoupon invalidates a coupon immediately, including already used ones.
func (s *Store) RevokeCoupon(id string) error {
	now := Now()
	_, err := s.db.Exec(`UPDATE coupons SET revoked_at = ?, valid_to = ? WHERE id = ?`, now, now-1, id)
	return err
}

// ListCoupons returns coupons, optionally for a batch.
func (s *Store) ListCoupons(batchID string, limit int) ([]model.Coupon, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := `SELECT ` + couponColumns + ` FROM coupons`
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
	var out []model.Coupon
	for rows.Next() {
		c, err := scanCoupon(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListCouponBatches returns recent coupon batches.
func (s *Store) ListCouponBatches(limit int) ([]model.CouponBatch, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT id, name, type, value, plan_id, count, valid_from, valid_to,
		created_by, created_at FROM coupon_batches ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.CouponBatch
	for rows.Next() {
		var b model.CouponBatch
		if err := rows.Scan(&b.ID, &b.Name, &b.Type, &b.Value, &b.PlanID, &b.Count,
			&b.ValidFrom, &b.ValidTo, &b.CreatedBy, &b.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// AddCouponRedemption records a redemption result.
func (s *Store) AddCouponRedemption(r model.CouponRedemption) error {
	if r.ID == "" {
		r.ID = newID("cr")
	}
	if r.AppliedAt == 0 {
		r.AppliedAt = Now()
	}
	_, err := s.db.Exec(`INSERT INTO coupon_redemptions(id, coupon_id, user_id, device_id, applied_at, result)
		VALUES(?,?,?,?,?,?)`, r.ID, r.CouponID, r.UserID, r.DeviceID, r.AppliedAt, r.Result)
	return err
}

// ListCouponRedemptions returns recent redemptions.
func (s *Store) ListCouponRedemptions(limit int) ([]model.CouponRedemption, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id, coupon_id, user_id, device_id, applied_at, result
		FROM coupon_redemptions ORDER BY applied_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.CouponRedemption
	for rows.Next() {
		var r model.CouponRedemption
		if err := rows.Scan(&r.ID, &r.CouponID, &r.UserID, &r.DeviceID, &r.AppliedAt, &r.Result); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

var _ = sql.ErrNoRows

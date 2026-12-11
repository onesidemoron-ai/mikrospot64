package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"hotspot/internal/model"
	"hotspot/internal/security"
)

// ErrInsufficientFunds is returned when a charge exceeds the wallet balance.
var ErrInsufficientFunds = errors.New("insufficient funds")

// GetWallet returns the wallet for a user, creating it if needed.
func (s *Store) GetWallet(userID, currency string) (model.Wallet, error) {
	w, err := s.scanWallet(s.db.QueryRow(`SELECT id, user_id, balance_minor, currency, updated_at FROM wallets WHERE user_id = ?`, userID))
	if err == nil {
		return w, nil
	}
	if !IsNotFound(err) {
		return w, err
	}
	if currency == "" {
		currency = "RUB"
	}
	w = model.Wallet{ID: newID("wa"), UserID: userID, Currency: currency, UpdatedAt: Now()}
	_, err = s.db.Exec(`INSERT INTO wallets(id, user_id, balance_minor, currency, updated_at) VALUES(?,?,?,?,?)`,
		w.ID, w.UserID, 0, w.Currency, w.UpdatedAt)
	return w, err
}

func (s *Store) scanWallet(row scanner) (model.Wallet, error) {
	var w model.Wallet
	err := row.Scan(&w.ID, &w.UserID, &w.BalanceMinor, &w.Currency, &w.UpdatedAt)
	return w, err
}

// WalletBalance returns the stored balance.
func (s *Store) WalletBalance(userID string) int64 {
	var balance int64
	_ = s.db.QueryRow(`SELECT balance_minor FROM wallets WHERE user_id = ?`, userID).Scan(&balance)
	return balance
}

// Charge debits a wallet for a purchase and recognizes revenue.
func (s *Store) Charge(userID string, amount int64, refType, refID, memo string) error {
	if amount <= 0 {
		return errors.New("amount must be positive")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	w, err := s.walletInTx(tx, userID, "RUB")
	if err != nil {
		return err
	}
	var balance int64
	if err := tx.QueryRow(`SELECT balance_minor FROM wallets WHERE id = ?`, w.ID).Scan(&balance); err != nil {
		return err
	}
	if balance < amount {
		return ErrInsufficientFunds
	}
	if _, err := tx.Exec(`UPDATE wallets SET balance_minor = balance_minor - ?, updated_at = ? WHERE id = ?`,
		amount, Now(), w.ID); err != nil {
		return err
	}
	txID := newID("tx")
	if err := insertLedger(tx, txID, w.ID, "user_wallet", amount, 0, refType, refID, memo); err != nil {
		return err
	}
	if err := insertLedger(tx, txID, "", "revenue", 0, amount, refType, refID, memo); err != nil {
		return err
	}
	return tx.Commit()
}

// Adjust applies a signed administrative correction to a wallet.
func (s *Store) Adjust(userID string, delta int64, operator, memo string) error {
	if delta == 0 {
		return errors.New("delta must be non-zero")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	w, err := s.walletInTx(tx, userID, "RUB")
	if err != nil {
		return err
	}
	if delta < 0 {
		var balance int64
		if err := tx.QueryRow(`SELECT balance_minor FROM wallets WHERE id = ?`, w.ID).Scan(&balance); err != nil {
			return err
		}
		if balance+delta < 0 {
			return ErrInsufficientFunds
		}
	}
	if _, err := tx.Exec(`UPDATE wallets SET balance_minor = balance_minor + ?, updated_at = ? WHERE id = ?`,
		delta, Now(), w.ID); err != nil {
		return err
	}
	txID := newID("tx")
	amount := delta
	if amount < 0 {
		amount = -amount
	}
	if delta > 0 {
		if err := insertLedger(tx, txID, "", "adjustment", amount, 0, "adjust", userID, memo); err != nil {
			return err
		}
		if err := insertLedger(tx, txID, w.ID, "user_wallet", 0, amount, "adjust", userID, memo); err != nil {
			return err
		}
	} else {
		if err := insertLedger(tx, txID, w.ID, "user_wallet", amount, 0, "adjust", userID, memo); err != nil {
			return err
		}
		if err := insertLedger(tx, txID, "", "adjustment", 0, amount, "adjust", userID, memo); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// CreditCoupon credits bonus balance from a coupon without creating a payment.
func (s *Store) CreditCoupon(userID string, amount int64, couponID string) error {
	if amount <= 0 {
		return errors.New("amount must be positive")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	w, err := s.walletInTx(tx, userID, "RUB")
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE wallets SET balance_minor = balance_minor + ?, updated_at = ? WHERE id = ?`,
		amount, Now(), w.ID); err != nil {
		return err
	}
	txID := newID("tx")
	if err := insertLedger(tx, txID, "", "coupon_expense", amount, 0, "coupon", couponID, "coupon balance"); err != nil {
		return err
	}
	if err := insertLedger(tx, txID, w.ID, "user_wallet", 0, amount, "coupon", couponID, "coupon balance"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) walletInTx(tx *sql.Tx, userID, currency string) (model.Wallet, error) {
	var w model.Wallet
	err := tx.QueryRow(`SELECT id, user_id, balance_minor, currency, updated_at FROM wallets WHERE user_id = ?`, userID).
		Scan(&w.ID, &w.UserID, &w.BalanceMinor, &w.Currency, &w.UpdatedAt)
	if err == nil {
		return w, nil
	}
	if !IsNotFound(err) {
		return w, err
	}
	if currency == "" {
		currency = "RUB"
	}
	w = model.Wallet{ID: newID("wa"), UserID: userID, Currency: currency, UpdatedAt: Now()}
	_, err = tx.Exec(`INSERT INTO wallets(id, user_id, balance_minor, currency, updated_at) VALUES(?,?,?,?,?)`,
		w.ID, w.UserID, 0, w.Currency, w.UpdatedAt)
	return w, err
}

func insertLedger(tx *sql.Tx, txID, walletID, account string, debit, credit int64, refType, refID, memo string) error {
	_, err := tx.Exec(`INSERT INTO ledger_entries(id, tx_id, wallet_id, account, debit_minor, credit_minor,
		ref_type, ref_id, memo, created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		security.RandomHex(12), txID, walletID, account, debit, credit, refType, refID, memo, Now())
	return err
}

// CreateOrder creates a pending order.
func (s *Store) CreateOrder(o model.Order) (string, error) {
	if o.ID == "" {
		o.ID = newID("or")
	}
	if o.CreatedAt == 0 {
		o.CreatedAt = Now()
	}
	if o.Status == "" {
		o.Status = "pending"
	}
	_, err := s.db.Exec(`INSERT INTO orders(id, user_id, plan_id, amount_minor, currency, status, created_at, paid_at)
		VALUES(?,?,?,?,?,?,?,?)`, o.ID, o.UserID, o.PlanID, o.AmountMinor, o.Currency, o.Status, o.CreatedAt, o.PaidAt)
	return o.ID, err
}

// GetOrder returns one order.
func (s *Store) GetOrder(id string) (model.Order, error) {
	var o model.Order
	err := s.db.QueryRow(`SELECT id, user_id, plan_id, amount_minor, currency, status, created_at, paid_at
		FROM orders WHERE id = ?`, id).
		Scan(&o.ID, &o.UserID, &o.PlanID, &o.AmountMinor, &o.Currency, &o.Status, &o.CreatedAt, &o.PaidAt)
	return o, err
}

// SetOrderStatus updates an order status.
func (s *Store) SetOrderStatus(id, status string) error {
	paidAt := int64(0)
	if status == "paid" {
		paidAt = Now()
	}
	_, err := s.db.Exec(`UPDATE orders SET status = ?, paid_at = ? WHERE id = ?`, status, paidAt, id)
	return err
}

// ListOrders returns recent orders.
func (s *Store) ListOrders(limit int) ([]model.Order, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id, user_id, plan_id, amount_minor, currency, status, created_at, paid_at
		FROM orders ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Order
	for rows.Next() {
		var o model.Order
		if err := rows.Scan(&o.ID, &o.UserID, &o.PlanID, &o.AmountMinor, &o.Currency,
			&o.Status, &o.CreatedAt, &o.PaidAt); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// ---- entitlements ----

// CreateEntitlement inserts an access right.
func (s *Store) CreateEntitlement(e model.Entitlement) (string, error) {
	if e.ID == "" {
		e.ID = newID("en")
	}
	if e.PlanDuration == 0 && e.PlanTraffic == 0 {
		if p, err := s.GetPlan(e.PlanID); err == nil {
			e.PlanDuration = p.DurationSec
			e.PlanTraffic = p.TrafficBytes
		}
	}
	if e.LastActiveAt == 0 {
		e.LastActiveAt = Now()
	}
	_, err := s.db.Exec(`INSERT INTO entitlements(id, user_id, plan_id, starts_at, ends_at, traffic_left,
		traffic_quota, speed_down_kbps, speed_up_kbps, throttled, plan_duration_sec, plan_traffic_bytes,
		manual_traffic, manual_speed_down, manual_speed_up, coupon_speed, last_ad_at, last_active_at, source, active, ended_at, revoked_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.UserID, e.PlanID, e.StartsAt, e.EndsAt, e.TrafficLeft, e.TrafficQuota,
		e.SpeedDownKbps, e.SpeedUpKbps, boolInt(e.Throttled), e.PlanDuration, e.PlanTraffic,
		e.ManualTraffic, e.ManualSpeedDn, e.ManualSpeedUp, boolInt(e.CouponSpeed), e.LastAdAt, e.LastActiveAt, e.Source, boolInt(e.Active),
		e.EndedAt, e.RevokedAt)
	return e.ID, err
}

// GetActiveEntitlement returns the newest active entitlement for a user.
func (s *Store) GetActiveEntitlement(userID string) (model.Entitlement, error) {
	var e model.Entitlement
	var active, throttled, couponSpeed int
	err := s.db.QueryRow(`SELECT id, user_id, plan_id, starts_at, ends_at, traffic_left, traffic_quota,
		speed_down_kbps, speed_up_kbps, throttled, plan_duration_sec, plan_traffic_bytes,
		manual_traffic, manual_speed_down, manual_speed_up, coupon_speed,
		last_ad_at, last_active_at, source, active, ended_at, revoked_at FROM entitlements
		WHERE user_id = ? AND active = 1 AND (ends_at = 0 OR ends_at > ?)
		ORDER BY starts_at DESC, rowid DESC LIMIT 1`, userID, Now()).
		Scan(&e.ID, &e.UserID, &e.PlanID, &e.StartsAt, &e.EndsAt, &e.TrafficLeft, &e.TrafficQuota,
			&e.SpeedDownKbps, &e.SpeedUpKbps, &throttled, &e.PlanDuration, &e.PlanTraffic,
			&e.ManualTraffic, &e.ManualSpeedDn, &e.ManualSpeedUp, &couponSpeed, &e.LastAdAt, &e.LastActiveAt, &e.Source, &active,
			&e.EndedAt, &e.RevokedAt)
	e.Active = intBool(active)
	e.Throttled = intBool(throttled)
	e.CouponSpeed = intBool(couponSpeed)
	return e, err
}

// GetLatestEntitlement returns the newest active entitlement even if its
// EndsAt has passed. It is used by the session enforcer to detect expiry.
func (s *Store) GetLatestEntitlement(userID string) (model.Entitlement, error) {
	var e model.Entitlement
	var active, throttled, couponSpeed int
	err := s.db.QueryRow(`SELECT id, user_id, plan_id, starts_at, ends_at, traffic_left, traffic_quota,
		speed_down_kbps, speed_up_kbps, throttled, plan_duration_sec, plan_traffic_bytes,
		manual_traffic, manual_speed_down, manual_speed_up, coupon_speed,
		last_ad_at, last_active_at, source, active, ended_at, revoked_at FROM entitlements
		WHERE user_id = ? AND active = 1 ORDER BY starts_at DESC, rowid DESC LIMIT 1`, userID).
		Scan(&e.ID, &e.UserID, &e.PlanID, &e.StartsAt, &e.EndsAt, &e.TrafficLeft, &e.TrafficQuota,
			&e.SpeedDownKbps, &e.SpeedUpKbps, &throttled, &e.PlanDuration, &e.PlanTraffic,
			&e.ManualTraffic, &e.ManualSpeedDn, &e.ManualSpeedUp, &couponSpeed, &e.LastAdAt, &e.LastActiveAt, &e.Source, &active,
			&e.EndedAt, &e.RevokedAt)
	e.Active = intBool(active)
	e.Throttled = intBool(throttled)
	e.CouponSpeed = intBool(couponSpeed)
	return e, err
}

// HasEntitlementHistory reports whether the user has ever had an entitlement.
func (s *Store) HasEntitlementHistory(userID string) bool {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM entitlements WHERE user_id = ?`, userID).Scan(&n)
	return n > 0
}

// GetLastEntitlement returns the newest entitlement regardless of active flag.
func (s *Store) GetLastEntitlement(userID string) (model.Entitlement, error) {
	var e model.Entitlement
	var active, throttled, couponSpeed int
	err := s.db.QueryRow(`SELECT id, user_id, plan_id, starts_at, ends_at, traffic_left, traffic_quota,
		speed_down_kbps, speed_up_kbps, throttled, plan_duration_sec, plan_traffic_bytes,
		manual_traffic, manual_speed_down, manual_speed_up, coupon_speed,
		last_ad_at, last_active_at, source, active, ended_at, revoked_at FROM entitlements
		WHERE user_id = ? ORDER BY starts_at DESC, rowid DESC LIMIT 1`, userID).
		Scan(&e.ID, &e.UserID, &e.PlanID, &e.StartsAt, &e.EndsAt, &e.TrafficLeft, &e.TrafficQuota,
			&e.SpeedDownKbps, &e.SpeedUpKbps, &throttled, &e.PlanDuration, &e.PlanTraffic,
			&e.ManualTraffic, &e.ManualSpeedDn, &e.ManualSpeedUp, &couponSpeed, &e.LastAdAt, &e.LastActiveAt, &e.Source, &active,
			&e.EndedAt, &e.RevokedAt)
	e.Active = intBool(active)
	e.Throttled = intBool(throttled)
	e.CouponSpeed = intBool(couponSpeed)
	return e, err
}

// DeactivateEntitlement marks an entitlement inactive and records when access
// actually stopped so scheduled plan reuse can count its cooldown from it.
func (s *Store) DeactivateEntitlement(id string) error {
	now := Now()
	_, err := s.db.Exec(`UPDATE entitlements SET active = 0,
		ended_at = CASE WHEN ended_at > 0 THEN ended_at
			WHEN ends_at > 0 AND ends_at <= ? THEN ends_at ELSE ? END
		WHERE id = ?`, now, now, id)
	return err
}

// DeactivateUserEntitlements deactivates all active entitlements of a user.
func (s *Store) DeactivateUserEntitlements(userID string) error {
	now := Now()
	_, err := s.db.Exec(`UPDATE entitlements SET active = 0,
		ended_at = CASE WHEN ended_at > 0 THEN ended_at
			WHEN ends_at > 0 AND ends_at <= ? THEN ends_at ELSE ? END
		WHERE user_id = ? AND active = 1`, now, now, userID)
	return err
}

// ResetEntitlement resets the quota and duration of an entitlement using a plan.
func (s *Store) ResetEntitlement(id string, plan model.Plan) error {
	now := Now()
	_, err := s.db.Exec(`UPDATE entitlements SET starts_at = ?, ends_at = ?, traffic_left = ?,
		traffic_quota = ?, speed_down_kbps = ?, speed_up_kbps = ?, throttled = 0,
		manual_traffic = 0, manual_speed_down = 0, manual_speed_up = 0, revoked_at = 0,
		active = 1, last_reset_at = ?, last_active_at = ?, ended_at = 0 WHERE id = ?`,
		now, now+plan.DurationSec, plan.TrafficBytes, plan.TrafficBytes,
		plan.SpeedDownKbps, plan.SpeedUpKbps, now, now, id)
	return err
}

// ConsumeEntitlementTraffic decrements the traffic balance. A zero quota means
// unlimited traffic. It reports true when this call exhausted the quota.
func (s *Store) ConsumeEntitlementTraffic(id string, bytes int64) (bool, error) {
	if bytes <= 0 {
		return false, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var quota, left int64
	if err := tx.QueryRow(`SELECT traffic_quota, traffic_left FROM entitlements WHERE id = ?`, id).
		Scan(&quota, &left); err != nil {
		return false, err
	}
	if quota == 0 {
		return false, nil
	}
	if left <= 0 {
		// Already exhausted earlier; do not report it again so the
		// enforcer does not disconnect a reconnected throttled session.
		return false, nil
	}
	left -= bytes
	exhausted := left <= 0
	if left < 0 {
		left = 0
	}
	if _, err := tx.Exec(`UPDATE entitlements SET traffic_left = ? WHERE id = ?`, left, id); err != nil {
		return false, err
	}
	return exhausted, tx.Commit()
}

// AddEntitlementTraffic adds bonus traffic (coupon) and returns the entitlement
// to the normal (pre-limit) state.
func (s *Store) AddEntitlementTraffic(id string, bytes int64) error {
	_, err := s.db.Exec(`UPDATE entitlements SET
		traffic_quota = CASE WHEN traffic_quota = 0 THEN ? ELSE traffic_quota + ? END,
		traffic_left = CASE WHEN traffic_quota = 0 THEN ? ELSE traffic_left + ? END,
		throttled = 0, active = 1, ended_at = 0 WHERE id = ?`,
		bytes, bytes, bytes, bytes, id)
	return err
}

// AddEntitlementTrafficManual adds admin-granted traffic and records it as a
// manual override. It also leaves the post-limit phase.
func (s *Store) AddEntitlementTrafficManual(id string, bytes int64) error {
	_, err := s.db.Exec(`UPDATE entitlements SET
		traffic_quota = CASE WHEN traffic_quota = 0 THEN ? ELSE traffic_quota + ? END,
		traffic_left = CASE WHEN traffic_quota = 0 THEN ? ELSE traffic_left + ? END,
		manual_traffic = manual_traffic + ?,
		throttled = 0, active = 1, ended_at = 0 WHERE id = ?`,
		bytes, bytes, bytes, bytes, bytes, id)
	return err
}

// SetEntitlementManualSpeed applies an administrator speed override and keeps
// it even when traffic is added later.
func (s *Store) SetEntitlementManualSpeed(id string, down, up int) error {
	_, err := s.db.Exec(`UPDATE entitlements SET speed_down_kbps = ?, speed_up_kbps = ?,
		manual_speed_down = ?, manual_speed_up = ?, coupon_speed = 0, active = 1, ended_at = 0 WHERE id = ?`,
		down, up, down, up, id)
	return err
}

// SetEntitlementCouponSpeed applies a coupon speed override. It uses the same
// persistent override fields as an administrator speed change, but keeps a flag
// so the UI can show that the speed came from a coupon.
func (s *Store) SetEntitlementCouponSpeed(id string, down, up int) error {
	_, err := s.db.Exec(`UPDATE entitlements SET speed_down_kbps = ?, speed_up_kbps = ?,
		manual_speed_down = ?, manual_speed_up = ?, coupon_speed = 1, active = 1, ended_at = 0 WHERE id = ?`,
		down, up, down, up, id)
	return err
}

// SetEntitlementEndsAt changes the expiry time of an entitlement.
func (s *Store) SetEntitlementEndsAt(id string, endsAt int64) error {
	_, err := s.db.Exec(`UPDATE entitlements SET ends_at = ?, active = 1, ended_at = 0 WHERE id = ?`, endsAt, id)
	return err
}

// SetEntitlementAdAt records the last forced-ad view for an entitlement.
func (s *Store) SetEntitlementAdAt(id string, ts int64) error {
	_, err := s.db.Exec(`UPDATE entitlements SET last_ad_at = ? WHERE id = ?`, ts, id)
	return err
}

// SetEntitlementActiveAt records the last moment the guest was known to be
// online. It is the baseline for plans that count only active time.
func (s *Store) SetEntitlementActiveAt(id string, ts int64) error {
	_, err := s.db.Exec(`UPDATE entitlements SET last_active_at = ? WHERE id = ?`, ts, id)
	return err
}

// ActivateOfflineTime freezes the plan timer while the guest is offline. For
// plans with CountActiveTime the gap since the last known online moment is
// added to starts_at and ends_at, so the remaining time does not shrink while
// the guest is away. The entitlement is reactivated when it still has time.
func (s *Store) ActivateOfflineTime(userID string, now int64) error {
	ent, err := s.GetLastEntitlement(userID)
	if err != nil {
		return err
	}
	if ent.RevokedAt > 0 || ent.EndsAt == 0 {
		return nil
	}
	// The entitlement was already ended by the service (time expired or
	// traffic exhausted). Do not revive it by shifting the timer.
	if ent.EndedAt > 0 && ent.EndedAt <= now {
		return nil
	}
	plan, err := s.GetPlan(ent.PlanID)
	if err != nil || !plan.CountActiveTime {
		return nil
	}
	// While a RADIUS session is active the timer runs normally.
	if sessions, serr := s.SessionsForUser(userID); serr == nil && len(sessions) > 0 {
		return s.SetEntitlementActiveAt(ent.ID, now)
	}
	last := ent.LastActiveAt
	if last == 0 {
		return s.SetEntitlementActiveAt(ent.ID, now)
	}
	remaining := ent.EndsAt - last
	if remaining <= 0 {
		// The plan was already exhausted when the guest went offline. Do not
		// shift the timer, otherwise every portal visit would grant a few
		// extra seconds and the guest would be accepted by RADIUS and then
		// disconnected again.
		if ent.Active {
			_, _ = s.db.Exec(`UPDATE entitlements SET active = 0, ended_at = ? WHERE id = ?`, ent.EndsAt, ent.ID)
		}
		return nil
	}
	gap := now - last
	if gap <= 0 {
		_, _ = s.db.Exec(`UPDATE entitlements SET active = 1, ended_at = 0 WHERE id = ?`, ent.ID)
		return nil
	}
	startsAt := ent.StartsAt + gap
	endsAt := now + remaining
	_, err = s.db.Exec(`UPDATE entitlements SET starts_at = ?, ends_at = ?,
		last_active_at = ?, active = 1, ended_at = 0 WHERE id = ?`,
		startsAt, endsAt, now, ent.ID)
	return err
}

// LastAdAt returns the most recent forced-ad view for a user across all of
// their entitlements.
func (s *Store) LastAdAt(userID string) int64 {
	var ts int64
	_ = s.db.QueryRow(`SELECT COALESCE(MAX(last_ad_at), 0) FROM entitlements WHERE user_id = ?`, userID).Scan(&ts)
	return ts
}

// AdDue reports whether a forced ad must be shown before granting access. The
// interval is a minimum gap between ad views; it never disconnects a session.
func (s *Store) AdDue(userID string, plan model.Plan, grant model.Grant, adExempt bool) bool {
	if !plan.AdRequired && plan.AdIntervalMinutes <= 0 {
		return false
	}
	if adExempt {
		return false
	}
	if plan.AdIntervalMinutes <= 0 {
		return !grant.AdConfirmed
	}
	last := s.LastAdAt(userID)
	return last == 0 || Now() >= last+int64(plan.AdIntervalMinutes)*60
}

// ExtendEntitlement adds seconds to an entitlement.
func (s *Store) ExtendEntitlement(id string, seconds int64) error {
	now := Now()
	_, err := s.db.Exec(`UPDATE entitlements SET ends_at = CASE
		WHEN ends_at = 0 OR ends_at < ? THEN ? + ? ELSE ends_at + ? END,
		active = 1, ended_at = 0 WHERE id = ?`,
		now, now, seconds, seconds, id)
	return err
}

// SetEntitlementSpeed changes speed limits.
func (s *Store) SetEntitlementSpeed(id string, down, up int) error {
	_, err := s.db.Exec(`UPDATE entitlements SET speed_down_kbps = ?, speed_up_kbps = ?,
		active = 1, ended_at = 0 WHERE id = ?`, down, up, id)
	return err
}

// SetEntitlementThrottled applies post-limit speeds and marks the entitlement
// as throttled so a reconnect keeps the reduced rate.
func (s *Store) SetEntitlementThrottled(id string, down, up int) error {
	_, err := s.db.Exec(`UPDATE entitlements SET speed_down_kbps = ?, speed_up_kbps = ?,
		throttled = 1, active = 1, ended_at = 0 WHERE id = ?`, down, up, id)
	return err
}

// StartThrottlePhase switches an entitlement to the post-limit phase. The
// post-limit speed is applied and, when the plan defines it, a fresh traffic
// allowance for that phase starts. A zero post-limit allowance means unlimited
// traffic at the reduced speed.
func (s *Store) StartThrottlePhase(id string, plan model.Plan) error {
	down, up := plan.ThrottleDownKbps, plan.ThrottleUpKbps
	if down <= 0 {
		down = plan.SpeedDownKbps
	}
	if up <= 0 {
		up = plan.SpeedUpKbps
	}
	_, err := s.db.Exec(`UPDATE entitlements SET speed_down_kbps = ?, speed_up_kbps = ?,
		throttled = 1, traffic_quota = ?, traffic_left = ?, active = 1, ended_at = 0 WHERE id = ?`,
		down, up, plan.ThrottleBytes, plan.ThrottleBytes, id)
	return err
}

// RestoreEntitlementSpeed returns an entitlement to the plan's normal speed.
func (s *Store) RestoreEntitlementSpeed(id string, plan model.Plan) error {
	_, err := s.db.Exec(`UPDATE entitlements SET speed_down_kbps = ?, speed_up_kbps = ?,
		throttled = 0, active = 1 WHERE id = ?`,
		plan.SpeedDownKbps, plan.SpeedUpKbps, id)
	return err
}

// ClearEntitlementThrottle removes the throttled flag without touching speeds.
func (s *Store) ClearEntitlementThrottle(id string) error {
	_, err := s.db.Exec(`UPDATE entitlements SET throttled = 0 WHERE id = ?`, id)
	return err
}

// SyncPlanLimits propagates edited plan limits to active entitlements. A
// changed traffic allowance starts a fresh balance so that editing a plan does
// not leave subscribers in a permanent exhausted state.
func (s *Store) SyncPlanLimits(p model.Plan) error {
	// Quotas are not reset here: existing subscribers keep already consumed
	// traffic and time. The remaining allowance is recalculated on the next
	// manual session disconnect or plan change.
	if _, err := s.db.Exec(`UPDATE entitlements SET speed_down_kbps = ?, speed_up_kbps = ?
		WHERE plan_id = ? AND active = 1 AND throttled = 0
		  AND manual_speed_down = 0 AND manual_speed_up = 0`,
		p.SpeedDownKbps, p.SpeedUpKbps, p.ID); err != nil {
		return err
	}
	down, up := p.ThrottleDownKbps, p.ThrottleUpKbps
	if down <= 0 {
		down = p.SpeedDownKbps
	}
	if up <= 0 {
		up = p.SpeedUpKbps
	}
	_, err := s.db.Exec(`UPDATE entitlements SET speed_down_kbps = ?, speed_up_kbps = ?
		WHERE plan_id = ? AND active = 1 AND throttled = 1
		  AND manual_speed_down = 0 AND manual_speed_up = 0`,
		down, up, p.ID)
	return err
}

// ApplyPlanLimits recalculates an active entitlement against the current plan
// limits. Already used time and traffic are deducted; manual speed overrides
// are preserved. It is a no-op when the plan limits were not edited.
func (s *Store) ApplyPlanLimits(id string, plan model.Plan, now int64) error {
	var starts, quota, left, snapDur, snapTraffic int64
	var throttled, manualDn, manualUp int
	err := s.db.QueryRow(`SELECT starts_at, traffic_quota, traffic_left, throttled,
		plan_duration_sec, plan_traffic_bytes, manual_speed_down, manual_speed_up
		FROM entitlements WHERE id = ?`, id).
		Scan(&starts, &quota, &left, &throttled, &snapDur, &snapTraffic, &manualDn, &manualUp)
	if err != nil {
		return err
	}
	if throttled != 0 {
		return nil
	}
	if snapDur == plan.DurationSec && snapTraffic == plan.TrafficBytes {
		return nil
	}
	usedTime := now - starts
	if usedTime < 0 {
		usedTime = 0
	}
	usedTraffic := int64(0)
	if quota > 0 {
		usedTraffic = quota - left
		if usedTraffic < 0 {
			usedTraffic = 0
		}
	}
	newEnd := int64(0)
	if plan.DurationSec > 0 {
		remaining := plan.DurationSec - usedTime
		if remaining < 0 {
			remaining = 0
		}
		newEnd = now + remaining
	}
	newLeft := int64(0)
	if plan.TrafficBytes > 0 {
		newLeft = plan.TrafficBytes - usedTraffic
		if newLeft < 0 {
			newLeft = 0
		}
	}
	down, up := plan.SpeedDownKbps, plan.SpeedUpKbps
	if manualDn > 0 {
		down = manualDn
	}
	if manualUp > 0 {
		up = manualUp
	}
	_, err = s.db.Exec(`UPDATE entitlements SET ends_at = ?, traffic_quota = ?, traffic_left = ?,
		speed_down_kbps = ?, speed_up_kbps = ?, throttled = 0,
		plan_duration_sec = ?, plan_traffic_bytes = ?, active = 1, last_active_at = ?, ended_at = 0 WHERE id = ?`,
		newEnd, plan.TrafficBytes, newLeft, down, up, plan.DurationSec, plan.TrafficBytes, now, id)
	return err
}

// ResetAdSchedule forces the next authorization on a plan to show an ad.
func (s *Store) ResetAdSchedule(planID string) error {
	_, err := s.db.Exec(`UPDATE entitlements SET last_ad_at = 0 WHERE plan_id = ?`, planID)
	return err
}

// ---- usage ----

// AddUsage upserts daily usage.
func (s *Store) AddUsage(userID, date string, seconds, bytesIn, bytesOut int64) error {
	if userID == "" {
		return nil
	}
	_, err := s.db.Exec(`INSERT INTO usage_daily(user_id, date, seconds, bytes_in, bytes_out)
		VALUES(?,?,?,?,?)
		ON CONFLICT(user_id, date) DO UPDATE SET
			seconds = seconds + excluded.seconds,
			bytes_in = bytes_in + excluded.bytes_in,
			bytes_out = bytes_out + excluded.bytes_out`,
		userID, date, seconds, bytesIn, bytesOut)
	return err
}

// GetUsage returns usage for a user/date.
func (s *Store) GetUsage(userID, date string) (model.UsageDaily, error) {
	var u model.UsageDaily
	err := s.db.QueryRow(`SELECT user_id, date, seconds, bytes_in, bytes_out, bonus_bytes, bonus_seconds
		FROM usage_daily WHERE user_id = ? AND date = ?`, userID, date).
		Scan(&u.UserID, &u.Date, &u.Seconds, &u.BytesIn, &u.BytesOut, &u.BonusBytes, &u.BonusSeconds)
	return u, err
}

// AddBonusBytes records coupon traffic for reporting.
func (s *Store) AddBonusBytes(userID, date string, bytes int64) error {
	_, err := s.db.Exec(`INSERT INTO usage_daily(user_id, date, bonus_bytes) VALUES(?,?,?)
		ON CONFLICT(user_id, date) DO UPDATE SET bonus_bytes = bonus_bytes + excluded.bonus_bytes`,
		userID, date, bytes)
	return err
}

// Revenue returns aggregate figures for the reports page.
func (s *Store) Revenue(loc *time.Location) (model.RevenueReport, error) {
	var r model.RevenueReport
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM coupons WHERE used_count > 0`).Scan(&r.CouponsUsed); err != nil {
		return r, err
	}
	start := startOfDay(loc)
	if err := s.db.QueryRow(`SELECT COALESCE(SUM(cost_minor),0) FROM sms_messages WHERE created_at >= ?`, start).
		Scan(&r.SMSCostMinor); err != nil {
		return r, err
	}
	return r, nil
}

// LedgerBalance computes the wallet balance from ledger entries for verification.
func (s *Store) LedgerBalance(walletID string) int64 {
	var credits, debits int64
	_ = s.db.QueryRow(`SELECT COALESCE(SUM(credit_minor),0), COALESCE(SUM(debit_minor),0)
		FROM ledger_entries WHERE wallet_id = ?`, walletID).Scan(&credits, &debits)
	return credits - debits
}

var _ = fmt.Sprintf

package store

import (
	"database/sql"
	"time"

	"hotspot/internal/model"
	"hotspot/internal/security"
)

// InsertPlan inserts a plan. Used by seeding and the admin UI.
func (s *Store) InsertPlan(p model.Plan) error {
	if p.ID == "" {
		p.ID = security.RandomHex(12)
	}
	if p.CreatedAt == 0 {
		p.CreatedAt = Now()
	}
	if p.Currency == "" {
		p.Currency = "RUB"
	}
	_, err := s.db.Exec(`INSERT INTO plans
		(id, code, name, type, price_minor, currency, duration_sec, traffic_bytes,
		 throttle_bytes, throttle_down_kbps, throttle_up_kbps,
		 speed_down_kbps, speed_up_kbps, ad_interval_minutes, ad_required, deny_reauth,
		 reuse_interval_minutes, count_active_time, daily_reset, reset_minute, redirect_url, idle_timeout_min, active, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Code, p.Name, p.Type, p.PriceMinor, p.Currency, p.DurationSec,
		p.TrafficBytes, p.ThrottleBytes,
		p.ThrottleDownKbps, p.ThrottleUpKbps,
		p.SpeedDownKbps, p.SpeedUpKbps, p.AdIntervalMinutes, boolInt(p.AdRequired), boolInt(p.DenyReauth),
		p.ReuseIntervalMin, boolInt(p.CountActiveTime), boolInt(p.DailyReset), p.ResetMinute, p.RedirectURL, p.IdleTimeoutMin, boolInt(p.Active), p.CreatedAt)
	return err
}

// UpdatePlan updates an existing plan.
func (s *Store) UpdatePlan(p model.Plan) error {
	_, err := s.db.Exec(`UPDATE plans SET code=?, name=?, type=?, price_minor=?, currency=?,
		duration_sec=?, traffic_bytes=?, throttle_bytes=?,
		throttle_down_kbps=?, throttle_up_kbps=?,
		speed_down_kbps=?, speed_up_kbps=?, ad_interval_minutes=?, ad_required=?, deny_reauth=?,
		reuse_interval_minutes=?, count_active_time=?, daily_reset=?, reset_minute=?, redirect_url=?, idle_timeout_min=?, active=? WHERE id=?`,
		p.Code, p.Name, p.Type, p.PriceMinor, p.Currency, p.DurationSec,
		p.TrafficBytes, p.ThrottleBytes,
		p.ThrottleDownKbps, p.ThrottleUpKbps,
		p.SpeedDownKbps, p.SpeedUpKbps, p.AdIntervalMinutes, boolInt(p.AdRequired), boolInt(p.DenyReauth),
		p.ReuseIntervalMin, boolInt(p.CountActiveTime), boolInt(p.DailyReset), p.ResetMinute, p.RedirectURL, p.IdleTimeoutMin, boolInt(p.Active), p.ID)
	return err
}

// DeletePlan disables a plan instead of removing history.
func (s *Store) DeletePlan(id string) error {
	_, err := s.db.Exec(`UPDATE plans SET active = 0 WHERE id = ?`, id)
	return err
}

// ListPlans returns plans ordered by price.
func (s *Store) ListPlans(activeOnly bool) ([]model.Plan, error) {
	q := `SELECT id, code, name, type, price_minor, currency, duration_sec, traffic_bytes,
		throttle_bytes, throttle_down_kbps, throttle_up_kbps, speed_down_kbps, speed_up_kbps, ad_interval_minutes, ad_required, deny_reauth, reuse_interval_minutes, count_active_time, daily_reset, reset_minute, redirect_url, idle_timeout_min, active, created_at FROM plans`
	if activeOnly {
		q += ` WHERE active = 1`
	}
	q += ` ORDER BY price_minor, duration_sec`
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Plan
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetPlan returns a plan by id.
func (s *Store) GetPlan(id string) (model.Plan, error) {
	row := s.db.QueryRow(`SELECT id, code, name, type, price_minor, currency, duration_sec,
		traffic_bytes, throttle_bytes, throttle_down_kbps, throttle_up_kbps, speed_down_kbps, speed_up_kbps, ad_interval_minutes, ad_required, deny_reauth, reuse_interval_minutes, count_active_time, daily_reset, reset_minute, redirect_url, idle_timeout_min, active, created_at
		FROM plans WHERE id = ?`, id)
	return scanPlan(row)
}

// GetPlanByCode returns a plan by code.
func (s *Store) GetPlanByCode(code string) (model.Plan, error) {
	row := s.db.QueryRow(`SELECT id, code, name, type, price_minor, currency, duration_sec,
		traffic_bytes, throttle_bytes, throttle_down_kbps, throttle_up_kbps, speed_down_kbps, speed_up_kbps, ad_interval_minutes, ad_required, deny_reauth, reuse_interval_minutes, count_active_time, daily_reset, reset_minute, redirect_url, idle_timeout_min, active, created_at
		FROM plans WHERE code = ?`, code)
	return scanPlan(row)
}

// FreePlan returns the cheapest active free plan.
func (s *Store) FreePlan() (model.Plan, error) {
	row := s.db.QueryRow(`SELECT id, code, name, type, price_minor, currency, duration_sec,
		traffic_bytes, throttle_bytes, throttle_down_kbps, throttle_up_kbps, speed_down_kbps, speed_up_kbps, ad_interval_minutes, ad_required, deny_reauth, reuse_interval_minutes, count_active_time, daily_reset, reset_minute, redirect_url, idle_timeout_min, active, created_at
		FROM plans WHERE active = 1 AND type = ? ORDER BY price_minor, duration_sec LIMIT 1`, model.PlanFree)
	return scanPlan(row)
}

type scanner interface {
	Scan(dest ...any) error
}

func scanPlan(row scanner) (model.Plan, error) {
	var p model.Plan
	var ad, active, denyReauth, dailyReset, countActive int
	err := row.Scan(&p.ID, &p.Code, &p.Name, &p.Type, &p.PriceMinor, &p.Currency,
		&p.DurationSec, &p.TrafficBytes, &p.ThrottleBytes,
		&p.ThrottleDownKbps, &p.ThrottleUpKbps,
		&p.SpeedDownKbps, &p.SpeedUpKbps, &p.AdIntervalMinutes, &ad, &denyReauth,
		&p.ReuseIntervalMin, &countActive, &dailyReset, &p.ResetMinute, &p.RedirectURL, &p.IdleTimeoutMin, &active, &p.CreatedAt)
	if err != nil {
		return p, err
	}
	p.AdRequired = intBool(ad)
	p.Active = intBool(active)
	p.DenyReauth = intBool(denyReauth)
	p.DailyReset = intBool(dailyReset)
	p.CountActiveTime = intBool(countActive)
	return p, nil
}

// RemainingSeconds returns the plan duration or the entitlement remainder.
func RemainingSeconds(endsAt int64, fallback int64) int64 {
	now := time.Now().Unix()
	if endsAt > now {
		return endsAt - now
	}
	if endsAt > 0 {
		return 0
	}
	return fallback
}

var _ = sql.ErrNoRows

// ResetDailyTraffic restores the plan traffic allowance once per day for
// entitlements whose plan enables the daily reset. Manual speed overrides are
// preserved; the account stays in the normal (pre-limit) phase.
func (s *Store) ResetDailyTraffic(now int64, loc *time.Location) (int, error) {
	if loc == nil {
		loc = time.UTC
	}
	rows, err := s.db.Query(`SELECT e.id, p.traffic_bytes, p.reset_minute, e.last_reset_at,
		p.speed_down_kbps, p.speed_up_kbps, e.manual_speed_down, e.manual_speed_up
		FROM entitlements e JOIN plans p ON p.id = e.plan_id
		WHERE e.active = 1 AND p.daily_reset = 1 AND (e.ends_at = 0 OR e.ends_at > ?)`, now)
	if err != nil {
		return 0, err
	}
	type item struct {
		id           string
		trafficBytes int64
		resetMinute  int
		lastReset    int64
		down         int
		up           int
		manualDown   int
		manualUp     int
	}
	var items []item
	for rows.Next() {
		var i item
		if err := rows.Scan(&i.id, &i.trafficBytes, &i.resetMinute, &i.lastReset,
			&i.down, &i.up, &i.manualDown, &i.manualUp); err != nil {
			rows.Close()
			return 0, err
		}
		items = append(items, i)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	local := time.Unix(now, 0).In(loc)
	midnight := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, loc)
	changed := 0
	for _, i := range items {
		minute := i.resetMinute
		if minute < 0 || minute > 1439 {
			minute = 0
		}
		boundary := midnight.Add(time.Duration(minute) * time.Minute)
		if local.Before(boundary) {
			boundary = boundary.Add(-24 * time.Hour)
		}
		if i.lastReset >= boundary.Unix() {
			continue
		}
		down, up := i.down, i.up
		if i.manualDown > 0 {
			down = i.manualDown
		}
		if i.manualUp > 0 {
			up = i.manualUp
		}
		if _, err := s.db.Exec(`UPDATE entitlements SET traffic_quota = ?, traffic_left = ?,
			last_reset_at = ?, speed_down_kbps = ?, speed_up_kbps = ?, throttled = 0,
			manual_traffic = 0 WHERE id = ?`,
			i.trafficBytes, i.trafficBytes, now, down, up, i.id); err != nil {
			return changed, err
		}
		changed++
	}
	return changed, nil
}

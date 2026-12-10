package store

import (
	"database/sql"
	"strconv"
	"strings"

	"hotspot/internal/model"
)

// LogRetentionDays returns the configured retention for session and auth logs.
func (s *Store) LogRetentionDays() int {
	v := strings.TrimSpace(s.GetSetting(model.SettingLogRetentionDays))
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 365
	}
	if n > 3650 {
		n = 3650
	}
	return n
}

// ClickHouseLogRetentionDays controls the TTL of exported auth and session
// logs. The value lives in SQLite so it can be changed from the admin UI.
func (s *Store) ClickHouseLogRetentionDays() int {
	v := strings.TrimSpace(s.GetSetting(model.SettingClickHouseLogRetention))
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 365
	}
	if n > 3650 {
		n = 3650
	}
	return n
}

// IdleTrafficThresholdBytes is the minimum counter growth that counts as
// traffic for the idle timeout. Tiny background packets below this threshold
// do not keep a session alive.
func (s *Store) IdleTrafficThresholdBytes() int64 {
	v := strings.TrimSpace(s.GetSetting(model.SettingIdleTrafficThresholdKB))
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 4096
	}
	if n > 10240 {
		n = 10240
	}
	return int64(n) * 1024
}

// CleanupRadiusSessions removes ended sessions older than the cutoff.
func (s *Store) CleanupRadiusSessions(cutoff int64) {
	_, _ = s.db.Exec(`DELETE FROM radius_sessions WHERE started_at < ? AND active = 0`, cutoff)
}

// ResetOptions selects which data groups to delete.
type ResetOptions struct {
	Users         bool
	Plans         bool
	Coupons       bool
	Sessions      bool
	Finance       bool
	Audit         bool
	Ads           bool
	NAS           bool
	SIP           bool
	SMS           bool
	RecreatePlans bool
}

// ResetData deletes the selected data groups. Settings, administrators,
// RADIUS secret and the database schema are always preserved.
func (s *Store) ResetData(opts ResetOptions) error {
	if opts.RecreatePlans {
		// Recreating the stock set replaces the current plans.
		opts.Plans = true
	}
	if opts.Users {
		// Sessions, finance and orders reference users.
		opts.Sessions = true
		opts.Finance = true
	}
	if opts.Plans {
		// Plans are referenced by entitlements, grants, coupons and orders.
		opts.Coupons = true
		opts.Finance = true
	}

	var tables []string
	add := func(names ...string) { tables = append(tables, names...) }

	if opts.Coupons {
		add("coupon_redemptions", "coupons", "coupon_batches", "vouchers", "voucher_batches")
	}
	if opts.Users {
		add("devices", "grants", "entitlements", "portal_resets", "usage_daily",
			"auth_requests", "call_auth_requests", "sms_messages", "sms_outbox",
			"coupon_redemptions", "users")
	}
	if opts.Plans {
		add("entitlements", "grants", "plans")
	}
	if opts.Sessions {
		add("radius_sessions", "auth_events", "netflow_rollups", "jobs")
	}
	if opts.Finance {
		add("orders", "refunds", "payments", "ledger_entries", "wallets")
	}
	if opts.Audit {
		add("audit_log")
	}
	if opts.Ads {
		add("ads")
	}
	if opts.NAS {
		add("nas")
	}
	if opts.SIP {
		add("sip_trunks")
	}
	if opts.SMS {
		add("sms_gateways")
	}

	seen := map[string]bool{}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, table := range tables {
		if seen[table] {
			continue
		}
		seen[table] = true
		var name string
		err := tx.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM " + table); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if opts.RecreatePlans {
		return s.createDefaultPlans()
	}
	return nil
}

// ResetBusinessData keeps the historical behaviour: users, plans, coupons,
// sessions, finance and the audit log are deleted; SIP, SMS gateways, NAS,
// ads and settings are kept.
func (s *Store) ResetBusinessData() error {
	return s.ResetData(ResetOptions{
		Users: true, Plans: true, Coupons: true, Sessions: true, Finance: true, Audit: true,
	})
}

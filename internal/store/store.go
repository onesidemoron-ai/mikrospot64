// Package store owns the SQLite database, schema migrations and queries.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"hotspot/internal/model"
	"hotspot/internal/security"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Store is a SQLite backed repository.
type Store struct {
	db   *sql.DB
	path string
	key  []byte
}

// Open opens the database, applies migrations and seeds defaults.
func Open(path string, key []byte) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.ToSlash(path) +
		"?_pragma=busy_timeout(15000)" +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=foreign_keys(1)" +
		"&_pragma=synchronous(NORMAL)" +
		"&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(0)
	s := &Store{db: db, path: path, key: key}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.seed(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// DB exposes the underlying handle for rare ad-hoc queries.
func (s *Store) DB() *sql.DB { return s.db }

// Path returns the database file path.
func (s *Store) Path() string { return s.path }

// Key returns the master key (used by services for PII).
func (s *Store) Key() []byte { return s.key }

// Ping verifies connectivity.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *Store) migrate() error {
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		return err
	}
	for _, name := range names {
		var exists int
		err := s.db.QueryRow(`SELECT COUNT(1) FROM schema_migrations WHERE name = ?`, name).Scan(&exists)
		if err != nil {
			return err
		}
		if exists > 0 {
			continue
		}
		body, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		if err := s.execScript(string(body)); err != nil {
			return fmt.Errorf("migration %s: %w", name, err)
		}
		if _, err := s.db.Exec(`INSERT INTO schema_migrations(name, applied_at) VALUES(?, ?)`, name, Now()); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) execScript(script string) error {
	script = strings.TrimSpace(script)
	if script == "" {
		return nil
	}
	// modernc/sqlite supports multi-statement Exec; fall back to splitting if
	// the driver reports that it does not.
	if _, err := s.db.Exec(script); err == nil {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	for _, stmt := range splitSQL(script) {
		if _, err := tx.Exec(stmt); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func splitSQL(script string) []string {
	var out []string
	var b strings.Builder
	inQuote := false
	for _, r := range script {
		switch r {
		case '\'':
			inQuote = !inQuote
			b.WriteRune(r)
		case ';':
			if inQuote {
				b.WriteRune(r)
			} else {
				if stmt := strings.TrimSpace(b.String()); stmt != "" {
					out = append(out, stmt)
				}
				b.Reset()
			}
		default:
			b.WriteRune(r)
		}
	}
	if stmt := strings.TrimSpace(b.String()); stmt != "" {
		out = append(out, stmt)
	}
	return out
}

func (s *Store) seed() error {
	defaults := map[string]string{
		model.SettingSiteName:            "MikroSpot64",
		model.SettingTimezone:            "Europe/Moscow",
		model.SettingCurrency:            "RUB",
		model.SettingAuthPrimary:         model.MethodCall,
		model.SettingAuthFallback:        "none",
		model.SettingSetupComplete:       "false",
		model.SettingPortalBaseURL:       "",
		model.SettingSIPNumber:           "",
		model.SettingBlockRandomMAC:      "true",
		model.SettingSMSOTPTemplate:      "Код: {{code}}. Действует {{ttl}} мин. {{site}}",
		model.SettingSMSEnabled:          "false",
		model.SettingPortalSession:       "14",
		model.SettingPortalSliding:       "true",
		model.SettingAgeConfirmText:      model.DefaultAgeConfirmText,
		model.SettingDataConsentText:     model.DefaultDataConsentText,
		model.SettingDataConsentFullText: model.DefaultDataConsentFullText,

		model.SettingHotspotTemplateAndroid: "",
		model.SettingHotspotTemplateIPhone:  "",
		model.SettingHotspotTemplateApple:   "",
		model.SettingHotspotTemplateWindows: "",
		model.SettingHotspotTemplateDefault: "",
		model.SettingHotspotLoginURL:        "",
		model.SettingRedirectURL:            "https://MikroSpot.ru",
		model.SettingBrandName:              "",
		model.SettingBrandIcon:              "",
		model.SettingLogRetentionDays:       "365",
		model.SettingClickHouseLogRetention: "365",
		model.SettingIdleTimeoutMinutes:     "60",
		model.SettingIdleTrafficThresholdKB: "4",
		model.SettingHotspotIdleTimeoutMin:  "0",
		model.SettingDHCPLeaseMinutes:       "480",
		model.SettingRadiusInterimSeconds:   "10",
		model.SettingBackupFTPEnabled:       "false",
		model.SettingBackupFTPPort:          "21",
		model.SettingBackupFTPDir:           "/",
		model.SettingBackupFTPTime:          "03:00",
		model.SettingBackupFTPKeep:          "7",
		model.SettingBackupFTPLastAt:        "0",
	}
	now := Now()
	for k, v := range defaults {
		if _, err := s.db.Exec(`INSERT INTO settings(key, value, updated_at) VALUES(?, ?, ?)
			ON CONFLICT(key) DO NOTHING`, k, v, now); err != nil {
			return err
		}
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM plans`).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		if err := s.createDefaultPlans(); err != nil {
			return err
		}
	}
	slots := []struct{ code, title string }{
		{"portal_top", "Верхний баннер"},
		{"portal_bottom", "Нижний баннер"},
	}
	for _, slot := range slots {
		if _, err := s.db.Exec(`INSERT INTO ad_slots(code, title, enabled) VALUES(?, ?, 1)
			ON CONFLICT(code) DO NOTHING`, slot.code, slot.title); err != nil {
			return err
		}
	}
	return nil
}

// createDefaultPlans inserts the stock plan set. Callers decide whether to
// recreate it (fresh database or an explicit reset).
func (s *Store) createDefaultPlans() error {
	now := Now()
	plans := []model.Plan{{
		ID: security.RandomHex(12), Code: "free", Name: "Бесплатный 1 час",
		Type: model.PlanFree, PriceMinor: 0, Currency: "RUB", DurationSec: 3600,
		TrafficBytes: 1 << 30, ThrottleDownKbps: 4096, ThrottleUpKbps: 4096,
		SpeedDownKbps: 10240, SpeedUpKbps: 10240,
		CountActiveTime: true, ReuseIntervalMin: 1440, AdRequired: true,
		IdleTimeoutMin: 5, DenyReauth: true, Active: true,
		RedirectURL: "https://MikroSpot.ru",
	}}
	durations := []struct {
		code, name string
		days       int64
	}{
		{"voucher", "1 сутки · 10 Мбит · 1 ГБ", 1},
		{"voucher-3d", "3 дня · 10 Мбит · 1 ГБ", 3},
		{"voucher-7d", "7 дней · 10 Мбит · 1 ГБ", 7},
		{"voucher-11d", "11 дней · 10 Мбит · 1 ГБ", 11},
		{"voucher-14d", "14 дней · 10 Мбит · 1 ГБ", 14},
		{"voucher-30d", "30 дней · 10 Мбит · 1 ГБ", 30},
	}
	for _, d := range durations {
		plans = append(plans, model.Plan{
			ID: security.RandomHex(12), Code: d.code, Name: d.name,
			Type: model.PlanVoucher, PriceMinor: 0, Currency: "RUB",
			DurationSec: d.days * 86400, TrafficBytes: 1 << 30,
			SpeedDownKbps: 10240, SpeedUpKbps: 10240,
			ThrottleDownKbps: 4096, ThrottleUpKbps: 4096, DenyReauth: true, Active: true,
			RedirectURL: "https://MikroSpot.ru",
		})
	}
	for _, p := range plans {
		p.CreatedAt = now
		if err := s.InsertPlan(p); err != nil {
			return err
		}
	}
	return nil
}

// Now returns the current Unix time in seconds.
func Now() int64 { return time.Now().Unix() }

// DateIn formats a Unix timestamp as YYYY-MM-DD in the given location.
func DateIn(loc *time.Location, ts int64) string {
	if loc == nil {
		loc = time.UTC
	}
	return time.Unix(ts, 0).In(loc).Format("2006-01-02")
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func intBool(v int) bool { return v != 0 }

func nullString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}

// ErrNotFound is returned when a row is absent.
var ErrNotFound = sql.ErrNoRows

// IsNotFound reports whether an error is sql.ErrNoRows.
func IsNotFound(err error) bool { return errors.Is(err, sql.ErrNoRows) }

// ---- settings ----

// GetSetting returns a setting or an empty string.
func (s *Store) GetSetting(key string) string {
	var v string
	if err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v); err != nil {
		return ""
	}
	return v
}

// SetSetting upserts a setting.
func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key, value, updated_at) VALUES(?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, Now())
	return err
}

// Settings returns all settings.
func (s *Store) Settings() map[string]string {
	out := map[string]string{}
	rows, err := s.db.Query(`SELECT key, value FROM settings`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err == nil {
			out[k] = v
		}
	}
	return out
}

// SetSettings writes several settings in one transaction.
func (s *Store) SetSettings(values map[string]string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := Now()
	for k, v := range values {
		if _, err := tx.Exec(`INSERT INTO settings(key, value, updated_at) VALUES(?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
			k, v, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SetupComplete reports whether the first-run wizard finished.
func (s *Store) SetupComplete() bool {
	return s.GetSetting(model.SettingSetupComplete) == "true"
}

// AdminCount returns the number of administrator accounts.
func (s *Store) AdminCount() int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM admin_users`).Scan(&n)
	return n
}

// ---- backups ----

// Backup creates a consistent copy of the database in dir.
func (s *Store) Backup(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	name := "auth-" + time.Now().Format("20060102-150405") + ".db"
	dst := filepath.Join(dir, name)
	escaped := strings.ReplaceAll(dst, "'", "''")
	if _, err := s.db.Exec(`VACUUM INTO '` + escaped + `'`); err != nil {
		return "", err
	}
	return dst, nil
}

// IntegrityCheck runs PRAGMA integrity_check.
func (s *Store) IntegrityCheck() (string, error) {
	var result string
	if err := s.db.QueryRow(`PRAGMA integrity_check`).Scan(&result); err != nil {
		return "", err
	}
	return result, nil
}

// Stats returns small dashboard counters.
type Stats struct {
	ActiveSessions int   `json:"active_sessions"`
	Users          int   `json:"users"`
	Vouchers       int   `json:"vouchers"`
	Coupons        int   `json:"coupons"`
	SMSToday       int   `json:"sms_today"`
	RevenueMinor   int64 `json:"revenue_minor"`
	TrafficToday   int64 `json:"traffic_today"`
	DBBytes        int64 `json:"db_bytes"`
	LastBackup     int64 `json:"last_backup"`
}

// DashboardStats collects counters for the admin dashboard.
func (s *Store) DashboardStats(loc *time.Location) Stats {
	var st Stats
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM radius_sessions WHERE active = 1`).Scan(&st.ActiveSessions)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM users`).Scan(&st.Users)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM vouchers`).Scan(&st.Vouchers)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM coupons`).Scan(&st.Coupons)
	today := DateIn(loc, Now())
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM sms_messages WHERE created_at >= ?`, startOfDay(loc)).Scan(&st.SMSToday)
	_ = s.db.QueryRow(`SELECT COALESCE(SUM(credit_minor),0) FROM ledger_entries WHERE account = 'revenue'`).Scan(&st.RevenueMinor)
	_ = s.db.QueryRow(`SELECT COALESCE(SUM(bytes_in + bytes_out),0) FROM usage_daily WHERE date = ?`, today).Scan(&st.TrafficToday)
	if info, err := os.Stat(s.path); err == nil {
		st.DBBytes = info.Size()
	}
	entries, _ := os.ReadDir(filepath.Join(filepath.Dir(s.path), "backups"))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".db") {
			continue
		}
		info, err := e.Info()
		if err == nil && info.ModTime().Unix() > st.LastBackup {
			st.LastBackup = info.ModTime().Unix()
		}
	}
	return st
}

func startOfDay(loc *time.Location) int64 {
	now := time.Now().In(loc)
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc).Unix()
}

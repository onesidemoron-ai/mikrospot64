// Package config loads environment configuration with safe standalone defaults.
package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config is the complete runtime configuration.
type Config struct {
	Env        string
	SiteName   string
	Timezone   string
	Currency   string
	Location   *time.Location
	DataDir    string
	AssetsDir  string
	BackupsDir string
	DBPath     string
	MasterKey  []byte
	// HotspotHTMLDir is an optional RouterOS HotSpot directory mounted into the
	// container. When set, the admin UI can read and write login.html there.
	HotspotHTMLDir string

	HTTPAddr         string
	AdminAddr        string
	MetricsAddr      string
	HTTPSAddr        string
	AdminHTTPSAddr   string
	TLSCertFile      string
	TLSKeyFile       string
	AdminAllowCIDR   string
	MetricsAllowCIDR string
	TrustedProxies   []string
	PortalBaseURL    string
	AdminBaseURL     string

	RadiusSecret   string
	RadiusAuthAddr string
	RadiusAcctAddr string
	RadiusCoaAddr  string

	AuthPrimary    string
	AuthFallback   string
	CallTTL        time.Duration
	OTPTTL         time.Duration
	OTPMaxAttempts int
	OTPResend      time.Duration
	GrantTTL       time.Duration

	SMSDefaultCountry   string
	SMSAllowedCountries []string
	SMSDailyBudgetMinor int64
	SMSMaxPerPhoneDay   int

	SIPEnabled       bool
	SIPListen        string
	SIPTLSListen     string
	SIPExternalIP    string
	SIPAllowOutbound bool

	NetflowEnabled        bool
	NetflowListen         string
	NetflowAllowedSources []string
	NetflowDBPath         string
	NetflowRetentionDays  int
	NetflowExportURL      string
	NetflowExportTable    string
	NetflowExportUser     string
	NetflowExportPassword string
	NetflowExportInterval time.Duration
	NetflowExportBatch    int

	AuthExportURL      string
	AuthExportTable    string
	AuthExportUser     string
	AuthExportPassword string
	AuthExportInterval time.Duration
	AuthExportBatch    int
	AuthLogBufferHours int
	SessionExportTable string

	LogLevel string
}

const defaultPrivateCIDR = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1/128,fc00::/7"

// Load reads configuration from the environment. It creates the data
// directories and the master key if they do not exist.
func Load() (*Config, error) {
	c := &Config{
		Env:               env("APP_ENV", "prod"),
		SiteName:          env("SITE_NAME", "MikroSpot64"),
		Timezone:          env("TZ", "Europe/Moscow"),
		Currency:          env("CURRENCY", "RUB"),
		DataDir:           env("DATA_DIR", "/data"),
		HTTPAddr:          env("HTTP_ADDR", ":8080"),
		AdminAddr:         env("ADMIN_ADDR", ":8081"),
		MetricsAddr:       env("METRICS_LISTEN", ":9090"),
		HTTPSAddr:         env("HTTPS_ADDR", ":8443"),
		AdminHTTPSAddr:    env("ADMIN_HTTPS_ADDR", ":8444"),
		AdminAllowCIDR:    env("ADMIN_ALLOW_CIDR", defaultPrivateCIDR),
		MetricsAllowCIDR:  env("METRICS_ALLOW_CIDR", defaultPrivateCIDR),
		PortalBaseURL:     strings.TrimRight(env("PORTAL_BASE_URL", ""), "/"),
		AdminBaseURL:      strings.TrimRight(env("ADMIN_BASE_URL", ""), "/"),
		RadiusSecret:      env("RADIUS_SECRET", ""),
		RadiusAuthAddr:    env("RADIUS_AUTH_ADDR", ":1812"),
		RadiusAcctAddr:    env("RADIUS_ACCT_ADDR", ":1813"),
		RadiusCoaAddr:     env("RADIUS_COA_ADDR", ":3799"),
		AuthPrimary:       env("AUTH_PRIMARY", "call"),
		AuthFallback:      env("AUTH_FALLBACK", "none"),
		SMSDefaultCountry: env("SMS_DEFAULT_COUNTRY", "RU"),
		LogLevel:          env("LOG_LEVEL", "info"),
		SIPListen:         env("SIP_LISTEN", ":5060"),
		SIPTLSListen:      env("SIP_TLS_LISTEN", ":5061"),
		SIPExternalIP:     env("SIP_EXTERNAL_IP", ""),
		NetflowListen:     env("NETFLOW_LISTEN", ":2055"),
	}
	if strings.TrimSpace(c.AdminAllowCIDR) == "" {
		c.AdminAllowCIDR = defaultPrivateCIDR
	}
	if strings.TrimSpace(c.MetricsAllowCIDR) == "" {
		c.MetricsAllowCIDR = defaultPrivateCIDR
	}
	var err error
	c.Location, err = time.LoadLocation(c.Timezone)
	if err != nil {
		c.Location = time.UTC
	}
	c.AssetsDir = filepath.Join(c.DataDir, "assets")
	c.BackupsDir = filepath.Join(c.DataDir, "backups")
	c.DBPath = env("DB_PATH", filepath.Join(c.DataDir, "auth.db"))
	c.HotspotHTMLDir = strings.TrimSpace(env("HOTSPOT_HTML_DIR", ""))
	c.TLSCertFile = env("TLS_CERT_FILE", filepath.Join(c.DataDir, "tls", "cert.pem"))
	c.TLSKeyFile = env("TLS_KEY_FILE", filepath.Join(c.DataDir, "tls", "key.pem"))

	if v := env("CALL_TTL", "120s"); v != "" {
		c.CallTTL, err = time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("CALL_TTL: %w", err)
		}
	}
	if v := env("OTP_TTL", "5m"); v != "" {
		c.OTPTTL, err = time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("OTP_TTL: %w", err)
		}
	}
	if v := env("OTP_RESEND_COOLDOWN", "60s"); v != "" {
		c.OTPResend, err = time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("OTP_RESEND_COOLDOWN: %w", err)
		}
	}
	if v := env("GRANT_TTL", "30m"); v != "" {
		c.GrantTTL, err = time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("GRANT_TTL: %w", err)
		}
	}
	c.OTPMaxAttempts = envInt("OTP_MAX_ATTEMPTS", 5)
	c.SMSDailyBudgetMinor = int64(envInt("SMS_DAILY_BUDGET_MINOR", 0))
	c.SMSMaxPerPhoneDay = envInt("SMS_MAX_PER_PHONE_DAY", 5)
	c.SIPEnabled = envBool("SIP_ENABLED", true)
	c.SIPAllowOutbound = envBool("SIP_ALLOW_OUTBOUND", false)
	c.NetflowEnabled = envBool("NETFLOW_ENABLED", false)
	c.NetflowDBPath = env("NETFLOW_DB_PATH", filepath.Join(c.DataDir, "netflow.db"))
	c.NetflowRetentionDays = envInt("NETFLOW_RETENTION_DAYS", 365)
	c.NetflowExportURL = strings.TrimRight(strings.TrimSpace(env("NETFLOW_EXPORT_URL", "")), "/")
	c.NetflowExportTable = env("NETFLOW_EXPORT_TABLE", "hotspot_netflow")
	c.NetflowExportUser = env("NETFLOW_EXPORT_USER", "")
	c.NetflowExportPassword = env("NETFLOW_EXPORT_PASSWORD", "")
	c.NetflowExportBatch = envInt("NETFLOW_EXPORT_BATCH", 1000)
	if v := env("NETFLOW_EXPORT_INTERVAL", "30s"); v != "" {
		c.NetflowExportInterval, err = time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("NETFLOW_EXPORT_INTERVAL: %w", err)
		}
	}
	c.AuthExportURL = strings.TrimRight(strings.TrimSpace(env("AUTH_EXPORT_URL", c.NetflowExportURL)), "/")
	c.AuthExportTable = env("AUTH_EXPORT_TABLE", "hotspot.auth_events")
	c.AuthExportUser = env("AUTH_EXPORT_USER", c.NetflowExportUser)
	c.AuthExportPassword = env("AUTH_EXPORT_PASSWORD", c.NetflowExportPassword)
	c.AuthExportBatch = envInt("AUTH_EXPORT_BATCH", 500)
	c.AuthLogBufferHours = envInt("AUTH_LOG_BUFFER_HOURS", 24)
	if c.AuthLogBufferHours < 1 {
		c.AuthLogBufferHours = 24
	}
	c.SessionExportTable = env("SESSION_EXPORT_TABLE", "hotspot.session_logs")
	if v := env("AUTH_EXPORT_INTERVAL", "30s"); v != "" {
		c.AuthExportInterval, err = time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("AUTH_EXPORT_INTERVAL: %w", err)
		}
	}

	for _, item := range strings.Split(env("SMS_ALLOWED_COUNTRIES", "RU,KZ,BY"), ",") {
		if s := strings.TrimSpace(item); s != "" {
			c.SMSAllowedCountries = append(c.SMSAllowedCountries, strings.ToUpper(s))
		}
	}
	for _, item := range strings.Split(env("NETFLOW_ALLOWED_SOURCES", "172.17.0.1/32"), ",") {
		if s := strings.TrimSpace(item); s != "" {
			c.NetflowAllowedSources = append(c.NetflowAllowedSources, s)
		}
	}
	for _, item := range strings.Split(env("TRUSTED_PROXIES", ""), ",") {
		if s := strings.TrimSpace(item); s != "" {
			c.TrustedProxies = append(c.TrustedProxies, s)
		}
	}

	if err := os.MkdirAll(c.DataDir, 0o750); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(c.AssetsDir, 0o750); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(c.BackupsDir, 0o750); err != nil {
		return nil, err
	}

	c.MasterKey, err = loadMasterKey(c.DataDir)
	if err != nil {
		return nil, err
	}
	if c.RadiusSecret == "" {
		c.RadiusSecret = "CHANGE_ME_" + randomToken(12)
	}
	return c, nil
}

func loadMasterKey(dir string) ([]byte, error) {
	path := env("MASTER_KEY_FILE", filepath.Join(dir, "master.key"))
	if raw := strings.TrimSpace(os.Getenv("MASTER_KEY")); raw != "" {
		if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
		return nil, fmt.Errorf("MASTER_KEY must be 32 bytes in base64 or hex")
	}
	if data, err := os.ReadFile(path); err == nil {
		raw := strings.TrimSpace(string(data))
		if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
		return nil, fmt.Errorf("master key file %s is invalid", path)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	encoded := base64.StdEncoding.EncodeToString(key)
	if err := os.WriteFile(path, []byte(encoded+"\n"), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "change-me"
	}
	return hex.EncodeToString(b)
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func envBool(key string, def bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}

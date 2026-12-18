// Command hotspotd runs MikroSpot64, the standalone MikroTik HotSpot authorization service.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"hotspot/internal/auth"
	"hotspot/internal/authlog"
	"hotspot/internal/backup"
	"hotspot/internal/config"
	"hotspot/internal/metrics"
	"hotspot/internal/model"
	"hotspot/internal/netflow"
	"hotspot/internal/radiusd"
	"hotspot/internal/sipa"
	"hotspot/internal/sms"
	"hotspot/internal/store"
	"hotspot/internal/tlsutil"
	"hotspot/internal/web"
)

// Version is overridden at build time with -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "healthcheck":
			os.Exit(healthcheck())
		case "backup":
			os.Exit(backupCommand())
		case "set-radius-secret":
			os.Exit(setRadiusSecretCommand(os.Args[2:]))
		case "version", "--version", "-v":
			fmt.Println(Version)
			return
		case "help", "--help", "-h":
			usage()
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
			usage()
			os.Exit(2)
		}
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "fatal:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`MikroSpot64 - standalone HotSpot authorization service

Usage:
  hotspotd             start the service
  hotspotd healthcheck verify the HTTP endpoint (used by Docker)
  hotspotd backup      create a consistent SQLite backup in DATA_DIR/backups
  hotspotd set-radius-secret <secret>
                       set the shared RADIUS secret, then restart the service
  hotspotd version     print the build version
`)
}

func newLogger(cfg *config.Config) *slog.Logger {
	level := slog.LevelInfo
	switch strings.ToLower(cfg.LogLevel) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: level}
	if cfg.Env == "dev" {
		return slog.New(slog.NewTextHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, opts))
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log := newLogger(cfg)
	web.Version = Version
	log.Info("starting MikroSpot64", "version", Version, "env", cfg.Env, "data_dir", cfg.DataDir)

	st, err := store.Open(cfg.DBPath, cfg.MasterKey)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer st.Close()

	// The setup wizard stores the shared RADIUS secret in settings. Prefer it
	// over the environment value once it exists.
	if secret := st.GetRadiusSecret(); secret != "" {
		cfg.RadiusSecret = secret
	}
	if tz := st.GetSetting("timezone"); tz != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			cfg.Timezone = tz
			cfg.Location = loc
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	reg := metrics.New()
	reg.Gauge("hotspot_active_sessions", func() float64 {
		return float64(st.DashboardStats(cfg.Location).ActiveSessions)
	})
	reg.Gauge("hotspot_users_total", func() float64 {
		return float64(st.DashboardStats(cfg.Location).Users)
	})
	reg.Gauge("hotspot_db_bytes", func() float64 {
		return float64(st.DashboardStats(cfg.Location).DBBytes)
	})
	reg.Gauge("hotspot_setup_complete", func() float64 {
		if st.SetupComplete() {
			return 1
		}
		return 0
	})

	smsSvc := sms.New(st, cfg, log)

	authSvc := auth.New(st, cfg, smsSvc, log)

	radiusSrv := radiusd.New(st, cfg, log)
	if err := radiusSrv.Start(ctx); err != nil {
		return fmt.Errorf("start radius: %w", err)
	}
	defer radiusSrv.Close()

	sipSrv := sipa.New(st, cfg, authSvc, log)
	if err := sipSrv.Start(ctx); err != nil {
		return fmt.Errorf("start sip: %w", err)
	}
	defer sipSrv.Close()

	nf := netflow.New(st, cfg, log)
	if err := nf.Start(ctx); err != nil {
		return fmt.Errorf("start netflow: %w", err)
	}
	defer nf.Close()

	var authExp *authlog.Exporter
	var sessionExp *authlog.SessionExporter
	if cfg.AuthExportURL != "" {
		authExp, err = authlog.New(st, cfg, log)
		if err != nil {
			log.Warn("auth export disabled", "err", err)
		} else {
			go authExp.Run(ctx)
			log.Info("auth export enabled", "table", cfg.AuthExportTable)
		}
		sessionExp, err = authlog.NewSessionExporter(st, cfg, log)
		if err != nil {
			log.Warn("session export disabled", "err", err)
		} else {
			go sessionExp.Run(ctx)
			log.Info("session export enabled", "table", cfg.SessionExportTable)
		}
	}

	// CoA/Disconnect after coupons and admin changes.
	authSvc.OnEntitlementChange = func(userID string) {
		if err := radiusSrv.CoAUser(userID); err != nil {
			log.Warn("coa after entitlement change", "user_id", userID, "err", err)
		}
	}

	webSrv, err := web.New(st, cfg, authSvc, log)
	if err != nil {
		return fmt.Errorf("web: %w", err)
	}
	webSrv.SetRADIUS(radiusSrv)
	webSrv.SetSIP(sipSrv)
	webSrv.SetMetrics(reg)
	if authExp != nil || sessionExp != nil {
		webSrv.SetLogFlusher(authlog.NewFlusher(authExp, sessionExp))
	}

	publicSrv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           webSrv.PublicHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	adminSrv := &http.Server{
		Addr:              cfg.AdminAddr,
		Handler:           allowCIDR(webSrv.AdminHandler(), cfg.AdminAllowCIDR),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	metricsSrv := &http.Server{
		Addr:              cfg.MetricsAddr,
		Handler:           allowCIDR(webSrv.MetricsHandler(), cfg.MetricsAllowCIDR),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	portalURL := cfg.PortalBaseURL
	if v := st.GetSetting(model.SettingPortalBaseURL); v != "" {
		portalURL = v
	}
	adminURL := cfg.AdminBaseURL
	certificate, tlsErr := tlsutil.Ensure(cfg.TLSCertFile, cfg.TLSKeyFile,
		tlsutil.HostsFromURLs(portalURL, adminURL))
	if tlsErr != nil {
		log.Warn("tls certificate unavailable, HTTPS listeners disabled", "err", tlsErr)
	}
	publicHTTPS := &http.Server{
		Addr:              cfg.HTTPSAddr,
		Handler:           webSrv.PublicHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       90 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12},
	}
	adminHTTPS := &http.Server{
		Addr:              cfg.AdminHTTPSAddr,
		Handler:           allowCIDR(webSrv.AdminHandler(), cfg.AdminAllowCIDR),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       90 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12},
	}

	errCh := make(chan error, 5)
	serve := func(name string, srv *http.Server) {
		go func() {
			log.Info("http listening", "server", name, "addr", srv.Addr)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("%s: %w", name, err)
			}
		}()
	}
	adminHTTPSOnly := tlsErr == nil && strings.HasPrefix(strings.ToLower(cfg.AdminBaseURL), "https://")
	serve("public", publicSrv)
	if adminHTTPSOnly {
		log.Info("plain admin listener disabled", "reason", "ADMIN_BASE_URL uses https")
	} else {
		serve("admin", adminSrv)
	}
	serve("metrics", metricsSrv)
	if tlsErr == nil {
		go func() {
			log.Info("https listening", "server", "public", "addr", cfg.HTTPSAddr)
			if err := publicHTTPS.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("public https: %w", err)
			}
		}()
		go func() {
			log.Info("https listening", "server", "admin", "addr", cfg.AdminHTTPSAddr)
			if err := adminHTTPS.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("admin https: %w", err)
			}
		}()
	}

	go maintenance(ctx, st, cfg, log)

	var runErr error
	select {
	case <-ctx.Done():
		log.Info("shutdown requested")
	case runErr = <-errCh:
		log.Error("server failed", "err", runErr)
	}
	stop()
	sipSrv.Close()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for name, srv := range map[string]*http.Server{"public": publicSrv, "admin": adminSrv, "metrics": metricsSrv, "public-https": publicHTTPS, "admin-https": adminHTTPS} {
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Warn("http shutdown", "server", name, "err", err)
		}
	}
	log.Info("stopped")
	return runErr
}

// allowCIDR restricts a handler to the configured networks. An empty value
// denies every source; use explicit 0.0.0.0/0 and ::/0 to allow all.
func allowCIDR(next http.Handler, raw string) http.Handler {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "forbidden", http.StatusForbidden)
		})
	}
	var prefixes []netip.Prefix
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if p, err := netip.ParsePrefix(item); err == nil {
			prefixes = append(prefixes, p)
		} else if a, err := netip.ParseAddr(item); err == nil {
			prefixes = append(prefixes, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	if len(prefixes) == 0 {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "forbidden", http.StatusForbidden)
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		for _, p := range prefixes {
			if p.Contains(addr) {
				next.ServeHTTP(w, r)
				return
			}
		}
		http.Error(w, "forbidden", http.StatusForbidden)
	})
}

func maintenance(ctx context.Context, st *store.Store, cfg *config.Config, log *slog.Logger) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := store.Now()
			st.CleanupAdminSessions()
			_ = st.ExpireAuthRequests(now)
			_ = st.CleanupAuthRequests(now - 7*86400)
			_ = st.ExpireCallAuth(now)
			_ = st.CleanupCallAuth(now - 7*86400)
			_ = st.CleanupGrants(now - int64(st.LogRetentionDays())*86400)
			if cfg.AuthExportURL != "" {
				// Keep unexported rows until ClickHouse accepts them. Only
				// rows already delivered are removed after the local buffer.
				st.CleanupExportedAuthEvents(now - int64(cfg.AuthLogBufferHours)*3600)
				st.CleanupExportedSessionLogs(now - int64(cfg.AuthLogBufferHours)*3600)
			} else {
				st.CleanupAuthEvents(now - int64(st.LogRetentionDays())*86400)
				st.CleanupRadiusSessions(now - int64(st.LogRetentionDays())*86400)
			}
			autoBackup(st, cfg, log)
			if backup.Due(st, cfg, time.Now()) {
				if err := backup.Run(st, cfg, log); err != nil {
					log.Warn("FTP backup failed", "err", err)
				}
			}
		}
	}
}

func autoBackup(st *store.Store, cfg *config.Config, log *slog.Logger) {
	loc := cfg.Location
	if loc == nil {
		loc = time.Local
	}
	if time.Now().In(loc).Hour() < 3 {
		return
	}
	last := st.DashboardStats(loc).LastBackup
	if last > 0 && store.Now()-last < 24*3600 {
		return
	}
	path, err := st.Backup(cfg.BackupsDir)
	if err != nil {
		log.Warn("auto backup failed", "err", err)
		return
	}
	st.AddAudit("system", "backup.auto", "backup", "", "{}", "")
	log.Info("auto backup created", "path", path)
}

func healthcheck() int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 1
	}
	url := os.Getenv("HEALTHCHECK_URL")
	if url == "" {
		addr := cfg.HTTPAddr
		if strings.HasPrefix(addr, ":") {
			addr = "127.0.0.1" + addr
		} else if strings.HasPrefix(addr, "0.0.0.0:") {
			addr = "127.0.0.1:" + strings.TrimPrefix(addr, "0.0.0.0:")
		}
		url = "http://" + addr + "/healthz"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "healthcheck: status", resp.StatusCode)
		return 1
	}
	return 0
}

func backupCommand() int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 1
	}
	st, err := store.Open(cfg.DBPath, cfg.MasterKey)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open store:", err)
		return 1
	}
	defer st.Close()
	path, err := st.Backup(cfg.BackupsDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "backup:", err)
		return 1
	}
	fmt.Println(path)
	return 0
}

func setRadiusSecretCommand(args []string) int {
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		fmt.Fprintln(os.Stderr, "usage: hotspotd set-radius-secret <secret>")
		return 2
	}
	secret := strings.TrimSpace(args[0])
	if len(secret) < 8 {
		fmt.Fprintln(os.Stderr, "secret must be at least 8 characters")
		return 2
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 1
	}
	st, err := store.Open(cfg.DBPath, cfg.MasterKey)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open store:", err)
		return 1
	}
	defer st.Close()
	if err := st.SetRadiusSecret(secret); err != nil {
		fmt.Fprintln(os.Stderr, "save:", err)
		return 1
	}
	st.AddAudit("cli", "settings.radius_secret", "settings", "", "{}", "")
	fmt.Println("RADIUS secret updated. Restart hotspotd and use the same secret in MikroTik /radius.")
	return 0
}

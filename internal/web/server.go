// Package web contains the portal, public API, setup wizard and admin UI.
package web

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"hotspot/internal/auth"
	"hotspot/internal/config"
	"hotspot/internal/metrics"
	"hotspot/internal/model"
	"hotspot/internal/security"
	"hotspot/internal/sipa"
	"hotspot/internal/store"
)

//go:embed templates/*.html static/*
var assets embed.FS

// Disconnector is implemented by the RADIUS server.
type Disconnector interface {
	DisconnectUser(userID string) error
	DisconnectUserCause(userID, cause string) error
	DisconnectSession(sess model.RadiusSession) error
	DisconnectSessionCause(sess model.RadiusSession, cause string) error
	CoAUser(userID string) error
	CoAAllActive()
}

// SIPAdmin is implemented by the SIP server.
type SIPAdmin interface {
	Statuses() map[string]sipa.RegStatus
	TestRegistration(ctx context.Context, trunkID string) (sipa.RegStatus, error)
	Reload() error
}

// LogFlusher forces pending auth and session logs to ClickHouse.
type LogFlusher interface {
	Flush(ctx context.Context) (authRows, sessionRows int, err error)
}

// Server serves the public portal, its API and the admin UI.
type Server struct {
	store   *store.Store
	cfg     *config.Config
	auth    *auth.Service
	log     *slog.Logger
	metrics *metrics.Registry
	radius  Disconnector
	sip     SIPAdmin
	flusher LogFlusher
	pages   map[string]*template.Template

	portalKey []byte

	loginMu    sync.Mutex
	loginTries map[string][]int64

	trustedProxies []*net.IPNet

	limitMu sync.Mutex
	limits  map[string][]int64

	adViewMu sync.Mutex
	adViews  map[string]int64
}

// New builds the web server. Templates are parsed eagerly so a broken asset
// fails at startup instead of at request time.
func New(st *store.Store, cfg *config.Config, authSvc *auth.Service, log *slog.Logger) (*Server, error) {
	s := &Server{
		store:      st,
		cfg:        cfg,
		auth:       authSvc,
		log:        log,
		portalKey:  []byte(security.HMAC(cfg.MasterKey, "portal-cookie-v1")),
		loginTries: map[string][]int64{},
		limits:     map[string][]int64{},
		adViews:    map[string]int64{},
	}
	for _, raw := range cfg.TrustedProxies {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if ip := net.ParseIP(raw); ip != nil {
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			s.trustedProxies = append(s.trustedProxies, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		if _, network, err := net.ParseCIDR(raw); err == nil {
			s.trustedProxies = append(s.trustedProxies, network)
		}
	}
	pages, err := s.parseTemplates()
	if err != nil {
		return nil, err
	}
	s.pages = pages
	_ = s.ensureLocales()
	return s, nil
}

// SetRADIUS wires CoA/Disconnect support.
func (s *Server) SetRADIUS(d Disconnector) { s.radius = d }

// SetSIP wires trunk diagnostics.
func (s *Server) SetSIP(v SIPAdmin) { s.sip = v }

// SetLogFlusher wires manual ClickHouse log export.
func (s *Server) SetLogFlusher(f LogFlusher) { s.flusher = f }

// SetMetrics wires the metrics registry.
func (s *Server) SetMetrics(m *metrics.Registry) { s.metrics = m }

// PublicHandler returns the portal and public API handler.
func (s *Server) PublicHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "/portal", http.StatusFound)
	})
	mux.HandleFunc("GET /portal", s.handlePortal)
	mux.HandleFunc("GET /status", s.handleStatusPage)
	mux.HandleFunc("GET /help", s.handlePublicHelp)
	mux.HandleFunc("GET /consent", s.handleConsentPage)
	mux.HandleFunc("GET /api/v1/portal/context", s.apiContext)
	mux.HandleFunc("POST /api/v1/auth/start", s.apiAuthStart)
	mux.HandleFunc("GET /api/v1/auth/status/{id}", s.apiAuthStatus)
	mux.HandleFunc("POST /api/v1/auth/voucher", s.apiAuthVoucher)
	mux.HandleFunc("POST /api/v1/coupon/redeem", s.apiCouponRedeem)
	mux.HandleFunc("POST /api/v1/coupon/redeem-phone", s.apiCouponRedeemPhone)
	mux.HandleFunc("POST /api/v1/ads/confirm", s.apiAdsConfirm)
	// GET fallbacks keep the portal usable behind proxies that reject
	// cookie-bearing POST requests. Both handlers are idempotent.
	mux.HandleFunc("GET /api/v1/ads/confirm", s.apiAdsConfirm)
	mux.HandleFunc("GET /api/v1/session/status", s.apiSessionStatus)
	mux.HandleFunc("GET /api/v1/session/device", s.apiSessionDevice)
	mux.HandleFunc("POST /api/v1/session/device/confirm", s.apiSessionDeviceConfirm)
	mux.HandleFunc("POST /api/v1/session/logout", s.apiSessionLogout)
	mux.HandleFunc("GET /api/v1/session/logout", s.apiSessionLogout)
	mux.HandleFunc("POST /api/v1/session/continue", s.apiSessionContinue)
	mux.HandleFunc("GET /api/v1/session/continue", s.apiSessionContinue)
	mux.HandleFunc("POST /api/v1/session/restart", s.apiSessionRestart)
	mux.HandleFunc("GET /api/v1/plans", s.apiPlans)
	mux.HandleFunc("GET /api/v1/ads/slot/{code}", s.apiAds)
	mux.HandleFunc("GET /api/v1/ads/click/{id}", s.apiAdClick)
	mux.HandleFunc("GET /locales/{lang}", s.handleLocale)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.Handle("GET /static/", http.StripPrefix("/static/", s.staticHandler()))
	return s.middleware(mux)
}

// AdminHandler returns the setup wizard and admin application handler.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /setup", s.handleSetupPage)
	mux.HandleFunc("POST /setup", s.handleSetupSubmit)
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLoginSubmit)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("GET /admin/login", s.handleLoginPage)
	mux.HandleFunc("POST /admin/login", s.handleLoginSubmit)
	mux.Handle("GET /static/", http.StripPrefix("/static/", s.staticHandler()))

	mux.HandleFunc("GET /{$}", s.requireAdmin(s.adminDashboard))
	mux.HandleFunc("GET /plans", s.requireAdmin(s.adminPlans))
	mux.HandleFunc("POST /plans/create", s.requireAdmin(s.adminPlanCreate))
	mux.HandleFunc("POST /plans/save", s.requireAdmin(s.adminPlanSave))
	mux.HandleFunc("POST /plans/delete", s.requireAdmin(s.adminPlanDelete))
	mux.HandleFunc("GET /vouchers", s.requireAdmin(s.adminVouchers))
	mux.HandleFunc("GET /vouchers/print", s.requireAdmin(s.adminVoucherPrint))
	mux.HandleFunc("POST /vouchers/create", s.requireAdmin(s.adminVoucherCreate))
	mux.HandleFunc("POST /vouchers/revoke", s.requireAdmin(s.adminVoucherRevoke))
	mux.HandleFunc("GET /coupons", s.requireAdmin(s.adminCoupons))
	mux.HandleFunc("POST /coupons/create", s.requireAdmin(s.adminCouponCreate))
	mux.HandleFunc("POST /coupons/revoke", s.requireAdmin(s.adminCouponRevoke))
	mux.HandleFunc("GET /codes", s.requireAdmin(s.adminCodes))
	mux.HandleFunc("GET /ads", s.requireAdmin(s.adminAds))
	mux.HandleFunc("POST /ads/create", s.requireAdmin(s.adminAdCreate))
	mux.HandleFunc("POST /ads/save", s.requireAdmin(s.adminAdSave))
	mux.HandleFunc("POST /ads/toggle", s.requireAdmin(s.adminAdToggle))
	mux.HandleFunc("POST /ads/delete", s.requireAdmin(s.adminAdDelete))
	mux.HandleFunc("GET /nas", s.requireAdmin(s.adminNAS))
	mux.HandleFunc("POST /nas/create", s.requireAdmin(s.adminNASCreate))
	mux.HandleFunc("POST /nas/save", s.requireAdmin(s.adminNASSave))
	mux.HandleFunc("POST /nas/delete", s.requireAdmin(s.adminNASDelete))
	mux.HandleFunc("GET /sip", s.requireAdmin(s.adminSIP))
	mux.HandleFunc("POST /sip/create", s.requireAdmin(s.adminSIPCreate))
	mux.HandleFunc("POST /sip/update", s.requireAdmin(s.adminSIPUpdate))
	mux.HandleFunc("POST /sip/delete", s.requireAdmin(s.adminSIPDelete))
	mux.HandleFunc("POST /sip/test", s.requireAdmin(s.adminSIPTest))
	mux.HandleFunc("GET /sessions", s.requireAdmin(s.adminSessions))
	mux.HandleFunc("POST /sessions/disconnect", s.requireAdmin(s.adminSessionDisconnect))
	mux.HandleFunc("POST /sessions/reset-auth", s.requireAdmin(s.adminSessionResetAuth))
	mux.HandleFunc("GET /logs", s.requireAdmin(s.adminSessionLogs))
	mux.HandleFunc("GET /logs/export", s.requireAdmin(s.adminSessionLogsExport))
	mux.HandleFunc("GET /netflow", s.requireAdmin(s.adminNetflow))
	mux.HandleFunc("GET /netflow/export", s.requireAdmin(s.adminNetflowExport))
	mux.HandleFunc("GET /clickhouse", s.requireAdmin(s.adminClickHouse))
	mux.HandleFunc("GET /clickhouse/export", s.requireAdmin(s.adminClickHouseExport))
	mux.HandleFunc("POST /clickhouse/flush", s.requireAdmin(s.adminClickHouseFlush))
	mux.HandleFunc("POST /settings/clickhouse", s.requireAdmin(s.adminSettingsClickHouseSave))
	mux.HandleFunc("GET /pending", s.requireAdmin(s.adminPending))
	mux.HandleFunc("POST /pending/approve", s.requireAdmin(s.adminPendingApprove))
	mux.HandleFunc("POST /pending/reject", s.requireAdmin(s.adminPendingReject))
	mux.HandleFunc("GET /users", s.requireAdmin(s.adminUsers))
	mux.HandleFunc("GET /users/diagnostics", s.requireAdmin(s.adminUserDiagnostics))
	mux.HandleFunc("POST /users/local", s.requireAdmin(s.adminUserCreateLocal))
	mux.HandleFunc("POST /users/password", s.requireAdmin(s.adminUserPassword))
	mux.HandleFunc("POST /users/expiry", s.requireAdmin(s.adminUserExpiry))
	mux.HandleFunc("POST /users/coupon", s.requireAdmin(s.adminUserCoupon))
	mux.HandleFunc("POST /users/vip", s.requireAdmin(s.adminUserVIP))
	mux.HandleFunc("POST /users/status", s.requireAdmin(s.adminUserStatus))
	mux.HandleFunc("POST /users/revoke", s.requireAdmin(s.adminUserRevoke))
	mux.HandleFunc("POST /users/delete", s.requireAdmin(s.adminUserDelete))
	mux.HandleFunc("POST /users/plan", s.requireAdmin(s.adminUserPlan))
	mux.HandleFunc("POST /users/add-traffic", s.requireAdmin(s.adminUserAddTraffic))
	mux.HandleFunc("POST /users/add-time", s.requireAdmin(s.adminUserAddTime))
	mux.HandleFunc("POST /users/set-speed", s.requireAdmin(s.adminUserSetSpeed))
	mux.HandleFunc("POST /users/reset-quota", s.requireAdmin(s.adminUserResetQuota))
	mux.HandleFunc("POST /users/ad-reset", s.requireAdmin(s.adminUserAdReset))
	mux.HandleFunc("POST /users/reset-auth", s.requireAdmin(s.adminUserResetAuth))
	mux.HandleFunc("GET /admins", s.requireAdmin(s.adminAdmins))
	mux.HandleFunc("POST /admins/create", s.requireAdmin(s.adminAdminCreate))
	mux.HandleFunc("POST /admins/save", s.requireAdmin(s.adminAdminSave))
	mux.HandleFunc("POST /admins/password", s.requireAdmin(s.adminAdminPassword))
	mux.HandleFunc("POST /admins/delete", s.requireAdmin(s.adminAdminDelete))
	mux.HandleFunc("GET /reports", s.requireAdmin(s.adminReports))
	mux.HandleFunc("GET /settings", s.requireAdmin(s.adminSettings))
	mux.HandleFunc("POST /settings", s.requireAdmin(s.adminSettingsSave))
	mux.HandleFunc("POST /settings/consent", s.requireAdmin(s.adminSettingsConsentSave))
	mux.HandleFunc("POST /settings/ftp", s.requireAdmin(s.adminSettingsFTPSave))
	mux.HandleFunc("POST /settings/reset-data", s.requireAdmin(s.adminSettingsResetData))
	mux.HandleFunc("GET /hotspot-template", s.requireAdmin(s.adminHotspotTemplate))
	mux.HandleFunc("POST /hotspot-template/save", s.requireAdmin(s.adminHotspotSave))
	mux.HandleFunc("POST /hotspot-template/generate", s.requireAdmin(s.adminHotspotGenerate))
	mux.HandleFunc("POST /hotspot-template/create", s.requireAdmin(s.adminHotspotCreate))
	mux.HandleFunc("POST /hotspot-template/delete", s.requireAdmin(s.adminHotspotDelete))
	mux.HandleFunc("POST /hotspot-template/platforms", s.requireAdmin(s.adminHotspotPlatforms))
	mux.HandleFunc("GET /help", s.requireAdmin(s.adminHelp))
	mux.HandleFunc("GET /tls", s.requireAdmin(s.adminTLS))
	mux.HandleFunc("POST /tls/save", s.requireAdmin(s.adminTLSSave))
	mux.HandleFunc("POST /tls/generate", s.requireAdmin(s.adminTLSGenerate))
	mux.HandleFunc("GET /backup/download", s.requireAdmin(s.adminBackupDownload))
	mux.HandleFunc("POST /backup", s.requireAdmin(s.adminBackupCreate))
	mux.HandleFunc("POST /backup/ftp", s.requireAdmin(s.adminBackupFTP))
	mux.HandleFunc("GET /api/sessions", s.requireAdminAPI(s.apiAdminSessions))
	mux.HandleFunc("POST /api/sessions/{id}/disconnect", s.requireAdminAPI(s.apiAdminSessionDisconnect))
	mux.HandleFunc("GET /api/reports/{kind}", s.requireAdminAPI(s.apiAdminReport))
	mux.HandleFunc("POST /api/backup", s.requireAdminAPI(s.apiAdminBackup))
	mux.HandleFunc("GET /api/backup/download", s.requireAdminAPI(s.apiAdminBackupDownload))
	mux.HandleFunc("GET /api/help/{kind}", s.requireAdminAPI(s.apiAdminHelp))
	mux.HandleFunc("POST /api/sip-trunks/{id}/test", s.requireAdminAPI(s.apiAdminSIPTest))
	mux.HandleFunc("GET /api/plans", s.requireAdminAPI(s.apiAdminPlans))
	return s.middleware(mux)
}

// MetricsHandler returns a handler for the metrics listener.
func (s *Server) MetricsHandler() http.Handler {
	mux := http.NewServeMux()
	if s.metrics != nil {
		mux.HandleFunc("GET /metrics", s.metrics.Handler)
	}
	mux.HandleFunc("GET /healthz", s.handleHealth)
	return s.middleware(mux)
}

func (s *Server) staticHandler() http.Handler {
	sub, err := fs.Sub(assets, "static")
	if err != nil {
		return http.NotFoundHandler()
	}
	fileServer := http.FileServerFS(sub)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=300")
		fileServer.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------------------
// middleware

type ctxKey string

const ctxRequestID ctxKey = "request_id"
const ctxNonce ctxKey = "csp_nonce"
const ctxAdmin ctxKey = "admin"
const ctxAdminSession ctxKey = "admin_session"

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := security.RandomHex(8)
		nonce := security.RandomHex(16)
		ctx := context.WithValue(r.Context(), ctxRequestID, requestID)
		ctx = context.WithValue(ctx, ctxNonce, nonce)
		r = r.WithContext(ctx)
		w.Header().Set("X-Request-ID", requestID)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		if strings.HasPrefix(r.URL.Path, "/admin") || strings.HasPrefix(r.URL.Path, "/setup") || strings.HasPrefix(r.URL.Path, "/login") {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'nonce-"+nonce+"'; img-src 'self' data: https:; form-action 'self'; base-uri 'none'; object-src 'none'")
		} else {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'nonce-"+nonce+"'; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; object-src 'none'")
		}
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("http panic", "err", rec, "path", r.URL.Path, "request_id", requestID)
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		start := time.Now()
		next.ServeHTTP(w, r)
		if s.cfg.LogLevel == "debug" {
			s.log.Debug("http", "method", r.Method, "path", r.URL.Path, "ip", s.clientIP(r), "ms", time.Since(start).Milliseconds())
		}
	})
}

func requestID(r *http.Request) string {
	if v, ok := r.Context().Value(ctxRequestID).(string); ok {
		return v
	}
	return ""
}

func remoteHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

func (s *Server) isTrustedProxy(host string) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	for _, network := range s.trustedProxies {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// clientIP returns the caller address. Proxy headers are trusted only when the
// direct peer is listed in TRUSTED_PROXIES; otherwise they are ignored.
func (s *Server) clientIP(r *http.Request) string {
	peer := remoteHost(r)
	if !s.isTrustedProxy(peer) {
		return peer
	}
	if v := strings.TrimSpace(r.Header.Get("X-Real-IP")); v != "" {
		if ip := net.ParseIP(v); ip != nil {
			return ip.String()
		}
	}
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		for _, part := range strings.Split(fwd, ",") {
			v := strings.TrimSpace(part)
			if ip := net.ParseIP(v); ip != nil {
				return ip.String()
			}
		}
	}
	return peer
}

// rateAllow is a small in-memory sliding-window limiter for public endpoints.
func (s *Server) rateAllow(key string, max int, windowSec int64) bool {
	if max <= 0 || windowSec <= 0 {
		return true
	}
	now := store.Now()
	cutoff := now - windowSec
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	tries := s.limits[key]
	kept := tries[:0]
	for _, t := range tries {
		if t > cutoff {
			kept = append(kept, t)
		}
	}
	if len(kept) >= max {
		s.limits[key] = kept
		return false
	}
	kept = append(kept, now)
	s.limits[key] = kept
	if len(s.limits) > 4096 {
		for k, v := range s.limits {
			if len(v) == 0 || v[len(v)-1] <= cutoff {
				delete(s.limits, k)
			}
		}
	}
	return true
}

// recordAdView counts at most one view per ad/IP per 15 minutes to avoid
// unauthenticated write amplification.
func (s *Server) recordAdView(adID, ip string) {
	if adID == "" {
		return
	}
	now := store.Now()
	key := adID + "|" + ip
	s.adViewMu.Lock()
	last := s.adViews[key]
	if now-last < 900 {
		s.adViewMu.Unlock()
		return
	}
	s.adViews[key] = now
	if len(s.adViews) > 8192 {
		for k, ts := range s.adViews {
			if now-ts >= 900 {
				delete(s.adViews, k)
			}
		}
	}
	s.adViewMu.Unlock()
	_ = s.store.IncrementAdView(adID)
}

func (s *Server) inc(name string) {
	if s.metrics != nil {
		s.metrics.Inc(name, 1)
	}
}

// ---------------------------------------------------------------------------
// JSON helpers

type errorBody struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.WriteHeader(status)
	if v != nil {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
	}
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	s.writeJSON(w, status, errorBody{Error: errorDetail{Code: code, Message: message, RequestID: requestID(r)}})
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

// ---------------------------------------------------------------------------
// portal grant cookie

// grantToken returns a signed portal session token for a grant. The same token
// is stored in the hs_portal cookie and can be sent in the X-Portal-Token
// header. The header fallback keeps the portal usable in browsers or WebViews
// that silently drop cookies (some Xiaomi/Android captive-portal browsers).
func (s *Server) grantToken(grantID string, expiresAt int64) string {
	payload := grantID + "|" + strconv.FormatInt(expiresAt, 10)
	return security.Sign(s.portalKey, []byte(payload))
}

func (s *Server) setGrantCookie(w http.ResponseWriter, grantID string, expiresAt int64) string {
	token := s.grantToken(grantID, expiresAt)
	maxAge := 30 * 86400
	http.SetCookie(w, &http.Cookie{
		Name:     "hs_portal",
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.secureCookies(s.cfg.PortalBaseURL),
	})
	return token
}

func (s *Server) clearGrantCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     "hs_portal",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.secureCookies(s.cfg.PortalBaseURL),
	})
}

func (s *Server) grantFromRequest(r *http.Request) (model.Grant, bool) {
	// Prefer the explicit token: it survives browsers that reject cookies.
	token := strings.TrimSpace(r.Header.Get("X-Portal-Token"))
	if token == "" {
		if cookie, err := r.Cookie("hs_portal"); err == nil {
			token = cookie.Value
		}
	}
	if token == "" {
		return model.Grant{}, false
	}
	raw, err := security.Verify(s.portalKey, token)
	if err != nil {
		return model.Grant{}, false
	}
	parts := strings.SplitN(string(raw), "|", 2)
	if len(parts) != 2 {
		return model.Grant{}, false
	}
	expires, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || store.Now() > expires+30*86400 {
		return model.Grant{}, false
	}
	grant, err := s.store.GetGrant(parts[0])
	if err != nil {
		return model.Grant{}, false
	}
	if user, uerr := s.store.GetUser(grant.UserID); uerr != nil || user.Status != "active" {
		return model.Grant{}, false
	}
	if reset := s.store.GetPortalReset(grant.UserID); reset > 0 && grant.CreatedAt < reset {
		return model.Grant{}, false
	}
	return grant, true
}

const portalIdentityCookie = "hs_portal_user"

func (s *Server) portalSessionDays() int {
	v := strings.TrimSpace(s.store.GetSetting(model.SettingPortalSession))
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 365 {
		return 14
	}
	return n
}

// portalSessionSliding reports whether opening the portal extends the
// authorization lifetime. It is enabled by default.
func (s *Server) portalSessionSliding() bool {
	return strings.TrimSpace(s.store.GetSetting(model.SettingPortalSliding)) != "false"
}

// setPortalIdentity remembers the authorized user after a fresh login. The
// configured lifetime restarts from this moment.
func (s *Server) setPortalIdentity(w http.ResponseWriter, r *http.Request, userID string) {
	s.writePortalIdentity(w, userID, store.Now())
}

// refreshPortalIdentity extends the cookie for an already authorized portal
// identity. With sliding enabled, opening the portal restarts the lifetime.
// With sliding disabled, the original issue time is preserved.
func (s *Server) refreshPortalIdentity(w http.ResponseWriter, r *http.Request, userID string) {
	if s.portalSessionSliding() {
		s.writePortalIdentity(w, userID, store.Now())
		return
	}
	issued := store.Now()
	if uid, was, ok := s.portalIdentityIssued(r); ok && uid == userID {
		issued = was
		if store.Now() > issued+int64(s.portalSessionDays())*86400 {
			s.clearPortalIdentity(w)
			return
		}
	}
	s.writePortalIdentity(w, userID, issued)
}

func (s *Server) writePortalIdentity(w http.ResponseWriter, userID string, issued int64) {
	if userID == "" {
		return
	}
	payload := []byte(userID + "|" + strconv.FormatInt(issued, 10) + "|2")
	token := security.Sign(s.portalKey, payload)
	maxAge := issued + int64(s.portalSessionDays())*86400 - store.Now()
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     portalIdentityCookie,
		Value:    token,
		Path:     "/",
		MaxAge:   int(maxAge),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.secureCookies(s.cfg.PortalBaseURL),
	})
}

func (s *Server) clearPortalIdentity(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     portalIdentityCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.secureCookies(s.cfg.PortalBaseURL),
	})
}

func (s *Server) portalIdentity(r *http.Request) (string, int64, bool) {
	uid, issued, ok := s.portalIdentityIssued(r)
	if !ok {
		return "", 0, false
	}
	if store.Now() > issued+int64(s.portalSessionDays())*86400 {
		return "", 0, false
	}
	if s.store.GetPortalReset(uid) > issued {
		return "", 0, false
	}
	if u, err := s.store.GetUser(uid); err != nil || u.Status != "active" {
		return "", 0, false
	}
	return uid, issued, true
}

// portalIdentityIssued verifies the signed cookie and returns its issue time
// without applying the configured lifetime. Callers use it to distinguish a
// fresh login from a refresh of an already expired identity.
func (s *Server) portalIdentityIssued(r *http.Request) (string, int64, bool) {
	cookie, err := r.Cookie(portalIdentityCookie)
	if err != nil {
		return "", 0, false
	}
	raw, err := security.Verify(s.portalKey, cookie.Value)
	if err != nil {
		return "", 0, false
	}
	parts := strings.SplitN(string(raw), "|", 3)
	if len(parts) != 3 || parts[2] != "2" {
		return "", 0, false
	}
	uid := strings.TrimSpace(parts[0])
	issued, err := strconv.ParseInt(parts[1], 10, 64)
	if uid == "" || err != nil || issued <= 0 {
		return "", 0, false
	}
	return uid, issued, true
}

// ensureGrant refreshes HotSpot credentials that are about to expire. A portal
// page can stay open for minutes; an expired grant makes the HotSpot login
// fail. It returns false when the grant is expired and cannot be refreshed
// (for example after the administrator revoked access).
func (s *Server) ensureGrant(w http.ResponseWriter, grant model.Grant) (model.Grant, bool) {
	if grant.ExpiresAt > store.Now()+60 {
		return grant, true
	}
	fresh, err := s.auth.RefreshGrantForUser(grant.UserID)
	if err != nil {
		return grant, false
	}
	if grant.AdConfirmed {
		_ = s.store.SetGrantAdConfirmed(fresh.ID, true)
		fresh.AdConfirmed = true
	}
	s.setGrantCookie(w, fresh.ID, fresh.ExpiresAt)
	return fresh, true
}

func (s *Server) secureCookies(baseURL string) bool {
	return strings.HasPrefix(strings.ToLower(baseURL), "https://")
}

// macHash normalizes a MAC and returns its keyed lookup hash.
func (s *Server) macHash(mac string) string {
	if strings.TrimSpace(mac) == "" {
		return ""
	}
	return security.HMAC(s.cfg.MasterKey, security.NormalizeMAC(mac))
}

// ---------------------------------------------------------------------------
// admin sessions

func (s *Server) currentAdmin(r *http.Request) (store.AdminUser, store.AdminSession, bool) {
	if a, ok := r.Context().Value(ctxAdmin).(store.AdminUser); ok {
		sess, _ := r.Context().Value(ctxAdminSession).(store.AdminSession)
		return a, sess, true
	}
	cookie, err := r.Cookie("hs_admin")
	if err != nil {
		return store.AdminUser{}, store.AdminSession{}, false
	}
	sess, err := s.store.GetAdminSession(cookie.Value)
	if err != nil {
		return store.AdminUser{}, store.AdminSession{}, false
	}
	admin, err := s.store.GetAdmin(sess.AdminID)
	if err != nil || admin.Disabled {
		return store.AdminUser{}, store.AdminSession{}, false
	}
	return admin, sess, true
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin, sess, ok := s.currentAdmin(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if !s.adminAllowed(admin, r) {
			s.forbidden(w, r)
			return
		}
		ctx := context.WithValue(r.Context(), ctxAdmin, admin)
		ctx = context.WithValue(ctx, ctxAdminSession, sess)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) requireAdminAPI(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin, sess, ok := s.currentAdmin(r)
		if !ok {
			s.writeError(w, r, http.StatusUnauthorized, "unauthorized", "Требуется авторизация администратора.")
			return
		}
		if r.Method != http.MethodGet {
			token := r.Header.Get("X-CSRF-Token")
			if token == "" {
				token = r.FormValue("csrf")
			}
			if subtle.ConstantTimeCompare([]byte(token), []byte(sess.CSRF)) != 1 {
				s.writeError(w, r, http.StatusForbidden, "csrf_invalid", "Неверный CSRF-токен.")
				return
			}
		}
		if !s.adminAllowed(admin, r) {
			s.writeError(w, r, http.StatusForbidden, "forbidden", "Недостаточно прав.")
			return
		}
		ctx := context.WithValue(r.Context(), ctxAdmin, admin)
		ctx = context.WithValue(ctx, ctxAdminSession, sess)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) checkCSRF(r *http.Request) bool {
	_, sess, ok := s.currentAdmin(r)
	if !ok {
		return false
	}
	token := r.FormValue("csrf")
	return subtle.ConstantTimeCompare([]byte(token), []byte(sess.CSRF)) == 1
}

func (s *Server) loginAllowed(ip string) bool {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	now := store.Now()
	cutoff := now - 900
	if len(s.loginTries) > 1024 {
		for k, list := range s.loginTries {
			keep := list[:0]
			for _, t := range list {
				if t > cutoff {
					keep = append(keep, t)
				}
			}
			if len(keep) == 0 {
				delete(s.loginTries, k)
			} else {
				s.loginTries[k] = keep
			}
		}
	}
	tries := s.loginTries[ip]
	kept := tries[:0]
	for _, t := range tries {
		if t > cutoff {
			kept = append(kept, t)
		}
	}
	if len(kept) >= 12 {
		s.loginTries[ip] = kept
		return false
	}
	if len(kept) == 0 {
		delete(s.loginTries, ip)
	} else {
		s.loginTries[ip] = kept
	}
	return true
}

func (s *Server) loginFailed(ip string) {
	s.loginMu.Lock()
	s.loginTries[ip] = append(s.loginTries[ip], store.Now())
	s.loginMu.Unlock()
}

func (s *Server) loginSucceeded(ip string) {
	s.loginMu.Lock()
	delete(s.loginTries, ip)
	s.loginMu.Unlock()
}

// ---------------------------------------------------------------------------
// shared view data

func (s *Server) baseData(r *http.Request) map[string]any {
	settings := s.store.Settings()
	site := settings[model.SettingSiteName]
	if site == "" {
		site = s.cfg.SiteName
	}
	brand := strings.TrimSpace(settings[model.SettingBrandName])
	if brand == "" {
		brand = site
	}
	icon := strings.TrimSpace(settings[model.SettingBrandIcon])
	if icon == "" {
		icon = "M"
	}
	data := map[string]any{
		"Title":     site,
		"SiteName":  site,
		"BrandName": brand,
		"BrandIcon": icon,
		"Nonce": func() string {
			if v, ok := r.Context().Value(ctxNonce).(string); ok && v != "" {
				return v
			}
			return security.RandomHex(16)
		}(),
		"RequestID":  requestID(r),
		"Year":       time.Now().Year(),
		"Path":       r.URL.Path,
		"Env":        s.cfg.Env,
		"Version":    Version,
		"Now":        store.Now(),
		"AdminBase":  s.cfg.AdminBaseURL,
		"PortalBase": s.cfg.PortalBaseURL,
	}
	public := r.URL.Path == "/" || strings.HasPrefix(r.URL.Path, "/portal") ||
		strings.HasPrefix(r.URL.Path, "/status") || strings.HasPrefix(r.URL.Path, "/help")
	lang := s.requestLang(r)
	data["Lang"] = lang
	data["PublicPage"] = public
	raw, _ := json.Marshal(s.localeMessages(lang))
	data["I18NJSON"] = template.JS(raw)
	return data
}

func (s *Server) currency() string {
	if v := s.store.GetSetting(model.SettingCurrency); v != "" {
		return v
	}
	return s.cfg.Currency
}

func (s *Server) authPrimary() string {
	v := s.cfg.AuthPrimary
	if setting := s.store.GetSetting(model.SettingAuthPrimary); setting != "" {
		v = setting
	}
	if v == model.MethodSMS {
		return "none"
	}
	return v
}

func (s *Server) authFallback() string {
	return "none"
}

func (s *Server) paidPlansEnabled() bool {
	return s.store.GetSetting(model.SettingPaidPlans) == "true"
}

func (s *Server) settingOr(key, def string) string {
	if v := strings.TrimSpace(s.store.GetSetting(key)); v != "" {
		return v
	}
	return def
}

func (s *Server) globalRedirect() string {
	return strings.TrimSpace(s.store.GetSetting(model.SettingRedirectURL))
}

// redirectForUser returns the plan redirect if configured, otherwise the
// global one.
func (s *Server) redirectForUser(userID string) string {
	if ent, err := s.store.GetActiveEntitlement(userID); err == nil {
		if plan, perr := s.store.GetPlan(ent.PlanID); perr == nil && strings.TrimSpace(plan.RedirectURL) != "" {
			return strings.TrimSpace(plan.RedirectURL)
		}
	}
	return s.globalRedirect()
}

func (s *Server) hotspotLoginURL() string {
	return strings.TrimSpace(s.store.GetSetting(model.SettingHotspotLoginURL))
}

func normalizedURLPort(u *url.URL) string {
	if u == nil {
		return ""
	}
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func sameURLOrigin(a, b *url.URL) bool {
	if a == nil || b == nil || a.Hostname() == "" || b.Hostname() == "" {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		normalizedURLPort(a) == normalizedURLPort(b)
}

// trustedHotspotLoginURL accepts a RouterOS-supplied login URL only when its
// origin matches the configured HotSpot URL, a configured NAS, or the client's
// private /24 gateway. This prevents form-action hijacking to an attacker host.
func (s *Server) trustedHotspotLoginURL(raw, clientIP string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	if cfg := s.hotspotLoginURL(); cfg != "" {
		if cu, err := url.Parse(cfg); err == nil && sameURLOrigin(cu, u) {
			return true
		}
	}
	if nasList, err := s.store.ListNAS(false); err == nil {
		for _, n := range nasList {
			if gw := strings.TrimSpace(n.GatewayIP); gw != "" && strings.EqualFold(gw, host) {
				if nu, err := url.Parse(strings.TrimSpace(n.LoginURL)); err == nil && nu.Host != "" && sameURLOrigin(nu, u) {
					return true
				}
				// The gateway IP itself is a trusted origin for the login form.
				if nu, err := url.Parse("http://" + gw + "/login"); err == nil && sameURLOrigin(nu, u) {
					return true
				}
			}
			if nu, err := url.Parse(strings.TrimSpace(n.LoginURL)); err == nil && sameURLOrigin(nu, u) {
				return true
			}
		}
	}
	if ip := net.ParseIP(strings.TrimSpace(clientIP)).To4(); ip != nil && ip.IsPrivate() {
		gw := net.IPv4(ip[0], ip[1], ip[2], 1).String()
		if strings.EqualFold(host, gw) {
			if gu, err := url.Parse("http://" + gw + "/login"); err == nil && sameURLOrigin(gu, u) {
				return true
			}
		}
	}
	return false
}

// hotspotLoginURLFor returns the configured HotSpot login URL. When it is not
// configured and the request comes from a private client address, assume the
// usual MikroTik /24 gateway .1. This lets a directly opened portal submit the
// credentials to the HotSpot instead of only showing them as text.
func (s *Server) hotspotLoginURLFor(r *http.Request) string {
	// The HotSpot login page passes the client address in ?ip=.
	ipText := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ipText == "" {
		ipText = s.clientIP(r)
	}
	// The login page generated by RouterOS passes the exact login URL, but it
	// must point at a trusted HotSpot/NAS origin, never at an arbitrary host.
	if v := strings.TrimSpace(r.URL.Query().Get("link-login-only")); isHTTPURL(v) && s.trustedHotspotLoginURL(v, s.clientIP(r)) {
		return v
	}
	if ipText != "" {
		if n, ok := s.store.FindNASByClientIP(ipText); ok {
			if v := strings.TrimSpace(n.LoginURL); isHTTPURL(v) {
				return v
			}
			if gateway := strings.TrimSpace(n.GatewayIP); gateway != "" {
				host := gateway
				if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
					host = "[" + host + "]"
				}
				return "http://" + host + "/login"
			}
		}
	}
	// Legacy single-router setting.
	if v := s.hotspotLoginURL(); isHTTPURL(v) {
		return v
	}
	ip := net.ParseIP(ipText).To4()
	if ip == nil || !ip.IsPrivate() {
		return ""
	}
	return "http://" + net.IPv4(ip[0], ip[1], ip[2], 1).String() + "/login"
}

func sameOriginRequest(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		origin = strings.TrimSpace(r.Header.Get("Referer"))
	}
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func isHTTPURL(v string) bool {
	v = strings.TrimSpace(v)
	lower := strings.ToLower(v)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return false
	}
	target, err := url.Parse(v)
	return err == nil && target.Host != ""
}

func (s *Server) sipNumber() string {
	if trunks, err := s.store.ListTrunks(true); err == nil {
		if trunk, ok := model.PickSIPTrunk(trunks); ok {
			return trunk.PhoneNumber()
		}
	}
	if v := s.store.GetSetting(model.SettingSIPNumber); v != "" {
		return v
	}
	return ""
}

func (s *Server) callNote() string {
	if trunks, err := s.store.ListTrunks(true); err == nil {
		if trunk, ok := model.PickSIPTrunk(trunks); ok {
			return trunk.CallNoteText()
		}
	}
	return model.DefaultCallNote
}

func (s *Server) blockRandomMAC() bool {
	return s.store.GetSetting(model.SettingBlockRandomMAC) != "false"
}

// Version is set by the main package through ldflags at build time.
var Version = "dev"

// ---------------------------------------------------------------------------
// health

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Ping(r.Context()); err != nil {
		s.writeError(w, r, http.StatusServiceUnavailable, "db_unavailable", "База данных ещё не готова.")
		return
	}
	if !s.store.SetupComplete() {
		s.writeJSON(w, http.StatusOK, map[string]any{"status": "setup_required"})
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"status": "ready"})
}

func (s *Server) handlePublicHelp(w http.ResponseWriter, r *http.Request) {
	data := s.baseData(r)
	data["Title"] = "Помощь"
	_ = s.render(w, "portal_help", data)
}

func (s *Server) handleConsentPage(w http.ResponseWriter, r *http.Request) {
	data := s.baseData(r)
	data["Title"] = "Согласие на обработку данных"
	data["ConsentText"] = s.settingOr(model.SettingDataConsentFullText, model.DefaultDataConsentFullText)
	_ = s.render(w, "portal_consent", data)
}

func (s *Server) handleStatusPage(w http.ResponseWriter, r *http.Request) {
	s.resetAdOnPageLoad(r)
	data := s.baseData(r)
	data["Title"] = "Состояние сессии"
	_ = s.render(w, "portal_status", data)
}

// resetAdOnPageLoad makes a plan with a zero ad interval show its ad on every
// fresh portal visit. A grant can survive logout/reconnect, so its confirmed
// flag alone would otherwise hide the ad forever.
func (s *Server) resetAdOnPageLoad(r *http.Request) {
	grant, ok := s.grantFromRequest(r)
	if !ok {
		return
	}
	plan, err := s.auth.PlanForGrant(grant)
	if err != nil {
		return
	}
	if plan.AdRequired && plan.AdIntervalMinutes <= 0 {
		_ = s.store.SetGrantAdConfirmed(grant.ID, false)
	}
}

func fmtError(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

var _ = fmt.Sprintf

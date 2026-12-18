package web

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"hotspot/internal/model"
	"hotspot/internal/security"
	"hotspot/internal/store"
)

func portalCookie(t *testing.T, srv *Server, grant model.Grant) *http.Cookie {
	t.Helper()
	payload := grant.ID + "|" + strconv.FormatInt(grant.ExpiresAt, 10)
	return &http.Cookie{Name: "hs_portal", Value: security.Sign(srv.portalKey, []byte(payload))}
}

func TestSessionRestartRequiresReuseWindow(t *testing.T) {
	srv, st, _ := testServer(t)
	plan := model.Plan{
		ID: "plan_no_reuse", Code: "no-reuse", Name: "No reuse", Type: model.PlanPaid,
		DurationSec: 14 * 86400, TrafficBytes: 1 << 30, DenyReauth: false,
		Active: true, CreatedAt: store.Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertPhoneUser("hmac-no-reuse", "")
	if err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user.ID, PlanID: plan.ID, StartsAt: now - 15*86400, EndsAt: now - 3600,
		TrafficLeft: 0, TrafficQuota: plan.TrafficBytes, Active: false,
	}); err != nil {
		t.Fatal(err)
	}
	token := security.Sign(srv.portalKey, []byte(user.ID+"|"+strconv.FormatInt(now, 10)+"|2"))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/session/restart", nil)
	req.AddCookie(&http.Cookie{Name: portalIdentityCookie, Value: token})
	rec := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("restart status = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "reauth_required") {
		t.Fatalf("restart body = %s", rec.Body.String())
	}
	if _, err := st.GetActiveEntitlement(user.ID); err == nil {
		t.Fatal("restart created a new entitlement without a reuse window")
	}
}

func TestSessionEndedByTraffic(t *testing.T) {
	srv, st, cfg := testServer(t)
	plan := model.Plan{
		ID: "plan_end", Code: "end", Name: "End plan", Type: model.PlanFree,
		DurationSec: 900, TrafficBytes: 1 << 30, SpeedDownKbps: 30_000, SpeedUpKbps: 30_000,
		DenyReauth: true, Active: true, CreatedAt: store.Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertPhoneUser("hmac-end", "")
	if err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user.ID, PlanID: plan.ID, StartsAt: now - 60, EndsAt: now + 600,
		TrafficLeft: 0, TrafficQuota: plan.TrafficBytes, SpeedDownKbps: 30_000, SpeedUpKbps: 30_000, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	enc, err := security.Encrypt(cfg.MasterKey, "secret123")
	if err != nil {
		t.Fatal(err)
	}
	grant := model.Grant{
		ID: "gr_end", Username: "g_end", PasswordHash: security.HashSecret("secret123"),
		PasswordEnc: enc, UserID: user.ID, PlanID: plan.ID, Kind: model.MethodManual,
		ExpiresAt: now + 120, CreatedAt: now,
	}
	if err := st.CreateGrant(grant); err != nil {
		t.Fatal(err)
	}
	cookie := portalCookie(t, srv, grant)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/session/status", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"ended":true`) || !strings.Contains(body, `"end_reason":"traffic"`) {
		t.Fatalf("ended body: %s", body)
	}
	if strings.Contains(body, `"password":"secret123"`) {
		t.Fatalf("ended session must not expose credentials: %s", body)
	}
}

func TestSessionContinueAndAdConfirm(t *testing.T) {
	srv, st, cfg := testServer(t)
	plan := model.Plan{
		ID: "plan_ad", Code: "ad", Name: "Ad plan", Type: model.PlanVoucher,
		DurationSec: 3600, AdIntervalMinutes: 60, AdRequired: true, Active: true, CreatedAt: store.Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertPhoneUser("hmac", "")
	if err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user.ID, PlanID: plan.ID, StartsAt: now, EndsAt: now + 3600,
		SpeedDownKbps: 1000, SpeedUpKbps: 1000, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	enc, err := security.Encrypt(cfg.MasterKey, "secret123")
	if err != nil {
		t.Fatal(err)
	}
	newGrant := func(id string) model.Grant {
		g := model.Grant{
			ID: id, Username: "g_" + id, PasswordHash: security.HashSecret("secret123"),
			PasswordEnc: enc, UserID: user.ID, PlanID: plan.ID, Kind: model.MethodManual,
			ExpiresAt: now + 120, CreatedAt: now,
		}
		if err := st.CreateGrant(g); err != nil {
			t.Fatal(err)
		}
		return g
	}
	grant := newGrant("gr_portal")

	call := func(cookie *http.Cookie, method, path string) *httptest.ResponseRecorder {
		var req *http.Request
		if method == http.MethodPost {
			req = httptest.NewRequest(method, path, strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
		} else {
			req = httptest.NewRequest(method, path, nil)
			req.Header.Set("X-Portal-Fetch", "1")
		}
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		srv.PublicHandler().ServeHTTP(rec, req)
		return rec
	}
	post := func(cookie *http.Cookie, path string) *httptest.ResponseRecorder {
		return call(cookie, http.MethodPost, path)
	}
	get := func(cookie *http.Cookie, path string) *httptest.ResponseRecorder {
		return call(cookie, http.MethodGet, path)
	}

	cookie := portalCookie(t, srv, grant)

	// A fresh authorization always asks for ads first.
	rec := get(cookie, "/api/v1/session/status")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ad_due":true`) {
		t.Fatalf("status before ads: %d %s", rec.Code, rec.Body.String())
	}
	rec = post(cookie, "/api/v1/session/continue")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ad_due":true`) {
		t.Fatalf("continue before ads: %d %s", rec.Code, rec.Body.String())
	}

	// Confirming the ad unlocks statistics and credentials.
	rec = post(cookie, "/api/v1/ads/confirm")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"password":"secret123"`) {
		t.Fatalf("ad confirm: %d %s", rec.Code, rec.Body.String())
	}
	rec = get(cookie, "/api/v1/session/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("status after ads: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"ad_due":true`) {
		t.Fatalf("status after ads still requires ads: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"password":"secret123"`) {
		t.Fatalf("status after ads lost credentials: %s", rec.Body.String())
	}

	// GET fallback for proxies that reject cookie-bearing POSTs.
	rec = get(cookie, "/api/v1/ads/confirm")
	if rec.Code != http.StatusOK {
		t.Fatalf("ad confirm GET: %d %s", rec.Code, rec.Body.String())
	}
	rec = get(cookie, "/api/v1/session/continue")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"password":"secret123"`) {
		t.Fatalf("continue GET: %d %s", rec.Code, rec.Body.String())
	}

	// A new authorization within the ad interval skips the ad and goes
	// straight to credentials.
	second := newGrant("gr_second")
	secondCookie := portalCookie(t, srv, second)
	rec = get(secondCookie, "/api/v1/session/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("new authorization status: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"ad_due":true`) {
		t.Fatalf("new authorization within interval must skip ads: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"password":"secret123"`) {
		t.Fatalf("new authorization within interval lost credentials: %s", rec.Body.String())
	}

	// After the interval the ad is required again.
	ent, err := st.GetActiveEntitlement(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetEntitlementAdAt(ent.ID, store.Now()-3600); err != nil {
		t.Fatal(err)
	}
	rec = get(secondCookie, "/api/v1/session/status")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ad_due":true`) {
		t.Fatalf("ad must be due after the interval: %d %s", rec.Code, rec.Body.String())
	}

	// The admin "show ad next time" action overrides the interval.
	if err := st.SetEntitlementAdAt(ent.ID, store.Now()); err != nil {
		t.Fatal(err)
	}
	rec = get(secondCookie, "/api/v1/session/status")
	if strings.Contains(rec.Body.String(), `"ad_due":true`) {
		t.Fatalf("recent ad must be skipped: %s", rec.Body.String())
	}
	if err := st.ResetUserAdState(user.ID); err != nil {
		t.Fatal(err)
	}
	rec = get(secondCookie, "/api/v1/session/status")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ad_due":true`) {
		t.Fatalf("ad reset must require ads again: %d %s", rec.Code, rec.Body.String())
	}

	// Revoked access must not be refreshed transparently: the portal has to
	// ask the guest to authorize again.
	if err := st.RevokeUserAccess(user.ID); err != nil {
		t.Fatal(err)
	}
	rec = get(cookie, "/api/v1/session/status")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked status = %d, want 401: %s", rec.Code, rec.Body.String())
	}
	rec = get(cookie, "/api/v1/session/continue")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked continue = %d, want 401: %s", rec.Code, rec.Body.String())
	}
}

func TestHotspotLoginURLFallback(t *testing.T) {
	srv, st, _ := testServer(t)
	req := httptest.NewRequest(http.MethodGet, "/portal", nil)
	req.RemoteAddr = "172.16.41.242:45678"
	if got := srv.hotspotLoginURLFor(req); got != "http://172.16.41.1/login" {
		t.Fatalf("guessed hotspot URL = %q", got)
	}
	if err := st.SetSetting(model.SettingHotspotLoginURL, "http://10.0.0.2/login"); err != nil {
		t.Fatal(err)
	}
	if got := srv.hotspotLoginURLFor(req); got != "http://10.0.0.2/login" {
		t.Fatalf("configured hotspot URL = %q", got)
	}
	req.RemoteAddr = "203.0.113.5:45678"
	if got := srv.hotspotLoginURLFor(req); got != "http://10.0.0.2/login" {
		t.Fatalf("configured URL must win for public clients: %q", got)
	}
	_ = st.SetSetting(model.SettingHotspotLoginURL, "")
	req = httptest.NewRequest(http.MethodGet, "/portal?ip=172.16.41.242", nil)
	req.RemoteAddr = "172.16.40.1:45678"
	if got := srv.hotspotLoginURLFor(req); got != "http://172.16.41.1/login" {
		t.Fatalf("?ip= hotspot URL = %q", got)
	}
	req = httptest.NewRequest(http.MethodGet, "/portal", nil)
	req.RemoteAddr = "172.16.40.1:45678"
	req.Header.Set("X-Real-IP", "172.16.41.242")
	if got := srv.hotspotLoginURLFor(req); got != "http://172.16.40.1/login" {
		t.Fatalf("untrusted X-Real-IP hotspot URL = %q", got)
	}
	req = httptest.NewRequest(http.MethodGet, "/portal?link-login-only=https://evil.example/collect", nil)
	req.RemoteAddr = "172.16.41.242:45678"
	if got := srv.hotspotLoginURLFor(req); got == "https://evil.example/collect" {
		t.Fatalf("untrusted link-login-only URL accepted: %q", got)
	}
	req = httptest.NewRequest(http.MethodGet, "/portal?link-login-only=http://172.16.41.1/login", nil)
	req.RemoteAddr = "172.16.41.242:45678"
	if got := srv.hotspotLoginURLFor(req); got != "http://172.16.41.1/login" {
		t.Fatalf("trusted gateway link-login-only URL = %q", got)
	}
}

func TestHotspotLoginURLPerNAS(t *testing.T) {
	srv, st, _ := testServer(t)
	if err := st.CreateNAS(model.NAS{
		Name:       "Branch A",
		NASCIDR:    "172.16.40.1/32",
		ClientCIDR: "172.16.41.0/24",
		GatewayIP:  "172.16.41.1",
		Enabled:    true,
	}, "secret"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/portal?ip=172.16.41.242", nil)
	req.RemoteAddr = "172.16.40.3:45678"
	if got := srv.hotspotLoginURLFor(req); got != "http://172.16.41.1/login" {
		t.Fatalf("per-NAS URL = %q", got)
	}
	if err := st.CreateNAS(model.NAS{
		Name:       "Branch B",
		NASCIDR:    "192.0.2.10/32",
		ClientCIDR: "10.20.30.0/24",
		LoginURL:   "https://branch-b.example.ru/login",
		Enabled:    true,
	}, ""); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/portal?ip=10.20.30.40", nil)
	req.RemoteAddr = "172.16.40.3:45678"
	if got := srv.hotspotLoginURLFor(req); got != "https://branch-b.example.ru/login" {
		t.Fatalf("per-NAS login_url = %q", got)
	}
}

// TestPortalTokenWithoutCookie covers browsers that silently drop the
// hs_portal cookie. The portal keeps the signed token from JSON and sends it
// back in X-Portal-Token.
func TestPortalTokenWithoutCookie(t *testing.T) {
	srv, st, cfg := testServer(t)
	plan := model.Plan{
		ID: "plan_token", Code: "token", Name: "Token plan", Type: model.PlanVoucher,
		DurationSec: 3600, AdIntervalMinutes: 60, AdRequired: true, Active: true, CreatedAt: store.Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertPhoneUser("hmac-token", "")
	if err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user.ID, PlanID: plan.ID, StartsAt: now, EndsAt: now + 3600,
		SpeedDownKbps: 1000, SpeedUpKbps: 1000, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	enc, err := security.Encrypt(cfg.MasterKey, "secret123")
	if err != nil {
		t.Fatal(err)
	}
	grant := model.Grant{
		ID: "gr_token", Username: "g_token", PasswordHash: security.HashSecret("secret123"),
		PasswordEnc: enc, UserID: user.ID, PlanID: plan.ID, Kind: model.MethodManual,
		ExpiresAt: now + 120, CreatedAt: now,
	}
	if err := st.CreateGrant(grant); err != nil {
		t.Fatal(err)
	}
	token := srv.grantToken(grant.ID, grant.ExpiresAt)
	call := func(method, path string) *httptest.ResponseRecorder {
		var req *http.Request
		if method == http.MethodPost {
			req = httptest.NewRequest(method, path, strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
		} else {
			req = httptest.NewRequest(method, path, nil)
			req.Header.Set("X-Portal-Fetch", "1")
		}
		req.Header.Set("X-Portal-Token", token)
		rec := httptest.NewRecorder()
		srv.PublicHandler().ServeHTTP(rec, req)
		return rec
	}

	rec := call(http.MethodGet, "/api/v1/session/status")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ad_due":true`) {
		t.Fatalf("token status before ads: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"session_token":"`) {
		t.Fatalf("token status must return a refreshed token: %s", rec.Body.String())
	}
	rec = call(http.MethodPost, "/api/v1/ads/confirm")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"password":"secret123"`) {
		t.Fatalf("token ad confirm: %d %s", rec.Code, rec.Body.String())
	}
	rec = call(http.MethodGet, "/api/v1/session/continue")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"password":"secret123"`) {
		t.Fatalf("token continue: %d %s", rec.Code, rec.Body.String())
	}
}

func TestDeviceConfirmByMAC(t *testing.T) {
	srv, st, _ := testServer(t)
	plan := model.Plan{
		ID: "plan_device_confirm", Code: "device-confirm", Name: "Device plan", Type: model.PlanFree,
		DurationSec: 3600, Active: true, CreatedAt: store.Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertPhoneUser("hmac-device-confirm", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserMAC(user.ID, "F8:AB:82:70:F0:DB"); err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user.ID, PlanID: plan.ID, StartsAt: now, EndsAt: now + 3600, Active: true,
	}); err != nil {
		t.Fatal(err)
	}

	if _, _, _, err := st.ApplyAccounting(model.RadiusSession{
		AcctSessionID: "acct-device-confirm", Username: "g_device_confirm", UserID: user.ID,
		MAC: "F8:AB:82:70:F0:DB", IP: "172.16.41.253", Active: true,
	}, store.DateIn(srv.cfg.Location, store.Now())); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/session/device?mac=F8%3AAB%3A82%3A70%3AF0%3ADB", nil)
	req.RemoteAddr = "172.16.41.253:45678"
	rec := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"found":true`) {
		t.Fatalf("device lookup = %d: %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/session/device?mac=F8%3AAB%3A82%3A70%3AF0%3ADB", nil)
	req.RemoteAddr = "198.51.100.7:45678"
	rec = httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"found":false`) {
		t.Fatalf("remote device lookup leaked session info: %d: %s", rec.Code, rec.Body.String())
	}

	// A different client presenting the same MAC must not unlock the session.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/session/device/confirm",
		strings.NewReader(`{"mac":"F8:AB:82:70:F0:DB","ip":"172.16.41.253"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "198.51.100.7:45678"
	rec = httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatalf("remote MAC-only device confirm was accepted: %s", rec.Body.String())
	}

	// Correct source IP but wrong MAC must fail too.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/session/device/confirm",
		strings.NewReader(`{"mac":"AA:BB:CC:DD:EE:FF","ip":"172.16.41.253"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "172.16.41.253:45678"
	rec = httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatalf("wrong MAC device confirm was accepted: %s", rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/session/device/confirm",
		strings.NewReader(`{"mac":"F8:AB:82:70:F0:DB","ip":"172.16.41.253"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "172.16.41.253:45678"
	rec = httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"grant"`) {
		t.Fatalf("device confirm = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestSessionContinueFromPortalIdentity(t *testing.T) {
	srv, st, _ := testServer(t)
	plan := model.Plan{
		ID: "plan_identity", Code: "identity", Name: "Identity plan", Type: model.PlanFree,
		DurationSec: 3600, Active: true, CreatedAt: store.Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertPhoneUser("hmac-identity", "")
	if err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user.ID, PlanID: plan.ID, StartsAt: now, EndsAt: now + 3600, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate a browser that kept hs_portal_user but lost hs_portal.
	token := security.Sign(srv.portalKey, []byte(user.ID+"|"+strconv.FormatInt(store.Now(), 10)+"|2"))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/session/continue", nil)
	req.Header.Set("X-Portal-Fetch", "1")
	req.AddCookie(&http.Cookie{Name: "hs_portal_user", Value: token})
	rec := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("continue from identity = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"grant"`) || !strings.Contains(body, `"session_token"`) {
		t.Fatalf("body = %s", body)
	}
	if strings.Contains(body, `"ended":true`) {
		t.Fatalf("active entitlement must not end: %s", body)
	}
}

func TestSessionLogoutClearsPortalIdentity(t *testing.T) {
	srv, st, cfg := testServer(t)
	plan := model.Plan{
		ID: "plan_logout", Code: "logout", Name: "Logout plan", Type: model.PlanFree,
		DurationSec: 3600, Active: true, CreatedAt: store.Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertPhoneUser("hmac-logout", "")
	if err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user.ID, PlanID: plan.ID, StartsAt: now, EndsAt: now + 3600, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	enc, err := security.Encrypt(cfg.MasterKey, "secret123")
	if err != nil {
		t.Fatal(err)
	}
	grant := model.Grant{
		ID: "gr_logout", Username: "g_logout", PasswordHash: security.HashSecret("secret123"),
		PasswordEnc: enc, UserID: user.ID, PlanID: plan.ID, Kind: model.MethodCall,
		ExpiresAt: now + 120, CreatedAt: now,
	}
	if err := st.CreateGrant(grant); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/session/logout", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(portalCookie(t, srv, grant))
	rec := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout = %d: %s", rec.Code, rec.Body.String())
	}
	cleared := map[string]bool{}
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			cleared[c.Name] = true
		}
	}
	if !cleared["hs_portal"] || !cleared["hs_portal_user"] {
		t.Fatalf("cleared cookies = %v", cleared)
	}
}

func TestSessionStatusByDeviceIP(t *testing.T) {
	srv, st, cfg := testServer(t)
	plan := model.Plan{
		ID: "plan_device", Code: "device", Name: "Device plan", Type: model.PlanFree,
		DurationSec: 3600, TrafficBytes: 1 << 30, SpeedDownKbps: 30_000, SpeedUpKbps: 30_000,
		Active: true, CreatedAt: store.Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertPhoneUser("hmac-device", "")
	if err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user.ID, PlanID: plan.ID, StartsAt: now, EndsAt: now + 3600,
		TrafficLeft: plan.TrafficBytes, TrafficQuota: plan.TrafficBytes,
		SpeedDownKbps: 30_000, SpeedUpKbps: 30_000, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.ApplyAccounting(model.RadiusSession{
		AcctSessionID: "acct-device", Username: "dev_user", UserID: user.ID,
		IP: "172.16.40.50", Active: true,
	}, store.DateIn(cfg.Location, store.Now())); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/session/status", nil)
	req.RemoteAddr = "172.16.40.50:45678"
	rec := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("device status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"device":true`) || !strings.Contains(body, `"plan_name":"Device plan"`) {
		t.Fatalf("device body: %s", body)
	}
	if strings.Contains(body, `"password"`) {
		t.Fatalf("device session must not expose credentials: %s", body)
	}

	// Requests from the server itself must not be treated as a device.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/session/status", nil)
	req.RemoteAddr = "127.0.0.1:45678"
	rec = httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("loopback status = %d, want 401: %s", rec.Code, rec.Body.String())
	}
}

func TestPhoneAuthAllowsDirectVisitWithoutMAC(t *testing.T) {
	srv, _, _ := testServer(t)
	do := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/start", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "172.16.40.50:45678"
		rec := httptest.NewRecorder()
		srv.PublicHandler().ServeHTTP(rec, req)
		return rec
	}

	rec := do(`{"phone":"+79153006400","method":"call","consent":true}`)
	if !strings.Contains(rec.Body.String(), "age_required") {
		t.Fatalf("age confirmation must be required: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(`{"phone":"+79153006400","method":"call","age18":true}`)
	if !strings.Contains(rec.Body.String(), "consent_required") {
		t.Fatalf("data consent must be required: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(`{"phone":"+79153006400","method":"call","age18":true,"consent":true}`)
	if strings.Contains(rec.Body.String(), "mac_required") {
		t.Fatalf("direct phone auth must not require MAC: %d %s", rec.Code, rec.Body.String())
	}
}

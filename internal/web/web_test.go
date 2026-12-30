package web

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"hotspot/internal/auth"
	"hotspot/internal/config"
	"hotspot/internal/model"
	"hotspot/internal/netflow"
	"hotspot/internal/security"
	"hotspot/internal/store"
)

func testServer(t *testing.T) (*Server, *store.Store, *config.Config) {
	t.Helper()
	key := []byte("0123456789abcdef0123456789abcdef")
	st, err := store.Open(t.TempDir()+"/auth.db", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := &config.Config{
		Env:           "test",
		SiteName:      "Test HotSpot",
		Timezone:      "UTC",
		Currency:      "RUB",
		Location:      time.UTC,
		MasterKey:     key,
		PortalBaseURL: "http://portal.test",
		AdminBaseURL:  "http://admin.test",
		AuthPrimary:   "call",
		AuthFallback:  "none",
		GrantTTL:      2 * time.Minute,
	}
	srv, err := New(st, cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("new web server: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv.auth = auth.New(st, cfg, nil, log)
	return srv, st, cfg
}

// TestTemplatesRender executes every page with empty data. Template syntax and
// function references are checked at startup, but this catches runtime field
// and function-arity errors too.
func TestTemplatesRender(t *testing.T) {
	srv, _, _ := testServer(t)
	req := httptest.NewRequest("GET", "/portal", nil)
	for _, name := range pageNames {
		data := srv.baseData(req)
		data["Admin"] = map[string]any{"Login": "admin"}
		data["CSRF"] = "csrf"
		data["Page"] = name
		data["Kind"] = "law"
		data["AuthPrimary"] = model.MethodCall
		data["AuthFallback"] = "none"
		data["CallEnabled"] = true
		data["PhoneAuthEnabled"] = true
		data["DefaultMethod"] = "call"
		data["BlockRandomMAC"] = false
		data["SetupDone"] = true
		data["Type"] = model.CouponTime
		data["Value"] = int64(0)
		data["Funnel"] = store.AuthCounters{}
		data["Stats"] = store.Stats{}
		data["Settings"] = map[string]string{}
		data["Config"] = srv.cfg
		data["Plan"] = model.Plan{}
		data["TrunkCount"] = 0
		data["Content"] = ""
		data["HotspotDir"] = ""
		data["PortalURL"] = "http://portal.test/portal"
		data["CurrentFile"] = "login.html"
		data["Files"] = []string{"login.html", "status.html"}
		if name == "admin_netflow" {
			data["Stats"] = netflow.Stats{}
			data["Filter"] = netflow.Filter{}
			data["MinMB"] = float64(0)
		}
		if name == "admin_clickhouse" {
			data["Filter"] = chFilter{}
			data["Limit"] = 200
			data["Columns"] = []string{"received_at", "username"}
			data["Rows"] = []map[string]string{}
			data["Total"] = 0
			data["Export"] = "#"
			data["FromVal"] = ""
			data["ToVal"] = ""
			data["Disabled"] = false
		}
		if name == "admin_codes" {
			data["Method"] = "all"
			data["Rows"] = []authLogRow{}
		}
		if name == "admin_session_logs" {
			data["Filters"] = sessionLogFilters{Status: "all"}
			data["Rows"] = []sessionLogView{}
			data["PageNum"] = 1
			data["Pages"] = 1
			data["RetentionDays"] = 365
			data["Total"] = 0
			data["TotalIn"] = int64(0)
			data["TotalOut"] = int64(0)
			data["TotalTime"] = int64(0)
		}
		if name == "admin_sessions" {
			data["Sessions"] = []sessionRow{{
				RadiusSession: model.RadiusSession{Username: "g_test", StartedAt: 100, Active: true},
				PlanName:      "Test",
				HasQuota:      true,
				SpeedDown:     40000,
				SpeedUp:       40000,
				SpeedSource:   "купон",
			}}
		}
		if name == "admin_settings" {
			data["FTPEnabled"] = false
			data["FTPLastAt"] = "—"
			data["FTPPasswordSet"] = false
		}
		if name == "admin_coupons" {
			data["Coupons"] = []couponRow{{Coupon: model.Coupon{
				ID: "c_test", Type: model.CouponTime, Value: 3600, MaxUses: 1,
			}}}
			data["Batches"] = []model.CouponBatch{}
			data["Plans"] = []model.Plan{}
		}
		if name == "admin_diagnostics" {
			data["User"] = model.User{}
			data["HasEntitlement"] = false
			data["Timeline"] = []diagEvent{}
		}
		t.Run(name, func(t *testing.T) {
			if err := srv.pages[name].ExecuteTemplate(io.Discard, "page", data); err != nil {
				t.Fatalf("render %s: %v", name, err)
			}
		})
	}
}

func TestPublicPortalAndAPI(t *testing.T) {
	srv, _, _ := testServer(t)
	h := srv.PublicHandler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/portal", nil))
	if rec.Code != 200 {
		t.Fatalf("portal status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct == "" {
		t.Fatal("missing content type")
	}
	portal := rec.Body.String()
	if !strings.Contains(portal, `id="coupon-success"`) || !strings.Contains(portal, `id="coupon-success-go"`) {
		t.Fatal("coupon success view is missing")
	}
	if !strings.Contains(portal, "showCouponSuccess(j)") {
		t.Fatal("coupon redemption does not switch to the coupon success view")
	}
	if !strings.Contains(portal, `href="/consent"`) {
		t.Fatal("portal is missing the full consent link")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/consent", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("consent status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "СОГЛАСИЕ НА ОБРАБОТКУ") {
		t.Fatal("consent page is missing the default legal text")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 200 {
		t.Fatalf("health status = %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/portal/context", nil))
	if rec.Code != 200 {
		t.Fatalf("context status = %d", rec.Code)
	}
	if rec.Body.Len() == 0 {
		t.Fatal("empty context body")
	}
	assertNoFinancialFields(t, rec.Body.String())

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/plans", nil))
	if rec.Code != 200 {
		t.Fatalf("plans status = %d", rec.Code)
	}
	assertNoFinancialFields(t, rec.Body.String())

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/billing/order", nil))
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("billing order must be removed, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/auth/status/missing", nil))
	if rec.Code != 404 {
		t.Fatalf("missing status = %d", rec.Code)
	}
}

func assertNoFinancialFields(t *testing.T, body string) {
	t.Helper()
	for _, field := range []string{
		"price_minor", "currency", "paid_enabled", "balance_minor",
		"amount_minor", "cost_minor", "budget_minor",
	} {
		if strings.Contains(body, `"`+field+`"`) {
			t.Fatalf("response exposes financial field %q: %s", field, body)
		}
	}
}

func TestPortalIdentityCookie(t *testing.T) {
	srv, st, _ := testServer(t)
	user, err := st.UpsertPhoneUser("identity-hmac", "")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.setPortalIdentity(rec, httptest.NewRequest("GET", "/portal", nil), user.ID)
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == portalIdentityCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("identity cookie not set")
	}
	req := httptest.NewRequest(http.MethodGet, "/portal", nil)
	req.AddCookie(cookie)
	uid, _, ok := srv.portalIdentity(req)
	if !ok || uid != user.ID {
		t.Fatalf("identity = %q, %v", uid, ok)
	}
	if err := st.SetPortalReset(user.ID, store.Now()+1); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := srv.portalIdentity(req); ok {
		t.Fatal("identity must be invalidated by a forced reset")
	}
}

func TestPortalIdentityLifetimeIsAbsolute(t *testing.T) {
	srv, st, _ := testServer(t)
	user, err := st.UpsertPhoneUser("identity-lifetime", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(model.SettingPortalSession, "14"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(model.SettingPortalSliding, "false"); err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	cookieFor := func(issued int64) *http.Cookie {
		payload := user.ID + "|" + strconv.FormatInt(issued, 10) + "|2"
		return &http.Cookie{Name: portalIdentityCookie, Value: security.Sign(srv.portalKey, []byte(payload))}
	}
	issuedOf := func(c *http.Cookie) int64 {
		raw, err := security.Verify(srv.portalKey, c.Value)
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.SplitN(string(raw), "|", 3)
		if len(parts) != 3 {
			t.Fatalf("bad identity payload %q", raw)
		}
		n, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	// A refresh 13 days after the first login must keep the original issue
	// time and only one day of lifetime.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/portal", nil)
	req.AddCookie(cookieFor(now - 13*86400))
	srv.refreshPortalIdentity(rec, req, user.ID)
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == portalIdentityCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("identity cookie not refreshed")
	}
	if got := issuedOf(cookie); got != now-13*86400 {
		t.Fatalf("issue time moved to %d, want %d", got, now-13*86400)
	}
	if cookie.MaxAge < 86000 || cookie.MaxAge > 86400 {
		t.Fatalf("remaining lifetime = %d, want about one day", cookie.MaxAge)
	}

	// An expired identity must not be renewed by a refresh.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/portal", nil)
	req.AddCookie(cookieFor(now - 15*86400))
	srv.refreshPortalIdentity(rec, req, user.ID)
	for _, c := range rec.Result().Cookies() {
		if c.Name == portalIdentityCookie && c.MaxAge > 0 {
			t.Fatalf("expired identity was renewed with MaxAge %d", c.MaxAge)
		}
	}
}

func TestPortalIdentitySlidingExtends(t *testing.T) {
	srv, st, _ := testServer(t)
	user, err := st.UpsertPhoneUser("identity-sliding", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(model.SettingPortalSession, "14"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(model.SettingPortalSliding, "true"); err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	payload := user.ID + "|" + strconv.FormatInt(now-13*86400, 10) + "|2"
	req := httptest.NewRequest(http.MethodGet, "/portal", nil)
	req.AddCookie(&http.Cookie{Name: portalIdentityCookie, Value: security.Sign(srv.portalKey, []byte(payload))})
	rec := httptest.NewRecorder()
	srv.refreshPortalIdentity(rec, req, user.ID)
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == portalIdentityCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("identity cookie not refreshed")
	}
	raw, err := security.Verify(srv.portalKey, cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.SplitN(string(raw), "|", 3)
	if len(parts) != 3 {
		t.Fatalf("bad identity payload %q", raw)
	}
	issued, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if issued < now-1 {
		t.Fatalf("issue time = %d, want current time %d", issued, now)
	}
	if cookie.MaxAge < 13*86400 {
		t.Fatalf("sliding lifetime = %d, want about 14 days", cookie.MaxAge)
	}
}

func TestPlanDurationParts(t *testing.T) {
	srv, _, _ := testServer(t)
	form := url.Values{
		"name":             {"Duration"},
		"code":             {"dur"},
		"type":             {model.PlanPaid},
		"duration_days":    {"1"},
		"duration_hours":   {"2"},
		"duration_minutes": {"15"},
		"traffic_gb":       {"1G"},
		"speed_down":       {"30M"},
		"speed_up":         {"30M"},
		"active":           {"1"},
	}
	req := httptest.NewRequest(http.MethodPost, "/plans/create", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		t.Fatal(err)
	}
	p, err := srv.planFromForm(req, model.Plan{})
	if err != nil {
		t.Fatal(err)
	}
	want := int64(86400 + 7200 + 900)
	if p.DurationSec != want {
		t.Fatalf("duration = %d, want %d", p.DurationSec, want)
	}
}

func TestParseRateKbps(t *testing.T) {
	cases := map[string]int{
		"1000M": 1_000_000, "1M": 1_000, "1K": 1, "2048": 2048, "1.5M": 1500,
		"1G": 1_000_000, "30Mbit/s": 30_000, "64Kbps": 64,
	}
	for in, want := range cases {
		if got := parseRateKbps(in); got != want {
			t.Fatalf("parseRateKbps(%q) = %d, want %d", in, got, want)
		}
	}
	for _, bad := range []string{"64К", "30М", "abc", "10Mbpsx"} {
		if _, err := parseRateKbpsStrict(bad); err == nil {
			t.Fatalf("parseRateKbpsStrict(%q) must fail", bad)
		}
	}
	if got := formatRateKbps(1_000_000); got != "1000M" {
		t.Fatalf("formatRateKbps = %q", got)
	}
	if got := formatRatePretty(10240); got != "10 Мбит" {
		t.Fatalf("formatRatePretty(10240) = %q", got)
	}
	if got := formatRatePretty(4096); got != "4 Мбит" {
		t.Fatalf("formatRatePretty(4096) = %q", got)
	}
	if got := formatRatePretty(30000); got != "30 Мбит" {
		t.Fatalf("formatRatePretty(30000) = %q", got)
	}
	if got := formatRatePretty(10000); got != "10 Мбит" {
		t.Fatalf("formatRatePretty(10000) = %q", got)
	}
	if got := formatRateHuman(10000); got != "10 Мбит/с" {
		t.Fatalf("formatRateHuman(10000) = %q", got)
	}
	if got := formatRateHuman(256); got != "256 Кбит/с" {
		t.Fatalf("formatRateHuman(256) = %q", got)
	}
}

func TestParseSizeBytesStrict(t *testing.T) {
	cases := map[string]int64{
		"1G": 1 << 30, "5G": 5 << 30, "5120M": 5 << 30, "5ГБ": 5 << 30, "0": 0,
	}
	for in, want := range cases {
		got, err := parseSizeBytesStrict(in)
		if err != nil || got != want {
			t.Fatalf("parseSizeBytesStrict(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	if _, err := parseSizeBytesStrict("5 гигабайт"); err == nil {
		t.Fatal("invalid size must fail")
	}
}

func TestParseSizeGB(t *testing.T) {
	cases := map[string]float64{"1G": 1, "1024M": 1, "512M": 0.5, "1.5G": 1.5}
	for in, want := range cases {
		if got := parseSizeGB(in); got != want {
			t.Fatalf("parseSizeGB(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestHotspotTemplateWrite(t *testing.T) {
	srv, _, cfg := testServer(t)
	cfg.HotspotHTMLDir = t.TempDir()
	content, err := srv.renderRouterOSLogin("http://portal.test:8080/portal")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(content, "http://portal.test:8080/portal") {
		t.Fatal("generated page misses portal URL")
	}
	if err := srv.writeHotspotLogin(content); err != nil {
		t.Fatalf("write login.html: %v", err)
	}
	raw, err := os.ReadFile(cfg.HotspotHTMLDir + "/login.html")
	if err != nil || !strings.Contains(string(raw), "link-login-only") {
		t.Fatalf("written file: %v", err)
	}
}

func TestAdminRequiresLogin(t *testing.T) {
	srv, _, _ := testServer(t)
	h := srv.AdminHandler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/plans", nil))
	if rec.Code != 302 {
		t.Fatalf("admin without session status = %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/login" {
		t.Fatalf("redirect = %q", loc)
	}
}

func TestSetupLoginAndPlanCreation(t *testing.T) {
	srv, st, _ := testServer(t)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	post := func(path string, form url.Values) *http.Response {
		t.Helper()
		resp, err := client.PostForm(ts.URL+path, form)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp
	}
	read := func(resp *http.Response) string {
		t.Helper()
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}

	resp := post("/setup", url.Values{
		"login":           {"admin"},
		"password":        {"SuperSecretPass123"},
		"password2":       {"SuperSecretPass123"},
		"site_name":       {"Test WiFi"},
		"timezone":        {"UTC"},
		"currency":        {"RUB"},
		"portal_base_url": {"http://portal.test"},
		"radius_secret":   {"radius-test-secret"},
	})
	body := read(resp)
	if resp.StatusCode != 200 || !strings.Contains(body, "Настройка завершена") {
		t.Fatalf("setup failed: %d", resp.StatusCode)
	}
	if !st.SetupComplete() || st.AdminCount() != 1 {
		t.Fatal("setup did not persist admin/settings")
	}

	resp = post("/login", url.Values{"login": {"admin"}, "password": {"SuperSecretPass123"}})
	body = read(resp)
	if resp.StatusCode != 200 || !strings.Contains(body, "Обзор") {
		t.Fatalf("login failed: %d", resp.StatusCode)
	}

	admin, err := st.GetAdminByLogin("admin")
	if err != nil {
		t.Fatal(err)
	}
	resp, err = client.Get(ts.URL + "/admins")
	if err != nil {
		t.Fatal(err)
	}
	body = read(resp)
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)
	if len(csrf) != 2 {
		t.Fatal("admins csrf token not found")
	}
	resp = post("/admins/password", url.Values{
		"csrf": {csrf[1]}, "id": {admin.ID},
		"password": {"AnotherSecretPass456"}, "password2": {"DifferentSecretPass456"},
	})
	body = read(resp)
	if !strings.Contains(body, "Пароли не совпадают") {
		t.Fatalf("mismatched password repeat was accepted: %s", body)
	}
	resp = post("/admins/password", url.Values{
		"csrf": {csrf[1]}, "id": {admin.ID},
		"password": {"AnotherSecretPass456"}, "password2": {"AnotherSecretPass456"},
	})
	body = read(resp)
	if !strings.Contains(body, "Пароль изменён") {
		t.Fatalf("password change failed: %s", body)
	}

	resp, err = client.Get(ts.URL + "/plans")
	if err != nil {
		t.Fatal(err)
	}
	body = read(resp)
	csrf = regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)
	if len(csrf) != 2 {
		t.Fatal("csrf token not found")
	}
	resp = post("/plans/create", url.Values{
		"csrf": {csrf[1]}, "name": {"Demo Day"}, "code": {"demo-day"},
		"type": {"voucher"}, "duration_hours": {"24"},
		"traffic_gb": {"5"}, "speed_down": {"4096"}, "speed_up": {"2048"},
		"active": {"on"},
	})
	body = read(resp)
	if resp.StatusCode != 200 || !strings.Contains(body, "Demo Day") {
		t.Fatalf("plan creation failed: %d", resp.StatusCode)
	}
	plans, err := st.ListPlans(false)
	if err != nil || len(plans) < 4 {
		t.Fatalf("plans after create: %d, %v", len(plans), err)
	}

	if err := st.SetSetting(model.SettingWiFiSSID, "HotelWiFi"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(model.SettingWiFiPassword, "wifi-pass"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(model.SettingSiteName, "Глэмпинг"); err != nil {
		t.Fatal(err)
	}
	resp, err = client.Get(ts.URL + "/coupons")
	if err != nil {
		t.Fatal(err)
	}
	body = read(resp)
	csrf = regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)
	if len(csrf) != 2 {
		t.Fatal("coupons csrf token not found")
	}
	resp = post("/coupons/create", url.Values{
		"csrf": {csrf[1]}, "type": {"combo"}, "value_hours": {"8"},
		"value_gb": {"2"}, "value_kbps": {"10M"}, "count": {"1"},
	})
	body = read(resp)
	if resp.StatusCode != 200 || !strings.Contains(body, "Купоны созданы") {
		t.Fatalf("coupon creation failed: %d", resp.StatusCode)
	}
	coupons, err := st.ListCoupons("", 10)
	if err != nil || len(coupons) == 0 {
		t.Fatalf("coupons after create: %d, %v", len(coupons), err)
	}
	combo := coupons[0]
	if combo.Type != model.CouponCombo || combo.AddTimeSec != 8*3600 ||
		combo.AddTrafficBytes != 2<<30 || combo.SpeedDownKbps != 10000 {
		t.Fatalf("combo coupon = %+v", combo)
	}
	if !regexp.MustCompile(`[A-Z2-9]{3}-[A-Z2-9]{3}-[A-Z2-9]{3}`).MatchString(body) {
		t.Fatalf("coupon code is not in XXX-XXX-XXX format: %s", body)
	}
	if !strings.Contains(body, "data:image/png;base64,") || !strings.Contains(body, "Печать купонов A4") {
		t.Fatal("coupon print QR is missing")
	}
	if !strings.Contains(body, "http://portal.test") {
		t.Fatal("coupon print must show the public portal URL")
	}
	if !strings.Contains(body, `<div class="coupon-brand">Глэмпинг</div>`) {
		t.Fatal("coupon print must show the venue name from settings")
	}

	resp, err = client.Get(ts.URL + "/vouchers")
	if err != nil {
		t.Fatal(err)
	}
	body = read(resp)
	csrf = regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)
	if len(csrf) != 2 {
		t.Fatal("vouchers csrf token not found")
	}
	resp = post("/vouchers/create", url.Values{
		"csrf": {csrf[1]}, "plan_id": {plans[0].ID}, "count": {"1"},
		"guest_name": {"Иванов Иван"}, "room": {"101"},
		"passport": {"4510 123456"}, "guest_phone": {"+79000000000"},
		"extra": {"заезд 10.12"}, "expires_days": {"30"},
	})
	body = read(resp)
	if resp.StatusCode != 200 || !strings.Contains(body, "Ваучеры созданы") {
		t.Fatalf("voucher creation failed: %d", resp.StatusCode)
	}
	vouchers, err := st.ListVouchers("", 10)
	if err != nil || len(vouchers) == 0 {
		t.Fatalf("vouchers after create: %d, %v", len(vouchers), err)
	}
	var created model.Voucher
	for _, v := range vouchers {
		if v.GuestName == "Иванов Иван" {
			created = v
		}
	}
	if created.ID == "" || created.PasswordEnc == "" {
		t.Fatalf("voucher guest/password not stored: %+v", created)
	}
	resp, err = client.Get(ts.URL + "/vouchers/print?id=" + created.ID)
	if err != nil {
		t.Fatal(err)
	}
	body = read(resp)
	if resp.StatusCode != 200 || !strings.Contains(body, "Иванов Иван") ||
		!strings.Contains(body, "data:image/png;base64,") ||
		!strings.Contains(body, "HotelWiFi") || !strings.Contains(body, "wifi-pass") ||
		!strings.Contains(body, "1. Подключитесь к Wi-Fi") ||
		!strings.Contains(body, "2. Активируйте ваучер") {
		t.Fatalf("voucher print page incomplete: %d", resp.StatusCode)
	}
	if strings.Index(body, "1. Подключитесь к Wi-Fi") > strings.Index(body, "2. Активируйте ваучер") {
		t.Fatal("print instructions are in the wrong order")
	}
	if strings.Index(body, "QR для подключения к Wi-Fi") > strings.Index(body, "QR для входа по ваучеру") {
		t.Fatal("Wi-Fi QR must be printed before the voucher QR")
	}
	if strings.Count(body, `class="a5-card`) != 2 {
		t.Fatalf("expected two A5 cards per voucher, got %d", strings.Count(body, `class="a5-card`))
	}
	if !strings.Contains(body, `class="a5-card admin-copy"`) {
		t.Fatal("admin copy must not include QR instructions")
	}
	if strings.Count(body, "QR для подключения к Wi-Fi") != 1 ||
		strings.Count(body, "QR для входа по ваучеру") != 1 ||
		strings.Count(body, "data:image/png;base64,") != 2 {
		t.Fatal("QR instructions must appear only on the guest copy")
	}
	if strings.Index(body, "Экземпляр администратора") > strings.Index(body, "Карточка гостя") {
		t.Fatal("admin copy must be printed above the guest copy")
	}
	if strings.Count(body, "Иванов Иван") != 1 || strings.Count(body, "4510 123456") != 1 {
		t.Fatal("personal data must appear only on the admin copy")
	}
	if !strings.Contains(body, "Срок действия") {
		t.Fatal("print card must show the voucher expiry")
	}
	if !strings.Contains(body, "Выдан") || !strings.Contains(body, "(30 дн.)") {
		t.Fatal("print card must show issue time and expiry days")
	}
	if got := planCardLimits(plans[0]); got != "" && !strings.Contains(body, got) {
		t.Fatalf("print card must show plan limits %q", got)
	}
}

func TestManualUserAndVoucherCreationAndLogin(t *testing.T) {
	srv, st, _ := testServer(t)
	adminTS := httptest.NewServer(srv.AdminHandler())
	defer adminTS.Close()
	publicTS := httptest.NewServer(srv.PublicHandler())
	defer publicTS.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	post := func(base, path string, form url.Values) *http.Response {
		t.Helper()
		resp, err := client.PostForm(base+path, form)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp
	}
	read := func(resp *http.Response) string {
		t.Helper()
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	csrfFrom := func(body string) string {
		t.Helper()
		m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)
		if len(m) != 2 {
			t.Fatal("csrf token not found")
		}
		return m[1]
	}
	authPublic := func(login, password string) *http.Response {
		t.Helper()
		payload, _ := json.Marshal(map[string]string{"login": login, "password": password, "mac": ""})
		resp, err := http.Post(publicTS.URL+"/api/v1/auth/voucher", "application/json", strings.NewReader(string(payload)))
		if err != nil {
			t.Fatalf("public auth: %v", err)
		}
		return resp
	}

	body := read(post(adminTS.URL, "/setup", url.Values{
		"login": {"admin"}, "password": {"SuperSecretPass123"}, "password2": {"SuperSecretPass123"},
		"site_name": {"Test WiFi"}, "timezone": {"UTC"}, "currency": {"RUB"},
		"portal_base_url": {"http://portal.test"}, "radius_secret": {"radius-test-secret"},
	}))
	if !strings.Contains(body, "Настройка завершена") {
		t.Fatalf("setup failed: %s", body)
	}
	body = read(post(adminTS.URL, "/login", url.Values{
		"login": {"admin"}, "password": {"SuperSecretPass123"},
	}))
	if !strings.Contains(body, "Обзор") {
		t.Fatalf("admin login failed: %s", body)
	}

	plan, err := st.GetPlanByCode("voucher")
	if err != nil {
		t.Fatal(err)
	}

	resp, err := client.Get(adminTS.URL + "/users")
	if err != nil {
		t.Fatal(err)
	}
	body = read(resp)
	if !strings.Contains(body, `name="password" type="password" required minlength="12"`) {
		t.Fatal("user creation form does not advertise the 12-character minimum")
	}
	csrf := csrfFrom(body)

	body = read(post(adminTS.URL, "/users/local", url.Values{
		"csrf": {csrf}, "login": {"GuestOne"}, "password": {"short123"}, "plan_id": {plan.ID},
	}))
	if !strings.Contains(body, "не короче 12 символов") {
		t.Fatalf("short local password was not explained in Russian: %s", body)
	}
	if _, err := st.GetUserByLogin("GuestOne"); err == nil {
		t.Fatal("local user with a short password was created")
	}
	body = read(post(adminTS.URL, "/users/local", url.Values{
		"csrf": {csrf}, "login": {"GuestOne"}, "password": {"SecretPass123"}, "plan_id": {plan.ID},
	}))
	if !strings.Contains(body, "Локальный пользователь создан") {
		t.Fatalf("local user creation failed: %s", body)
	}

	resp = authPublic("guestone", "SecretPass123")
	body = read(resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"status":"verified"`) {
		t.Fatalf("case-insensitive local login failed: %d %s", resp.StatusCode, body)
	}

	resp, err = client.Get(adminTS.URL + "/vouchers")
	if err != nil {
		t.Fatal(err)
	}
	body = read(resp)
	if !strings.Contains(body, `name="password" minlength="10"`) {
		t.Fatal("voucher creation form does not advertise the 10-character minimum")
	}
	csrf = csrfFrom(body)

	voucherForm := func(login, password string) url.Values {
		return url.Values{
			"csrf": {csrf}, "plan_id": {plan.ID}, "count": {"1"}, "prefix": {"v-"},
			"login": {login}, "password": {password}, "max_uses": {"1"},
		}
	}
	body = read(post(adminTS.URL, "/vouchers/create", voucherForm("guestone", "VoucherPass123")))
	if !strings.Contains(body, "Логин уже занят") {
		t.Fatalf("voucher colliding with local user was accepted: %s", body)
	}
	body = read(post(adminTS.URL, "/vouchers/create", voucherForm("V-ABC12345", "VoucherPass123")))
	if !strings.Contains(body, "Ваучеры созданы") {
		t.Fatalf("manual voucher creation failed: %s", body)
	}
	if _, err := st.GetVoucherByLogin("v-abc12345"); err != nil {
		t.Fatalf("voucher was not stored case-insensitively: %v", err)
	}

	resp = authPublic("v-abc12345", "VoucherPass123")
	body = read(resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"status":"verified"`) {
		t.Fatalf("case-insensitive voucher login failed: %d %s", resp.StatusCode, body)
	}

	resp, err = client.Get(adminTS.URL + "/users")
	if err != nil {
		t.Fatal(err)
	}
	csrf = csrfFrom(read(resp))
	body = read(post(adminTS.URL, "/users/local", url.Values{
		"csrf": {csrf}, "login": {"V-abc12345"}, "password": {"SecretPass123"}, "plan_id": {plan.ID},
	}))
	if !strings.Contains(body, "такой логин уже занят") {
		t.Fatalf("local user colliding with voucher was accepted: %s", body)
	}
}

func TestHotspotTemplatesGenerateAll(t *testing.T) {
	srv, _, _ := testServer(t)
	for _, name := range hotspotGeneratedFiles {
		content, err := srv.renderHotspotFile(name, "http://portal.test:8080/portal")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(content, "{{") {
			t.Fatalf("%s still has template directives", name)
		}
		if strings.TrimSpace(content) == "" {
			t.Fatalf("%s is empty", name)
		}
	}

	status, err := srv.renderHotspotFile("status.html", "http://portal.test:8080/portal")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`id="ads-top"`, `id="ads-bottom"`, `"/api/v1/ads/slot/"`, `"portal_top"`, `"portal_bottom"`} {
		if !strings.Contains(status, want) {
			t.Fatalf("status.html misses %q", want)
		}
	}
	if !strings.Contains(status, "$(session-time-left)") {
		t.Fatal("status.html misses RouterOS session variables")
	}

	login, err := srv.renderHotspotFile("login.html", "http://portal.test:8080/portal")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(login, "link-login-only") || !strings.Contains(login, "http://portal.test:8080/portal") {
		t.Fatal("login.html misses the portal handoff")
	}

	logout, err := srv.renderHotspotFile("logout.html", "http://portal.test:8080/portal")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logout, "$(username)") || !strings.Contains(logout, "$(link-login)") {
		t.Fatal("logout.html misses RouterOS variables")
	}
}

func TestAdsSlotCORS(t *testing.T) {
	srv, _, _ := testServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ads/slot/portal_top", nil)
	rec := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ads slot = %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("CORS header = %q, want *", got)
	}
}

func TestHotspotTemplateVariants(t *testing.T) {
	srv, st, cfg := testServer(t)
	cfg.HotspotHTMLDir = t.TempDir()
	slug, err := srv.createHotspotTemplate("Android design", "standard")
	if err != nil {
		t.Fatalf("create template: %v", err)
	}
	if !validHotspotTemplateSlug(slug) {
		t.Fatalf("bad slug %q", slug)
	}
	dir := cfg.HotspotHTMLDir + "/templates/" + slug
	for _, page := range hotspotGeneratedFiles {
		if _, err := os.Stat(dir + "/" + page); err != nil {
			t.Fatalf("%s: %v", page, err)
		}
	}
	if _, err := os.Stat(dir + "/" + hotspotTemplateMetaFile); err != nil {
		t.Fatalf("meta: %v", err)
	}
	list := srv.listHotspotTemplates()
	if len(list) != 2 || list[0].Slug != "standard" || list[1].Slug != slug {
		t.Fatalf("templates = %+v", list)
	}
	if err := st.SetSetting(model.SettingHotspotTemplateAndroid, slug); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(model.SettingHotspotTemplateDefault, slug); err != nil {
		t.Fatal(err)
	}
	mapping := srv.hotspotTemplateMap()
	if mapping["android"] != slug || mapping["default"] != slug {
		t.Fatalf("mapping = %+v", mapping)
	}
	page, err := srv.renderHotspotFileWithMap("login.html", "http://portal.test:8080/portal", mapping)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"templates/", slug, "prefers-color-scheme", "hsToggleTheme", "data-theme"} {
		if !strings.Contains(page, want) {
			t.Fatalf("dispatch page misses %q", want)
		}
	}
	if err := st.SetSetting(model.SettingHotspotTemplateAndroid, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(model.SettingHotspotTemplateDefault, ""); err != nil {
		t.Fatal(err)
	}
}

func TestSIPNumberFromTrunkPhone(t *testing.T) {
	srv, st, cfg := testServer(t)
	cfg.SIPEnabled = true
	cfg.CallTTL = 2 * time.Minute
	trunk := model.SIPTrunk{
		Name: "Operator", Host: "sip.test", Port: 5060, Transport: "udp",
		RegistrationMode: "digest", DID: "+74950000002", Phone: "+7(499)113-35-58",
		CallNote: "Тестовая подсказка", Enabled: true,
	}
	if _, err := st.CreateTrunk(trunk); err != nil {
		t.Fatal(err)
	}
	if got := srv.sipNumber(); got != "+7(499)113-35-58" {
		t.Fatalf("sipNumber = %q", got)
	}
	if got := srv.callNote(); got != "Тестовая подсказка" {
		t.Fatalf("callNote = %q", got)
	}
	call, err := srv.auth.StartCall("+79153006400", "172.16.41.50", "")
	if err != nil {
		t.Fatalf("StartCall: %v", err)
	}
	if call.DID != "74991133558" {
		t.Fatalf("call DID = %q", call.DID)
	}
}

func TestAdminHotspotTemplateRenders(t *testing.T) {
	srv, _, cfg := testServer(t)
	cfg.HotspotHTMLDir = t.TempDir()
	slug, err := srv.createHotspotTemplate("Android", "standard")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/hotspot-template", nil)
	data := srv.baseData(req)
	data["Title"] = "Шаблоны HotSpot"
	data["CSRF"] = "csrf"
	data["HotspotDir"] = cfg.HotspotHTMLDir
	data["Templates"] = srv.listHotspotTemplates()
	data["Platforms"] = map[string]string{"android": slug}
	data["Generated"] = hotspotGeneratedFiles
	data["CurrentTemplate"] = slug
	data["CurrentTemplateName"] = "Android"
	data["CurrentStandard"] = false
	data["CurrentFile"] = "login.html"
	data["Content"] = "<html></html>"
	data["Exists"] = true
	data["LoginPath"] = cfg.HotspotHTMLDir + "/templates/" + slug + "/login.html"
	rec := httptest.NewRecorder()
	if err := srv.render(rec, "admin_hotspot", data); err != nil {
		t.Fatal(err)
	}
	body := rec.Body.String()
	for _, want := range []string{"Выбор по платформам", "Стандартный (по умолчанию)", "Android", "Сгенерировать стандартные страницы"} {
		if !strings.Contains(body, want) {
			t.Fatalf("admin page misses %q", want)
		}
	}
	if !strings.Contains(body, `value="`+slug+`" selected`) {
		t.Fatal("platform select must mark the chosen template")
	}
}

func TestLocaleEndpoint(t *testing.T) {
	srv, _, _ := testServer(t)
	req := httptest.NewRequest(http.MethodGet, "/locales/en.json", nil)
	rec := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("locale status = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Wi-Fi connection") {
		t.Fatalf("locale body: %s", rec.Body.String())
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("locale CORS = %q", got)
	}
	req = httptest.NewRequest(http.MethodGet, "/portal", nil)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if got := srv.requestLang(req); got != "en" {
		t.Fatalf("requestLang = %q", got)
	}
}

func TestPortalInjectsEnglishDictionary(t *testing.T) {
	srv, _, _ := testServer(t)
	req := httptest.NewRequest(http.MethodGet, "/portal", nil)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	rec := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, want := range []string{`window.hsLang = "en"`, `"Wi-Fi connection"`, "/static/i18n.js"} {
		if !strings.Contains(body, want) {
			t.Fatalf("portal misses %q", want)
		}
	}
}

func TestResetAdOnPageLoad(t *testing.T) {
	srv, st, _ := testServer(t)
	plan := model.Plan{
		ID: "plan_ad_reset", Code: "ad_reset", Name: "Ad reset", Type: model.PlanFree,
		DurationSec: 3600, AdRequired: true, AdIntervalMinutes: 0, Active: true, CreatedAt: store.Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertPhoneUser("hmac-ad-reset", "")
	if err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user.ID, PlanID: plan.ID, StartsAt: now, EndsAt: now + 3600, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	grant := model.Grant{
		ID: "gr_ad_reset", Username: "g_ad_reset", PasswordHash: "x", PasswordEnc: "x",
		UserID: user.ID, PlanID: plan.ID, Kind: model.MethodCall,
		ExpiresAt: now + 600, AdConfirmed: true, CreatedAt: now,
	}
	if err := st.CreateGrant(grant); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/portal", nil)
	req.AddCookie(portalCookie(t, srv, grant))
	srv.resetAdOnPageLoad(req)
	got, err := st.GetGrant(grant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.AdConfirmed {
		t.Fatal("zero ad interval must reset the confirmed flag on a fresh portal visit")
	}
}

func TestLocaleMessagesMerge(t *testing.T) {
	srv, _, cfg := testServer(t)
	cfg.DataDir = t.TempDir()
	dir := cfg.DataDir + "/locales"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/en.json", []byte(`{"Wi-Fi connection":"Custom"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	m := srv.localeMessages("en")
	if m["Wi-Fi connection"] != "Custom" {
		t.Fatalf("external override = %q", m["Wi-Fi connection"])
	}
	if m["Обзор"] != "Overview" {
		t.Fatalf("embedded key lost: %q", m["Обзор"])
	}
}

func TestSessionLogsQuery(t *testing.T) {
	_, st, cfg := testServer(t)
	plan := model.Plan{
		ID: "plan_log", Code: "log", Name: "Log plan", Type: model.PlanFree,
		DurationSec: 3600, Active: true, CreatedAt: store.Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	enc, err := security.Encrypt(cfg.MasterKey, "+79153006400")
	if err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertPhoneUser("hmac-log", enc)
	if err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	grant := model.Grant{
		ID: "gr_log", Username: "g_log", PasswordHash: "x", PasswordEnc: "x",
		UserID: user.ID, PlanID: plan.ID, Kind: model.MethodCall,
		ExpiresAt: now + 600, UserAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Safari/604.1",
		CreatedAt: now,
	}
	if err := st.CreateGrant(grant); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.ApplyAccounting(model.RadiusSession{
		AcctSessionID: "acct-log", Username: grant.Username, UserID: user.ID, GrantID: grant.ID,
		MAC: "F8:AB:82:70:F0:DB", IP: "172.16.41.50", Active: false,
		InputOctets: 100, OutputOctets: 900, SessionTime: 120,
	}, store.DateIn(cfg.Location, store.Now())); err != nil {
		t.Fatal(err)
	}
	res, err := st.ListSessionLogs(store.SessionLogFilter{UserID: user.ID, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 1 || len(res.Rows) != 1 {
		t.Fatalf("rows = %d, total = %d", len(res.Rows), res.Total)
	}
	row := res.Rows[0]
	if row.UserAgent == "" || row.PlanName != "Log plan" || row.OutputOctets != 900 || row.InputOctets != 100 {
		t.Fatalf("row = %+v", row)
	}
	if res.TotalOut != 900 || res.TotalIn != 100 || res.TotalTime != 120 {
		t.Fatalf("totals = %+v", res)
	}
	if got := deviceName(row.UserAgent); got != "iPhone 18.0 · Safari" {
		t.Fatalf("deviceName = %q", got)
	}
	if got := deviceName("Mozilla/5.0 (Linux; Android 15; 22081212UG Build/AQ3A.250226.002; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/157.0.8103.50 Mobile Safari/537.36"); got != "Android 15 · 22081212UG · Chrome 157 · WebView" {
		t.Fatalf("android deviceName = %q", got)
	}
}

func TestSMSCannotBeEnabled(t *testing.T) {
	srv, st, _ := testServer(t)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	post := func(path string, form url.Values) *http.Response {
		t.Helper()
		resp, err := client.PostForm(ts.URL+path, form)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp
	}
	read := func(resp *http.Response) string {
		t.Helper()
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}

	resp := post("/setup", url.Values{
		"login": {"admin"}, "password": {"SuperSecretPass123"}, "password2": {"SuperSecretPass123"},
		"site_name": {"Test WiFi"}, "timezone": {"UTC"}, "currency": {"RUB"},
		"portal_base_url": {"http://portal.test"}, "radius_secret": {"radius-test-secret"},
	})
	_ = read(resp)
	resp = post("/login", url.Values{"login": {"admin"}, "password": {"SuperSecretPass123"}})
	_ = read(resp)

	resp, err := client.Get(ts.URL + "/settings")
	if err != nil {
		t.Fatal(err)
	}
	body := read(resp)
	if strings.Contains(strings.ToLower(body), "sms") {
		t.Fatal("settings page still exposes SMS")
	}
	if strings.Contains(body, "auth_fallback") || strings.Contains(body, "Резервный способ") {
		t.Fatal("settings page still exposes the fallback auth method")
	}
	if !strings.Contains(body, `name="age_confirm_text"`) || !strings.Contains(body, `name="data_consent_text"`) {
		t.Fatal("consent text fields are missing from settings")
	}
	if !strings.Contains(body, `name="data_consent_full_text"`) {
		t.Fatal("full consent text field is missing from settings")
	}
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)
	if len(csrf) != 2 {
		t.Fatal("csrf token not found")
	}
	resp = post("/settings", url.Values{
		"csrf": {csrf[1]}, "site_name": {"Test WiFi"}, "timezone": {"UTC"},
		"portal_session_days": {"14"}, "log_retention_days": {"365"},
		"idle_timeout_minutes": {"60"}, "idle_traffic_threshold_kb": {"4"},
		"hotspot_idle_timeout_minutes": {"0"}, "dhcp_lease_minutes": {"480"},
		"radius_interim_seconds": {"10"}, "portal_base_url": {"http://portal.test"},
		"redirect_url": {"https://MikroSpot.ru"}, "auth_primary": {"sms"},
		"auth_fallback": {"sms"}, "sms_enabled": {"on"}, "block_random_mac": {"on"},
		"age_confirm_text":  {"Мне есть 18 лет"},
		"data_consent_text": {"Согласен на сбор и хранение данных"},
	})
	_ = read(resp)
	if got := st.GetSetting(model.SettingSMSEnabled); got != "false" {
		t.Fatalf("sms_enabled = %q, want false", got)
	}
	if got := st.GetSetting(model.SettingAuthPrimary); got == model.MethodSMS {
		t.Fatal("SMS was saved as primary auth method")
	}
	if got := st.GetSetting(model.SettingAuthFallback); got != "none" {
		t.Fatalf("auth fallback = %q, want none", got)
	}

	resp = post("/settings/consent", url.Values{
		"csrf":                   {csrf[1]},
		"data_consent_full_text": {"ПОЛНЫЙ ТЕКСТ СОГЛАСИЯ ДЛЯ ТЕСТА"},
	})
	_ = read(resp)

	publicTS := httptest.NewServer(srv.PublicHandler())
	defer publicTS.Close()
	resp, err = client.Get(publicTS.URL + "/portal")
	if err != nil {
		t.Fatal(err)
	}
	body = read(resp)
	if !strings.Contains(body, "Мне есть 18 лет") || !strings.Contains(body, "Согласен на сбор и хранение данных") {
		t.Fatal("custom consent texts were not rendered on the portal")
	}
	if !strings.Contains(body, `id="age18"`) || !strings.Contains(body, `id="consent"`) {
		t.Fatal("required consent checkboxes are missing on the portal")
	}
	if !strings.Contains(body, `href="/consent"`) {
		t.Fatal("consent page link is missing on the portal")
	}
	resp, err = client.Get(publicTS.URL + "/consent")
	if err != nil {
		t.Fatal(err)
	}
	body = read(resp)
	if !strings.Contains(body, "ПОЛНЫЙ ТЕКСТ СОГЛАСИЯ ДЛЯ ТЕСТА") {
		t.Fatal("custom full consent text was not rendered")
	}

	resp, err = client.Get(ts.URL + "/sms")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("/sms status = %d, want 404", resp.StatusCode)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/start", strings.NewReader(`{"phone":"+79000000000","method":"sms","age18":true,"consent":true}`))
	srv.PublicHandler().ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("SMS auth start was accepted")
	}
}

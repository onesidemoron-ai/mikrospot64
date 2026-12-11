package auth

import (
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"hotspot/internal/config"
	"hotspot/internal/model"
	"hotspot/internal/security"
	"hotspot/internal/sms"
	"hotspot/internal/store"
)

func testService(t *testing.T) (*Service, *store.Store, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	st, err := store.Open(dir+"/auth.db", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := &config.Config{
		SiteName:            "Test",
		Currency:            "RUB",
		Location:            time.UTC,
		MasterKey:           key,
		AuthPrimary:         model.MethodCall,
		AuthFallback:        model.MethodSMS,
		SMSDefaultCountry:   "RU",
		SMSAllowedCountries: []string{"RU"},
		OTPTTL:              5 * time.Minute,
		OTPResend:           time.Minute,
		OTPMaxAttempts:      5,
		GrantTTL:            2 * time.Minute,
		CallTTL:             2 * time.Minute,
		SIPEnabled:          true,
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	smsSvc := sms.New(st, cfg, log)
	svc := New(st, cfg, smsSvc, log)
	return svc, st, cfg
}
func TestFreePlanRenewedButPaidNot(t *testing.T) {
	svc, st, _ := testService(t)
	free, err := st.GetPlanByCode("free")
	if err != nil {
		t.Fatal(err)
	}
	free.ReuseIntervalMin = 0
	if err := st.UpdatePlan(free); err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	user, err := st.UpsertPhoneUser("hmac-renew", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user.ID, PlanID: free.ID, StartsAt: now - 7200, EndsAt: now - 3600,
		TrafficLeft: 0, TrafficQuota: free.TrafficBytes, Active: false,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.IssueGrantForUser(user.ID); err != ErrReauthDenied {
		t.Fatalf("default free plan must deny reauthorization, got %v", err)
	}
	free.DenyReauth = false
	if err := st.UpdatePlan(free); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.IssueGrantForUser(user.ID); err != nil {
		t.Fatalf("free plan after history must be renewed: %v", err)
	}
	if _, err := st.GetActiveEntitlement(user.ID); err != nil {
		t.Fatalf("free plan entitlement was not created: %v", err)
	}

	paid := model.Plan{
		ID: "p_paid_test", Code: "paid-test", Name: "Paid test", Type: model.PlanPaid,
		PriceMinor: 10000, DurationSec: 86400, TrafficBytes: 1 << 30, DenyReauth: true, Active: true, CreatedAt: now,
	}
	if err := st.InsertPlan(paid); err != nil {
		t.Fatal(err)
	}
	user2, err := st.UpsertPhoneUser("hmac-paid", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user2.ID, PlanID: paid.ID, StartsAt: now - 7200, EndsAt: now - 3600,
		TrafficLeft: 0, TrafficQuota: paid.TrafficBytes, Active: false,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.createGrant(user2.ID, paid, model.MethodManual, false); !errors.Is(err, ErrReauthDenied) {
		t.Fatalf("paid plan with DenyReauth must not be silently reissued, got %v", err)
	}
}

func TestNextDailyReset(t *testing.T) {
	loc := time.FixedZone("MSK", 3*3600)
	before := time.Date(2026, 11, 19, 18, 0, 0, 0, loc).Unix()
	got := nextDailyReset(before, loc, 18*60+50)
	want := time.Date(2026, 11, 19, 18, 50, 0, 0, loc).Unix()
	if got != want {
		t.Fatalf("next reset before boundary = %d, want %d", got, want)
	}
	after := time.Date(2026, 11, 19, 19, 0, 0, 0, loc).Unix()
	got = nextDailyReset(after, loc, 18*60+50)
	want = time.Date(2026, 11, 20, 18, 50, 0, 0, loc).Unix()
	if got != want {
		t.Fatalf("next reset after boundary = %d, want %d", got, want)
	}
}

func TestChangeUserPlanProrates(t *testing.T) {
	svc, st, _ := testService(t)
	now := store.Now()
	first := model.Plan{
		ID: "p_first", Code: "first", Name: "First", Type: model.PlanPaid,
		DurationSec: 1200, TrafficBytes: 1000, SpeedDownKbps: 1000, SpeedUpKbps: 1000,
		Active: true, CreatedAt: now,
	}
	second := model.Plan{
		ID: "p_second", Code: "second", Name: "Second", Type: model.PlanPaid,
		DurationSec: 1200, TrafficBytes: 800, SpeedDownKbps: 2000, SpeedUpKbps: 2000,
		Active: true, CreatedAt: now,
	}
	if err := st.InsertPlan(first); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertPlan(second); err != nil {
		t.Fatal(err)
	}
	u, err := st.UpsertPhoneUser("plan-change-user", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: u.ID, PlanID: first.ID, StartsAt: now - 600, EndsAt: now + 600,
		TrafficLeft: 700, TrafficQuota: 1000, SpeedDownKbps: 1000, SpeedUpKbps: 1000, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ChangeUserPlan(u.ID, second.ID); err != nil {
		t.Fatal(err)
	}
	ent, err := st.GetActiveEntitlement(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ent.TrafficLeft != 500 {
		t.Fatalf("traffic left = %d, want 500", ent.TrafficLeft)
	}
	if ent.EndsAt < store.Now()+590 || ent.EndsAt > store.Now()+610 {
		t.Fatalf("ends at = %d, want about +600", ent.EndsAt-store.Now())
	}
}

func TestVoucherLoginAndCouponTime(t *testing.T) {
	svc, st, cfg := testService(t)
	plan, err := st.GetPlanByCode("voucher")
	if err != nil {
		t.Fatal(err)
	}
	voucher := model.Voucher{
		ID: "v_1", Login: "guest-1", PasswordHash: security.HashSecret("secret-pass"),
		PlanID: plan.ID, Status: model.StateActive, MaxUses: 1,
	}
	if err := st.CreateVoucherBatch(model.VoucherBatch{Name: "test", PlanID: plan.ID, Count: 1}, []model.Voucher{voucher}); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.VoucherLogin("guest-1", "wrong", ""); err != ErrVoucherInvalid {
		t.Fatalf("wrong password error = %v", err)
	}
	grant, err := svc.VoucherLogin("guest-1", "secret-pass", "")
	if err != nil {
		t.Fatalf("voucher login: %v", err)
	}
	cred, err := svc.CredentialsForGrant(grant)
	if err != nil || cred.Username == "" || cred.Password == "" {
		t.Fatalf("credentials: %+v, %v", cred, err)
	}
	if _, err := svc.SessionInfo(grant.ID); err != nil {
		t.Fatalf("session info: %v", err)
	}
	if u, err := st.FindUser(grant.Username, ""); err != nil || u.ID != grant.UserID {
		t.Fatalf("find user by grant username: %+v, %v", u, err)
	}

	code := "CPN-TIME-1"
	coupon := model.Coupon{
		ID: "c_1", CodeHMAC: security.HMAC(cfg.MasterKey, code), CodeHash: security.HashSecret(code),
		Type: model.CouponTime, Value: 600, MaxUses: 1,
	}
	if err := st.CreateCouponBatch(model.CouponBatch{Name: "coupons", Type: model.CouponTime, Value: 600, Count: 1}, []model.Coupon{coupon}); err != nil {
		t.Fatal(err)
	}
	before, err := st.GetActiveEntitlement(grant.UserID)
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.RedeemCoupon(grant.UserID, code, "")
	if err != nil {
		t.Fatalf("redeem coupon: %v", err)
	}
	if result == "" {
		t.Fatal("empty coupon result")
	}
	after, err := st.GetActiveEntitlement(grant.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if after.EndsAt < before.EndsAt+590 || after.EndsAt > before.EndsAt+610 {
		t.Fatalf("coupon extended time by %d sec, want about 600", after.EndsAt-before.EndsAt)
	}
	if _, err := svc.RedeemCoupon(grant.UserID, code, ""); err != ErrCouponInvalid {
		t.Fatalf("reused coupon error = %v", err)
	}
}

func TestNormalizeCouponCode(t *testing.T) {
	cases := map[string]string{
		"abc-def-ghi":           "ABC-DEF-GHI",
		"abcdefghi":             "ABC-DEF-GHI",
		"abc def ghi":           "ABC-DEF-GHI",
		"phd\u2013mj5\u2013y5h": "PHD-MJ5-Y5H",
		"РНD-МJ5-У5Н":           "PHD-MJ5-Y5H",
		"CPN-ABCDEFGH-12345678": "CPN-ABCDEFGH-12345678",
	}
	for in, want := range cases {
		if got := normalizeCouponCode(in); got != want {
			t.Fatalf("normalizeCouponCode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestComboCouponAppliesTimeAndSpeed(t *testing.T) {
	svc, st, cfg := testService(t)
	plan, err := st.GetPlanByCode("voucher")
	if err != nil {
		t.Fatal(err)
	}
	voucher := model.Voucher{
		ID: "v_combo", Login: "combo-guest", PasswordHash: security.HashSecret("combo-pass"),
		PlanID: plan.ID, Status: model.StateActive, MaxUses: 1,
	}
	if err := st.CreateVoucherBatch(model.VoucherBatch{Name: "combo", PlanID: plan.ID, Count: 1}, []model.Voucher{voucher}); err != nil {
		t.Fatal(err)
	}
	grant, err := svc.VoucherLogin("combo-guest", "combo-pass", "")
	if err != nil {
		t.Fatal(err)
	}
	before, err := st.GetActiveEntitlement(grant.UserID)
	if err != nil {
		t.Fatal(err)
	}

	code := "CPN-COMBO-12345678"
	coupon := model.Coupon{
		ID: "c_combo", CodeHMAC: security.HMAC(cfg.MasterKey, code), CodeHash: security.HashSecret(code),
		Type: model.CouponCombo, AddTimeSec: 8 * 3600, SpeedDownKbps: 2048, SpeedUpKbps: 2048,
		MaxUses: 1,
	}
	if err := st.CreateCouponBatch(model.CouponBatch{Name: "combo", Type: model.CouponCombo, Count: 1}, []model.Coupon{coupon}); err != nil {
		t.Fatal(err)
	}
	result, err := svc.RedeemCoupon(grant.UserID, code, "")
	if err != nil {
		t.Fatalf("redeem combo coupon: %v", err)
	}
	after, err := st.GetActiveEntitlement(grant.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if after.EndsAt < before.EndsAt+8*3600-10 || after.EndsAt > before.EndsAt+8*3600+10 {
		t.Fatalf("combo extended time by %d sec, want about 8h", after.EndsAt-before.EndsAt)
	}
	if after.SpeedDownKbps != 2048 || after.SpeedUpKbps != 2048 {
		t.Fatalf("combo speed = %d/%d, want 2048/2048", after.SpeedDownKbps, after.SpeedUpKbps)
	}
	if !strings.Contains(result, "скорость") {
		t.Fatalf("combo result does not mention speed: %q", result)
	}
}

func TestCouponSpeedOverridesPostLimit(t *testing.T) {
	svc, st, cfg := testService(t)
	plan, err := st.GetPlanByCode("voucher")
	if err != nil {
		t.Fatal(err)
	}
	voucher := model.Voucher{
		ID: "v_speed", Login: "speed-guest", PasswordHash: security.HashSecret("speed-pass"),
		PlanID: plan.ID, Status: model.StateActive, MaxUses: 1,
	}
	if err := st.CreateVoucherBatch(model.VoucherBatch{Name: "speed", PlanID: plan.ID, Count: 1}, []model.Voucher{voucher}); err != nil {
		t.Fatal(err)
	}
	grant, err := svc.VoucherLogin("speed-guest", "speed-pass", "")
	if err != nil {
		t.Fatal(err)
	}
	ent, err := st.GetActiveEntitlement(grant.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetEntitlementThrottled(ent.ID, 4096, 4096); err != nil {
		t.Fatal(err)
	}
	code := "CPN-SPEED-12345678"
	coupon := model.Coupon{
		ID: "c_speed", CodeHMAC: security.HMAC(cfg.MasterKey, code), CodeHash: security.HashSecret(code),
		Type: model.CouponSpeed, Value: 1000, MaxUses: 1,
	}
	if err := st.CreateCouponBatch(model.CouponBatch{Name: "speed", Type: model.CouponSpeed, Value: 1000, Count: 1}, []model.Coupon{coupon}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RedeemCoupon(grant.UserID, code, ""); err != nil {
		t.Fatalf("redeem speed coupon: %v", err)
	}
	ent, err = st.GetActiveEntitlement(grant.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if !ent.CouponSpeed || ent.ManualSpeedDn != 1000 || ent.ManualSpeedUp != 1000 {
		t.Fatalf("coupon speed not stored: %+v", ent)
	}
	if down, up := ent.EffectiveSpeeds(plan); down != 1000 || up != 1000 {
		t.Fatalf("effective speed = %d/%d, want coupon 1000/1000", down, up)
	}
}

func TestExpiredFreePlanKeepsOriginalPlan(t *testing.T) {
	svc, st, _ := testService(t)
	now := store.Now()

	worker := model.Plan{
		ID: "p_worker", Code: "worker", Name: "Работник", Type: model.PlanFree,
		DurationSec: 3600, TrafficBytes: 100 << 20, Active: true, CreatedAt: now,
	}
	long := model.Plan{
		ID: "p_14d", Code: "14d", Name: "14 дней", Type: model.PlanFree,
		DurationSec: 14 * 86400, TrafficBytes: 1 << 30,
		SpeedDownKbps: 10240, SpeedUpKbps: 10240,
		ThrottleDownKbps: 4096, ThrottleUpKbps: 4096, Active: true, CreatedAt: now,
	}
	for _, p := range []model.Plan{worker, long} {
		if err := st.InsertPlan(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetSetting(model.SettingDefaultPlan, worker.ID); err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertPhoneUser("hmac-original-plan", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user.ID, PlanID: long.ID, StartsAt: now - 15*86400, EndsAt: now - 3600,
		TrafficLeft: 100, TrafficQuota: long.TrafficBytes, Active: false,
	}); err != nil {
		t.Fatal(err)
	}

	grant, err := svc.createGrant(user.ID, worker, model.MethodCall, false)
	if err != nil {
		t.Fatal(err)
	}
	if grant.PlanID != long.ID {
		t.Fatalf("grant plan = %s, want original %s", grant.PlanID, long.ID)
	}
	ent, err := st.GetActiveEntitlement(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ent.PlanID != long.ID {
		t.Fatalf("entitlement plan = %s, want original %s", ent.PlanID, long.ID)
	}
}

func TestReuseIntervalOverridesDenyReauth(t *testing.T) {
	svc, st, _ := testService(t)
	now := store.Now()
	plan := model.Plan{
		ID: "p_reuse_deny", Code: "reuse-deny", Name: "Reuse with deny", Type: model.PlanPaid,
		DurationSec: 3600, TrafficBytes: 1 << 30, DenyReauth: true,
		ReuseIntervalMin: 1, Active: true, CreatedAt: now,
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertPhoneUser("hmac-reuse-deny", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user.ID, PlanID: plan.ID, StartsAt: now - 7200, EndsAt: now - 3600,
		EndedAt: now - 3600, TrafficLeft: 0, TrafficQuota: plan.TrafficBytes, Active: false,
	}); err != nil {
		t.Fatal(err)
	}
	grant, err := svc.createGrant(user.ID, plan, model.MethodCall, false)
	if err != nil {
		t.Fatalf("reuse interval must override DenyReauth: %v", err)
	}
	if grant.PlanID != plan.ID {
		t.Fatalf("grant plan = %s, want %s", grant.PlanID, plan.ID)
	}
}

func TestExpiredVoucherPlanWithDenyReauthIsNotRenewed(t *testing.T) {
	svc, st, _ := testService(t)
	now := store.Now()

	worker := model.Plan{
		ID: "p_worker2", Code: "worker2", Name: "Работник", Type: model.PlanFree,
		DurationSec: 3600, TrafficBytes: 100 << 20, Active: true, CreatedAt: now,
	}
	voucher := model.Plan{
		ID: "p_v14", Code: "v14", Name: "14 дней ваучер", Type: model.PlanVoucher,
		DurationSec: 14 * 86400, TrafficBytes: 1 << 30, DenyReauth: true, Active: true, CreatedAt: now,
	}
	for _, p := range []model.Plan{worker, voucher} {
		if err := st.InsertPlan(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetSetting(model.SettingDefaultPlan, worker.ID); err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertPhoneUser("hmac-voucher-plan", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user.ID, PlanID: voucher.ID, StartsAt: now - 15*86400, EndsAt: now - 3600,
		TrafficLeft: 0, TrafficQuota: voucher.TrafficBytes, Active: false,
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.createGrant(user.ID, worker, model.MethodCall, false); !errors.Is(err, ErrReauthDenied) {
		t.Fatalf("expired voucher with DenyReauth must not renew, got %v", err)
	}
}

func TestExpiredPaidPlanRenewsWhenDenyReauthOff(t *testing.T) {
	svc, st, _ := testService(t)
	now := store.Now()

	worker := model.Plan{
		ID: "p_worker3", Code: "worker3", Name: "Работник", Type: model.PlanFree,
		DurationSec: 3600, TrafficBytes: 100 << 20, Active: true, CreatedAt: now,
	}
	paid := model.Plan{
		ID: "p_paid14", Code: "paid14", Name: "Отдых 14", Type: model.PlanPaid,
		DurationSec: 14 * 86400, TrafficBytes: 10 << 30, DenyReauth: false, Active: true, CreatedAt: now,
	}
	for _, p := range []model.Plan{worker, paid} {
		if err := st.InsertPlan(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetSetting(model.SettingDefaultPlan, worker.ID); err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertPhoneUser("hmac-paid-repeat", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user.ID, PlanID: paid.ID, StartsAt: now - 15*86400, EndsAt: now - 3600,
		TrafficLeft: 0, TrafficQuota: paid.TrafficBytes, Active: false,
	}); err != nil {
		t.Fatal(err)
	}

	info, err := svc.SessionInfoForUser(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Ended || info.DenyReauth {
		t.Fatalf("ended plan with DenyReauth off must allow reauth: %+v", info)
	}
	if info.CanReuse {
		t.Fatal("one-click reuse must require a configured reuse interval")
	}

	grant, err := svc.createGrant(user.ID, worker, model.MethodCall, false)
	if err != nil {
		t.Fatal(err)
	}
	if grant.PlanID != paid.ID {
		t.Fatalf("grant plan = %s, want original paid plan %s", grant.PlanID, paid.ID)
	}
	ent, err := st.GetActiveEntitlement(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ent.PlanID != paid.ID {
		t.Fatalf("entitlement plan = %s, want %s", ent.PlanID, paid.ID)
	}
}

func TestCompleteCallConcurrentIsIdempotent(t *testing.T) {
	svc, st, _ := testService(t)
	if _, err := st.CreateTrunk(model.SIPTrunk{
		Name: "operator", Host: "sip.example.ru", Port: 5060, Transport: "udp",
		RegistrationMode: "ip", DID: "+74950000000", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	call, err := svc.StartCall("+79001234567", "10.0.0.1", "")
	if err != nil {
		t.Fatal(err)
	}
	const workers = 6
	ids := make([]string, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			g, err := svc.CompleteCall(call, "call-concurrent", "+79001234567")
			ids[i], errs[i] = g.ID, err
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d: %v", i, err)
		}
		if ids[i] != ids[0] {
			t.Fatalf("different grants: %q and %q", ids[0], ids[i])
		}
	}
	user, err := st.GetUserByPhoneHMAC(call.PhoneHMAC)
	if err != nil {
		t.Fatal(err)
	}
	if n := st.CountActiveGrants(user.ID); n != 1 {
		t.Fatalf("active grants = %d, want 1", n)
	}
	var entitlements int
	if err := st.DB().QueryRow(`SELECT COUNT(1) FROM entitlements WHERE user_id = ? AND active = 1`, user.ID).Scan(&entitlements); err != nil {
		t.Fatal(err)
	}
	if entitlements != 1 {
		t.Fatalf("active entitlements = %d, want 1", entitlements)
	}
}

func TestStartCallRequiresTrunk(t *testing.T) {
	svc, st, cfg := testService(t)
	if _, err := svc.StartCall("+79001234567", "10.0.0.1", ""); err != ErrNoTrunk {
		t.Fatalf("no trunk error = %v", err)
	}
	if _, err := st.CreateTrunk(model.SIPTrunk{
		Name: "operator", Host: "sip.example.ru", Port: 5060, Transport: "udp",
		RegistrationMode: "ip", DID: "+74950000000", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	call, err := svc.StartCall("8 900 123-45-67", "10.0.0.1", "mac")
	if err != nil {
		t.Fatalf("start call: %v", err)
	}
	if call.PhoneEnc == "" || call.Status != model.StatusPending {
		t.Fatalf("call request: %+v", call)
	}
	status, err := svc.StatusForCall(call.ID)
	if err != nil || status.Method != model.MethodCall {
		t.Fatalf("status: %+v, %v", status, err)
	}
	cfg.SIPEnabled = false
	if _, err := svc.StartCall("+79001234567", "", ""); err != ErrNoTrunk {
		t.Fatalf("disabled sip error = %v", err)
	}
}

func TestInvalidPhone(t *testing.T) {
	svc, _, _ := testService(t)
	if _, err := svc.StartCall("123", "", ""); err != ErrInvalidPhone {
		t.Fatalf("invalid phone error = %v", err)
	}
}

func TestDefaultPlanSetting(t *testing.T) {
	svc, st, _ := testService(t)
	day, err := st.GetPlanByCode("voucher-3d")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(model.SettingDefaultPlan, day.ID); err != nil {
		t.Fatal(err)
	}
	got, err := svc.defaultPlan()
	if err != nil || got.ID != day.ID {
		t.Fatalf("default plan = %+v, %v", got, err)
	}
	if err := st.SetSetting(model.SettingDefaultPlan, "missing"); err != nil {
		t.Fatal(err)
	}
	got, err = svc.defaultPlan()
	if err != nil || got.ID == "missing" {
		t.Fatalf("fallback plan = %+v, %v", got, err)
	}
}

func TestStartSMSWithoutGatewayKeepsCodePending(t *testing.T) {
	svc, st, _ := testService(t)
	req, err := svc.StartSMS("+79001234567", "10.5.50.2", "mac", "http://10.5.50.1/login")
	if err != nil {
		t.Fatalf("start sms without gateway: %v", err)
	}
	if req.Status != model.StatusPending {
		t.Fatalf("request status = %q, want pending", req.Status)
	}
	rows, err := st.ListSMSLog(5)
	if err != nil || len(rows) == 0 {
		t.Fatalf("sms log: %d, %v", len(rows), err)
	}
	if rows[0].Template != "otp" || rows[0].Text == "" || rows[0].Status != "failed" {
		t.Fatalf("otp log row: %+v", rows[0])
	}
}

func TestManualApprovalWithoutSMSOrSIP(t *testing.T) {
	svc, st, _ := testService(t)
	req, err := svc.StartManual("8 900 123-45-67", "10.5.50.2", "mac", "http://10.5.50.1/login")
	if err != nil {
		t.Fatalf("start manual: %v", err)
	}
	if req.Method != model.MethodManual || req.Status != model.StatusPending {
		t.Fatalf("manual request: %+v", req)
	}
	pending, err := st.ListPendingAuthRequests(10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending list: %d, %v", len(pending), err)
	}
	grant, err := svc.ApproveAuthRequest(req.ID, "")
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	cred, err := svc.CredentialsForGrant(grant)
	if err != nil || cred.Username == "" || cred.Password == "" {
		t.Fatalf("credentials: %+v, %v", cred, err)
	}
	stored, err := st.GetAuthRequest(req.ID)
	if err != nil || stored.Status != model.StatusVerified || stored.GrantID != grant.ID {
		t.Fatalf("approved request: %+v, %v", stored, err)
	}
	status, err := svc.StatusForSMS(req.ID)
	if err != nil || status.Status != model.StatusVerified || status.Grant == nil {
		t.Fatalf("portal status: %+v, %v", status, err)
	}
	if err := svc.RejectAuthRequest(req.ID); err != nil {
		t.Fatal(err)
	}
}

func TestPlanReuseCooldown(t *testing.T) {
	svc, st, _ := testService(t)
	plan := model.Plan{
		ID: "p_reuse", Code: "reuse", Name: "15 минут по расписанию",
		Type: model.PlanFree, Currency: "RUB", DurationSec: 15 * 60,
		TrafficBytes: 1 << 30, ReuseIntervalMin: 60, DenyReauth: true,
		Active: true, CreatedAt: store.Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	now := store.Now()

	// Ten minutes after the access ended the hourly reuse is still blocked.
	waiting, err := st.UpsertPhoneUser("hmac-reuse-wait", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: waiting.ID, PlanID: plan.ID, StartsAt: now - 1500,
		EndsAt: now - 600, EndedAt: now - 600, TrafficLeft: 0,
		TrafficQuota: plan.TrafficBytes, Active: false,
	}); err != nil {
		t.Fatal(err)
	}
	_, err = svc.IssueGrantForUser(waiting.ID)
	var cooldown *ReuseCooldownError
	if !errors.As(err, &cooldown) {
		t.Fatalf("expected reuse cooldown, got %v", err)
	}
	if cooldown.Until != now-600+3600 {
		t.Fatalf("cooldown until = %d, want %d", cooldown.Until, now-600+3600)
	}

	// Once the hour has passed the same plan is issued again with a fresh
	// allowance, even though the plan denies reauthorization.
	ready, err := st.UpsertPhoneUser("hmac-reuse-ready", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: ready.ID, PlanID: plan.ID, StartsAt: now - 7200,
		EndsAt: now - 7200, EndedAt: now - 7200, TrafficLeft: 0,
		TrafficQuota: plan.TrafficBytes, Active: false,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.IssueGrantForUser(ready.ID); err != nil {
		t.Fatalf("reuse after cooldown: %v", err)
	}
	ent, err := st.GetActiveEntitlement(ready.ID)
	if err != nil {
		t.Fatalf("new entitlement: %v", err)
	}
	if ent.PlanID != plan.ID || ent.TrafficLeft != plan.TrafficBytes {
		t.Fatalf("reissued entitlement = %+v", ent)
	}
	if ent.EndsAt < store.Now()+plan.DurationSec-60 {
		t.Fatalf("reissued duration ends too early: %d", ent.EndsAt)
	}

	// Revoked access must never be restored by the reuse schedule.
	revoked, err := st.UpsertPhoneUser("hmac-reuse-revoked", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: revoked.ID, PlanID: plan.ID, StartsAt: now - 7200,
		EndsAt: now - 7200, EndedAt: now - 7200, RevokedAt: now - 100,
		TrafficLeft: 0, TrafficQuota: plan.TrafficBytes, Active: false,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.IssueGrantForUser(revoked.ID); !errors.Is(err, ErrReauthDenied) {
		t.Fatalf("revoked reuse = %v, want ErrReauthDenied", err)
	}
}

func TestRevokeUserAccess(t *testing.T) {
	svc, st, _ := testService(t)
	req, err := svc.StartManual("+79001234567", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	grant, err := svc.ApproveAuthRequest(req.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetActiveEntitlement(grant.UserID); err != nil {
		t.Fatal("entitlement missing before revoke")
	}
	if err := st.RevokeUserAccess(grant.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetActiveEntitlement(grant.UserID); err == nil {
		t.Fatal("entitlement still active after revoke")
	}
	got, err := st.GetGrant(grant.ID)
	if err != nil || got.ExpiresAt > store.Now() {
		t.Fatalf("grant not expired: %+v, %v", got, err)
	}
}

func TestCouponFormatting(t *testing.T) {
	if got := humanBytes(102400 * 1024); got != "100,0 МБ" {
		t.Fatalf("humanBytes = %q", got)
	}
	if got := humanDuration(5400); got != "1 ч 30 мин" {
		t.Fatalf("humanDuration = %q", got)
	}
	if got := humanMoney(50000, "RUB"); got != "500,00 RUB" {
		t.Fatalf("humanMoney = %q", got)
	}
}

func TestPhoneReauthReusesQuotaAndDeniesAfterExhaustion(t *testing.T) {
	svc, st, _ := testService(t)
	req, err := svc.StartManual("+79001234567", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	grant, err := svc.ApproveAuthRequest(req.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	first, err := st.GetActiveEntitlement(grant.UserID)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := st.GetPlan(first.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	plan.DenyReauth = false
	plan.ReuseIntervalMin = 0
	if err := st.UpdatePlan(plan); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.createGrant(grant.UserID, plan, model.MethodSMS, false); err != nil {
		t.Fatalf("reuse active entitlement: %v", err)
	}
	again, err := st.GetActiveEntitlement(grant.UserID)
	if err != nil || again.ID != first.ID {
		t.Fatalf("entitlement was replaced: %+v, %v", again, err)
	}
	if err := st.DeactivateEntitlement(first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.createGrant(grant.UserID, plan, model.MethodManual, false); !errors.Is(err, ErrNoActivePlan) {
		t.Fatalf("expected ErrNoActivePlan after exhaustion, got %v", err)
	}
}

func TestTrafficExhaustionDeniesNewGrant(t *testing.T) {
	svc, st, _ := testService(t)
	planNoThrottle := model.Plan{
		ID: "p_no_throttle", Code: "no-throttle", Name: "No throttle",
		Type: model.PlanFree, DurationSec: 3600, TrafficBytes: 100,
		SpeedDownKbps: 1024, SpeedUpKbps: 1024, Active: true,
	}
	if err := st.InsertPlan(planNoThrottle); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(model.SettingDefaultPlan, planNoThrottle.ID); err != nil {
		t.Fatal(err)
	}
	req, err := svc.StartManual("+79001234567", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	grant, err := svc.ApproveAuthRequest(req.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	ent, err := st.GetActiveEntitlement(grant.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConsumeEntitlementTraffic(ent.ID, ent.TrafficLeft); err != nil {
		t.Fatal(err)
	}
	plan, err := st.GetPlan(ent.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.createGrant(grant.UserID, plan, model.MethodSMS, false); !errors.Is(err, ErrNoActivePlan) {
		t.Fatalf("expected ErrNoActivePlan, got %v", err)
	}
}

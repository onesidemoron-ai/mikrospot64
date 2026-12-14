package store

import (
	"testing"
	"time"

	"hotspot/internal/model"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(t.TempDir()+"/auth.db", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestSeedAndSettings(t *testing.T) {
	st := openTestStore(t)
	if st.SetupComplete() {
		t.Fatal("fresh store marked as configured")
	}
	if st.AdminCount() != 0 {
		t.Fatal("fresh store has admins")
	}
	plans, err := st.ListPlans(true)
	if err != nil || len(plans) < 3 {
		t.Fatalf("seeded plans: %d, %v", len(plans), err)
	}
	if err := st.SetSetting(model.SettingSetupComplete, "true"); err != nil {
		t.Fatal(err)
	}
	if !st.SetupComplete() {
		t.Fatal("setup flag not stored")
	}
}

func TestWalletCreditChargeAdjust(t *testing.T) {
	st := openTestStore(t)
	user, err := st.UpsertPhoneUser("phone-hmac", "phone-enc")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreditCoupon(user.ID, 10000, "coupon-1"); err != nil {
		t.Fatal(err)
	}
	if got := st.WalletBalance(user.ID); got != 10000 {
		t.Fatalf("balance after credit = %d", got)
	}
	if err := st.Charge(user.ID, 4000, "plan", "p1", "purchase"); err != nil {
		t.Fatal(err)
	}
	if got := st.WalletBalance(user.ID); got != 6000 {
		t.Fatalf("balance after charge = %d", got)
	}
	if err := st.Charge(user.ID, 999999, "plan", "p1", "too much"); err == nil {
		t.Fatal("overspend accepted")
	}
	if err := st.Adjust(user.ID, -1000, "admin", "correction"); err != nil {
		t.Fatal(err)
	}
	if got := st.WalletBalance(user.ID); got != 5000 {
		t.Fatalf("balance after adjust = %d", got)
	}
	if err := st.Adjust(user.ID, -999999, "admin", "too much"); err == nil {
		t.Fatal("oversized adjustment accepted")
	}
}

func TestResetDataSelective(t *testing.T) {
	st := openTestStore(t)
	plan := model.Plan{
		ID: "p_reset", Code: "reset", Name: "Reset", Type: model.PlanFree,
		DurationSec: 3600, TrafficBytes: 1 << 30, Active: true, CreatedAt: Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertPhoneUser("hmac-reset", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateEntitlement(model.Entitlement{
		ID: "en_reset", UserID: user.ID, PlanID: plan.ID, StartsAt: Now(),
		EndsAt: Now() + 3600, TrafficLeft: plan.TrafficBytes, TrafficQuota: plan.TrafficBytes, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateTrunk(model.SIPTrunk{
		Name: "trunk", Host: "sip.example", Port: 5060, Transport: "udp", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNAS(model.NAS{
		Name: "branch", NASCIDR: "172.16.40.1/32", ClientCIDR: "172.16.41.0/24",
		GatewayIP: "172.16.41.1", Enabled: true,
	}, "secret123"); err != nil {
		t.Fatal(err)
	}

	if err := st.ResetData(ResetOptions{Users: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetUser(user.ID); err == nil {
		t.Fatal("user was not deleted")
	}
	if _, err := st.GetPlan(plan.ID); err != nil {
		t.Fatal("plan must be kept when only users are deleted")
	}
	if trunks, err := st.ListTrunks(false); err != nil || len(trunks) != 1 {
		t.Fatalf("SIP trunks = %d, %v", len(trunks), err)
	}
	if nas, err := st.ListNAS(false); err != nil || len(nas) != 1 {
		t.Fatalf("NAS = %d, %v", len(nas), err)
	}

	if err := st.ResetData(ResetOptions{SIP: true}); err != nil {
		t.Fatal(err)
	}
	if trunks, err := st.ListTrunks(false); err != nil || len(trunks) != 0 {
		t.Fatalf("SIP trunks after reset = %d, %v", len(trunks), err)
	}
	if nas, err := st.ListNAS(false); err != nil || len(nas) != 1 {
		t.Fatalf("NAS after SIP reset = %d, %v", len(nas), err)
	}
}

func TestDefaultPlanSet(t *testing.T) {
	st := openTestStore(t)
	free, err := st.GetPlanByCode("free")
	if err != nil {
		t.Fatal(err)
	}
	if !free.CountActiveTime || free.ReuseIntervalMin != 1440 || !free.AdRequired || free.IdleTimeoutMin != 5 {
		t.Fatalf("free plan defaults = %+v", free)
	}
	if free.RedirectURL != "https://MikroSpot.ru" {
		t.Fatalf("free plan redirect = %q", free.RedirectURL)
	}
	if got := st.GetSetting(model.SettingRedirectURL); got != "https://MikroSpot.ru" {
		t.Fatalf("global redirect = %q", got)
	}
	if got := st.GetSetting(model.SettingAuthFallback); got != "none" {
		t.Fatalf("auth fallback = %q", got)
	}
	want := map[string]int64{
		"voucher":     86400,
		"voucher-3d":  3 * 86400,
		"voucher-7d":  7 * 86400,
		"voucher-11d": 11 * 86400,
		"voucher-14d": 14 * 86400,
		"voucher-30d": 30 * 86400,
	}
	for code, duration := range want {
		p, err := st.GetPlanByCode(code)
		if err != nil {
			t.Fatalf("%s: %v", code, err)
		}
		if p.DurationSec != duration {
			t.Fatalf("%s duration = %d, want %d", code, p.DurationSec, duration)
		}
		if p.TrafficBytes != 1<<30 || p.SpeedDownKbps != 10240 || p.SpeedUpKbps != 10240 {
			t.Fatalf("%s main limits = %+v", code, p)
		}
		if p.ThrottleBytes != 0 || p.ThrottleDownKbps != 4096 || p.ThrottleUpKbps != 4096 {
			t.Fatalf("%s throttle limits = %+v", code, p)
		}
		if p.RedirectURL != "https://MikroSpot.ru" {
			t.Fatalf("%s redirect = %q", code, p.RedirectURL)
		}
	}
}

func TestResetRecreatesDefaultPlans(t *testing.T) {
	st := openTestStore(t)
	if err := st.ResetData(ResetOptions{RecreatePlans: true}); err != nil {
		t.Fatal(err)
	}
	free, err := st.GetPlanByCode("free")
	if err != nil {
		t.Fatal(err)
	}
	if !free.CountActiveTime || free.ReuseIntervalMin != 1440 || !free.AdRequired || free.IdleTimeoutMin != 5 {
		t.Fatalf("recreated free plan = %+v", free)
	}
	if _, err := st.GetPlanByCode("voucher-30d"); err != nil {
		t.Fatalf("default plan set was not recreated: %v", err)
	}
}

func TestVoucherLifecycle(t *testing.T) {
	st := openTestStore(t)
	plan, err := st.GetPlanByCode("voucher")
	if err != nil {
		t.Fatal(err)
	}
	v := model.Voucher{
		ID: "v_test", Login: "guest-1", PasswordHash: "hash", PlanID: plan.ID,
		Status: model.StateActive, MaxUses: 1,
	}
	batch := model.VoucherBatch{Name: "test", PlanID: plan.ID, Count: 1}
	if err := st.CreateVoucherBatch(batch, []model.Voucher{v}); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetVoucherByLogin("guest-1")
	if err != nil || got.PlanID != plan.ID {
		t.Fatalf("voucher lookup: %+v, %v", got, err)
	}
	ok, err := st.ConsumeVoucherUse(got.ID)
	if err != nil || !ok {
		t.Fatalf("consume: %v, %v", ok, err)
	}
	ok, _ = st.ConsumeVoucherUse(got.ID)
	if ok {
		t.Fatal("voucher consumed twice beyond max_uses")
	}
	if err := st.RevokeVoucher(got.ID); err != nil {
		t.Fatal(err)
	}
}

func TestBackupAndIntegrity(t *testing.T) {
	st := openTestStore(t)
	path, err := st.Backup(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if path == "" {
		t.Fatal("empty backup path")
	}
	result, err := st.IntegrityCheck()
	if err != nil || result != "ok" {
		t.Fatalf("integrity = %q, %v", result, err)
	}
}

func TestAdSchedule(t *testing.T) {
	at := func(day time.Weekday, hour, min int) time.Time {
		return time.Date(2026, 12, 1, hour, min, 0, 0, time.UTC).AddDate(0, 0, int(day-time.Tuesday))
	}
	// Empty schedule always matches.
	if !adScheduled(model.Ad{}, at(time.Monday, 12, 0)) {
		t.Fatal("empty schedule must match")
	}
	// Weekday mask: Monday only.
	mon := model.Ad{DaysMask: 1}
	if !adScheduled(mon, at(time.Monday, 12, 0)) || adScheduled(mon, at(time.Tuesday, 12, 0)) {
		t.Fatal("day mask mismatch")
	}
	// Daytime window.
	day := model.Ad{StartTime: "08:00", EndTime: "11:00"}
	if !adScheduled(day, at(time.Monday, 9, 0)) || adScheduled(day, at(time.Monday, 12, 0)) {
		t.Fatal("daytime window mismatch")
	}
	// Overnight window.
	night := model.Ad{StartTime: "22:00", EndTime: "06:00"}
	if !adScheduled(night, at(time.Monday, 23, 0)) || !adScheduled(night, at(time.Monday, 5, 0)) || adScheduled(night, at(time.Monday, 12, 0)) {
		t.Fatal("overnight window mismatch")
	}
}

func TestAdLifecycle(t *testing.T) {
	st := openTestStore(t)
	slots, err := st.ListAdSlots()
	if err != nil || len(slots) == 0 {
		t.Fatalf("ad slots: %d, %v", len(slots), err)
	}
	id, err := st.CreateAd(model.Ad{
		SlotCode: "portal_top", Title: "Demo", Text: "Hello",
		TargetURL: "https://example.test", Weight: 10, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	live, err := st.ListAds("portal_top", time.Now())
	if err != nil || len(live) != 1 || live[0].Title != "Demo" {
		t.Fatalf("live ads: %+v, %v", live, err)
	}
	if err := st.SetAdEnabled(id, false); err != nil {
		t.Fatal(err)
	}
	live, _ = st.ListAds("portal_top", time.Now())
	if len(live) != 0 {
		t.Fatal("disabled ad is still served")
	}
	all, _ := st.ListAllAds()
	if len(all) != 1 || all[0].Enabled {
		t.Fatalf("all ads: %+v", all)
	}
	if err := st.DeleteAd(id); err != nil {
		t.Fatal(err)
	}
	all, _ = st.ListAllAds()
	if len(all) != 0 {
		t.Fatal("ad not deleted")
	}
}

func TestCouponCanBeRevokedAfterUse(t *testing.T) {
	st := openTestStore(t)
	c := model.Coupon{
		ID: "c_used", CodeHMAC: "hmac", CodeHash: "hash",
		Type: model.CouponBalance, Value: 1000, MaxUses: 1,
	}
	if err := st.CreateCouponBatch(model.CouponBatch{Name: "test", Type: model.CouponBalance, Value: 1000, Count: 1}, []model.Coupon{c}); err != nil {
		t.Fatal(err)
	}
	ok, err := st.ConsumeCoupon(c.ID)
	if err != nil || !ok {
		t.Fatalf("consume: %v, %v", ok, err)
	}
	if err := st.RevokeCoupon(c.ID); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetCoupon(c.ID)
	if err != nil || got.RevokedAt == 0 {
		t.Fatalf("revoked coupon: %+v, %v", got, err)
	}
	if ok, _ := st.ConsumeCoupon(c.ID); ok {
		t.Fatal("revoked coupon was consumed again")
	}
}

func TestApplyPlanLimitsProrates(t *testing.T) {
	st := openTestStore(t)
	plan := model.Plan{
		ID: "p_prorate", Code: "prorate", Name: "Prorate", Type: model.PlanPaid,
		DurationSec: 1200, TrafficBytes: 1000, SpeedDownKbps: 1000, SpeedUpKbps: 1000,
		Active: true, CreatedAt: Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	u, err := st.UpsertPhoneUser("prorate-user", "")
	if err != nil {
		t.Fatal(err)
	}
	now := Now()
	id, err := st.CreateEntitlement(model.Entitlement{
		UserID: u.ID, PlanID: plan.ID, StartsAt: now - 600, EndsAt: now + 600,
		TrafficLeft: 700, TrafficQuota: 1000, SpeedDownKbps: 1000, SpeedUpKbps: 1000, Active: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	plan.TrafficBytes = 800
	if err := st.UpdatePlan(plan); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyPlanLimits(id, plan, now); err != nil {
		t.Fatal(err)
	}
	ent, err := st.GetActiveEntitlement(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ent.TrafficLeft != 500 {
		t.Fatalf("traffic left = %d, want 500 (800 - 300 used)", ent.TrafficLeft)
	}
	if ent.EndsAt < now+590 || ent.EndsAt > now+610 {
		t.Fatalf("ends at = %d, want about %d", ent.EndsAt, now+600)
	}
	if ent.PlanTraffic != 800 || ent.PlanDuration != 1200 {
		t.Fatalf("plan snapshot = %d/%d", ent.PlanDuration, ent.PlanTraffic)
	}
}

func TestSyncPlanLimitsUpdatesThrottled(t *testing.T) {
	st := openTestStore(t)
	plan := model.Plan{
		ID: "p_sync", Code: "sync", Name: "Sync", Type: model.PlanPaid,
		DurationSec: 3600, TrafficBytes: 1000, SpeedDownKbps: 30_000, SpeedUpKbps: 30_000,
		ThrottleDownKbps: 1000, ThrottleUpKbps: 1000, Active: true, CreatedAt: Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	u, err := st.UpsertPhoneUser("sync-user", "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateEntitlement(model.Entitlement{
		UserID: u.ID, PlanID: plan.ID, StartsAt: Now(), EndsAt: Now() + 3600,
		TrafficLeft: 100, TrafficQuota: 100, SpeedDownKbps: 1000, SpeedUpKbps: 1000,
		Throttled: true, Active: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	plan.ThrottleDownKbps, plan.ThrottleUpKbps = 2000, 2000
	if err := st.SyncPlanLimits(plan); err != nil {
		t.Fatal(err)
	}
	ent, err := st.GetActiveEntitlement(u.ID)
	if err != nil || ent.SpeedDownKbps != 2000 || ent.SpeedUpKbps != 2000 {
		t.Fatalf("throttled speed not synced: %+v, %v", ent, err)
	}
	if err := st.SetEntitlementManualSpeed(id, 5000, 5000); err != nil {
		t.Fatal(err)
	}
	plan.ThrottleDownKbps, plan.ThrottleUpKbps = 3000, 3000
	if err := st.SyncPlanLimits(plan); err != nil {
		t.Fatal(err)
	}
	ent, _ = st.GetActiveEntitlement(u.ID)
	if ent.SpeedDownKbps != 5000 {
		t.Fatalf("manual speed was overwritten: %+v", ent)
	}
}

func TestDailyTrafficResetSkipsExpired(t *testing.T) {
	st := openTestStore(t)
	plan := model.Plan{
		ID: "p_expired", Code: "expired", Name: "Expired", Type: model.PlanPaid,
		TrafficBytes: 1000, DailyReset: true, ResetMinute: 0, Active: true,
		CreatedAt: Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	u, err := st.UpsertPhoneUser("expired-reset-user", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: u.ID, PlanID: plan.ID, StartsAt: Now() - 7200, EndsAt: Now() - 3600,
		TrafficLeft: 0, TrafficQuota: 1000, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	n, err := st.ResetDailyTraffic(Now(), time.UTC)
	if err != nil || n != 0 {
		t.Fatalf("expired entitlement must not be reset: %d, %v", n, err)
	}
}

func TestDeactivateEntitlementRecordsEndedAt(t *testing.T) {
	st := openTestStore(t)
	plan := model.Plan{
		ID: "p_end", Code: "end", Name: "End", Type: model.PlanFree,
		DurationSec: 900, TrafficBytes: 1000, Active: true, CreatedAt: Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	u, err := st.UpsertPhoneUser("ended-at-user", "")
	if err != nil {
		t.Fatal(err)
	}
	now := Now()
	id, err := st.CreateEntitlement(model.Entitlement{
		UserID: u.ID, PlanID: plan.ID, StartsAt: now - 600, EndsAt: now + 300,
		TrafficLeft: 0, TrafficQuota: plan.TrafficBytes, Active: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DeactivateEntitlement(id); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetLastEntitlement(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Active || got.EndedAt < now-5 || got.EndedAt > Now()+5 {
		t.Fatalf("ended entitlement = %+v", got)
	}
}

func TestActivateOfflineTime(t *testing.T) {
	st := openTestStore(t)
	plan := model.Plan{
		ID: "p_active", Code: "active", Name: "Active time", Type: model.PlanFree,
		DurationSec: 900, CountActiveTime: true, Active: true, CreatedAt: Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	u, err := st.UpsertPhoneUser("active-time-user", "")
	if err != nil {
		t.Fatal(err)
	}
	now := Now()
	// The guest used five minutes, then stayed offline for ten minutes.
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: u.ID, PlanID: plan.ID, StartsAt: now - 900, EndsAt: now,
		LastActiveAt: now - 600, TrafficLeft: 0, TrafficQuota: 0, Active: false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.ActivateOfflineTime(u.ID, now); err != nil {
		t.Fatal(err)
	}
	ent, err := st.GetActiveEntitlement(u.ID)
	if err != nil {
		t.Fatalf("active-time entitlement was not reactivated: %v", err)
	}
	if ent.EndsAt != now+600 {
		t.Fatalf("ends_at = %d, want %d", ent.EndsAt, now+600)
	}
	if ent.StartsAt != now-300 {
		t.Fatalf("starts_at = %d, want %d", ent.StartsAt, now-300)
	}
}

func TestActivateOfflineTimeExhausted(t *testing.T) {
	st := openTestStore(t)
	plan := model.Plan{
		ID: "p_active_exhausted", Code: "active-exhausted", Name: "Exhausted active time",
		Type: model.PlanFree, DurationSec: 900, CountActiveTime: true, Active: true, CreatedAt: Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	u, err := st.UpsertPhoneUser("active-time-exhausted", "")
	if err != nil {
		t.Fatal(err)
	}
	now := Now()
	// The guest used the whole plan before going offline.
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: u.ID, PlanID: plan.ID, StartsAt: now - 900, EndsAt: now - 600,
		LastActiveAt: now - 600, TrafficLeft: 0, TrafficQuota: 0, Active: false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.ActivateOfflineTime(u.ID, now); err != nil {
		t.Fatal(err)
	}
	ent, err := st.GetLastEntitlement(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ent.Active || ent.EndsAt > now {
		t.Fatalf("exhausted active-time plan was reactivated: %+v", ent)
	}
}

func TestActivateOfflineTimeDoesNotReviveEnded(t *testing.T) {
	st := openTestStore(t)
	plan := model.Plan{
		ID: "p_active_ended", Code: "active-ended", Name: "Ended active time",
		Type: model.PlanFree, DurationSec: 900, CountActiveTime: true, Active: true, CreatedAt: Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	u, err := st.UpsertPhoneUser("active-time-ended", "")
	if err != nil {
		t.Fatal(err)
	}
	now := Now()
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: u.ID, PlanID: plan.ID, StartsAt: now - 600, EndsAt: now + 300,
		LastActiveAt: now - 300, EndedAt: now - 60,
		TrafficLeft: 0, TrafficQuota: 0, Active: false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.ActivateOfflineTime(u.ID, now); err != nil {
		t.Fatal(err)
	}
	ent, err := st.GetLastEntitlement(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ent.Active {
		t.Fatalf("ended entitlement was revived: %+v", ent)
	}
}

func TestDailyTrafficReset(t *testing.T) {
	st := openTestStore(t)
	plan := model.Plan{
		ID: "p_reset", Code: "reset", Name: "Reset", Type: model.PlanPaid,
		TrafficBytes: 1000, DailyReset: true, ResetMinute: 0, Active: true,
		CreatedAt: Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	u, err := st.UpsertPhoneUser("reset-user", "enc")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: u.ID, PlanID: plan.ID, StartsAt: Now(), EndsAt: Now() + 86400,
		TrafficLeft: 0, TrafficQuota: 1000, Throttled: true, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	n, err := st.ResetDailyTraffic(Now(), time.UTC)
	if err != nil || n != 1 {
		t.Fatalf("reset: %d, %v", n, err)
	}
	got, err := st.GetActiveEntitlement(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.TrafficLeft != 1000 || got.Throttled {
		t.Fatalf("entitlement after reset: %+v", got)
	}
	n, _ = st.ResetDailyTraffic(Now(), time.UTC)
	if n != 0 {
		t.Fatalf("second reset changed %d entitlements", n)
	}
}

func TestAccountingNoTrafficKeepsLastTrafficAt(t *testing.T) {
	st := openTestStore(t)
	now := Now()
	date := DateIn(time.UTC, now)
	base := model.RadiusSession{
		AcctSessionID: "acct-no-traffic", Username: "g_no_traffic", Active: true,
		InputOctets: 1000, OutputOctets: 2000,
	}
	if _, _, _, err := st.ApplyAccounting(base, date); err != nil {
		t.Fatal(err)
	}
	first, err := st.GetSessionByAcctID("acct-no-traffic")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	interim := base
	interim.Active = true
	if _, _, _, err := st.ApplyAccounting(interim, date); err != nil {
		t.Fatal(err)
	}
	second, err := st.GetSessionByAcctID("acct-no-traffic")
	if err != nil {
		t.Fatal(err)
	}
	if second.LastTrafficAt != first.LastTrafficAt {
		t.Fatalf("last traffic moved without counter growth: %d -> %d", first.LastTrafficAt, second.LastTrafficAt)
	}

	// Tiny background packets below the threshold must not reset idle.
	tiny := base
	tiny.Active = true
	tiny.InputOctets += 100
	tiny.OutputOctets += 100
	if _, _, _, err := st.ApplyAccounting(tiny, date); err != nil {
		t.Fatal(err)
	}
	third, err := st.GetSessionByAcctID("acct-no-traffic")
	if err != nil {
		t.Fatal(err)
	}
	if third.LastTrafficAt != first.LastTrafficAt {
		t.Fatalf("tiny traffic reset idle: %d -> %d", first.LastTrafficAt, third.LastTrafficAt)
	}

	time.Sleep(1100 * time.Millisecond)
	big := base
	big.Active = true
	big.InputOctets += 4096
	big.OutputOctets += 4096
	if _, _, _, err := st.ApplyAccounting(big, date); err != nil {
		t.Fatal(err)
	}
	fourth, err := st.GetSessionByAcctID("acct-no-traffic")
	if err != nil {
		t.Fatal(err)
	}
	if fourth.LastTrafficAt <= first.LastTrafficAt {
		t.Fatalf("significant traffic did not reset idle: %d -> %d", first.LastTrafficAt, fourth.LastTrafficAt)
	}
}

func TestAccountingDoesNotResurrectLocallyClosedSession(t *testing.T) {
	st := openTestStore(t)
	now := Now()
	date := DateIn(time.UTC, now)
	base := model.RadiusSession{
		AcctSessionID: "acct-idle-closed", Username: "g_idle_closed", Active: true,
		InputOctets: 10, OutputOctets: 20,
	}
	if _, _, _, err := st.ApplyAccounting(base, date); err != nil {
		t.Fatal(err)
	}
	st.DeactivateSession("acct-idle-closed", "idle-timeout")
	for i := 0; i < 2; i++ {
		interim := base
		interim.Active = true
		interim.LastTrafficAt = now + int64(i+1)
		if _, _, _, err := st.ApplyAccounting(interim, date); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.GetSessionByAcctID("acct-idle-closed")
	if err != nil {
		t.Fatal(err)
	}
	if got.Active {
		t.Fatal("locally closed session was resurrected by accounting")
	}
	if got.TerminateCause != "idle-timeout" {
		t.Fatalf("terminate cause = %q, want idle-timeout", got.TerminateCause)
	}
}

func TestAccountingKeepsLocalTerminateCause(t *testing.T) {
	st := openTestStore(t)
	now := Now()
	date := DateIn(time.UTC, now)
	base := model.RadiusSession{
		AcctSessionID: "acct-cause", Username: "g_cause", Active: true,
		InputOctets: 10, OutputOctets: 20,
	}
	if _, _, _, err := st.ApplyAccounting(base, date); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkSessionClosed("acct-cause", "plan-timeout"); err != nil {
		t.Fatal(err)
	}
	// A late Accounting-Stop from RouterOS reports Admin-Reset (6) even when
	// the disconnect was initiated by the plan timer. The local cause wins.
	stop := base
	stop.Active = false
	stop.TerminateCause = "6"
	stop.InputOctets = 100
	stop.OutputOctets = 200
	if _, _, _, err := st.ApplyAccounting(stop, date); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetSessionByAcctID("acct-cause")
	if err != nil {
		t.Fatal(err)
	}
	if got.TerminateCause != "plan-timeout" {
		t.Fatalf("terminate cause = %q, want plan-timeout", got.TerminateCause)
	}
	if got.Active {
		t.Fatal("session must stay closed")
	}
}

func TestLastEntitlementTiePrefersNewestRow(t *testing.T) {
	st := openTestStore(t)
	user, err := st.UpsertPhoneUser("hmac-tie", "")
	if err != nil {
		t.Fatal(err)
	}
	now := Now()
	staff := model.Entitlement{
		ID: "en_tie_staff", UserID: user.ID, PlanID: "p_staff",
		StartsAt: now, EndsAt: 0, Active: false, EndedAt: now + 10,
	}
	long := model.Entitlement{
		ID: "en_tie_long", UserID: user.ID, PlanID: "p_long",
		StartsAt: now, EndsAt: now + 14*86400, Active: true,
	}
	for _, e := range []model.Entitlement{staff, long} {
		if _, err := st.CreateEntitlement(e); err != nil {
			t.Fatal(err)
		}
	}
	last, err := st.GetLastEntitlement(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if last.ID != long.ID {
		t.Fatalf("last entitlement = %s, want newest row %s", last.ID, long.ID)
	}
}

func TestIdleUsesEntitlementPlan(t *testing.T) {
	st := openTestStore(t)
	grantPlan := model.Plan{
		ID: "p_grant_idle", Code: "grant-idle", Name: "Grant plan", Type: model.PlanFree,
		IdleTimeoutMin: 0, Active: true, CreatedAt: Now(),
	}
	entPlan := model.Plan{
		ID: "p_ent_idle", Code: "ent-idle", Name: "Entitlement plan", Type: model.PlanFree,
		IdleTimeoutMin: 1, Active: true, CreatedAt: Now(),
	}
	for _, p := range []model.Plan{grantPlan, entPlan} {
		if err := st.InsertPlan(p); err != nil {
			t.Fatal(err)
		}
	}
	user, err := st.UpsertPhoneUser("hmac-idle-plan", "")
	if err != nil {
		t.Fatal(err)
	}
	now := Now()
	if _, err := st.CreateEntitlement(model.Entitlement{
		UserID: user.ID, PlanID: entPlan.ID, StartsAt: now, EndsAt: now + 3600,
		TrafficLeft: 1 << 30, TrafficQuota: 1 << 30, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGrant(model.Grant{
		ID: "g_idle_plan", Username: "g_idle_plan", PasswordHash: "x", PasswordEnc: "x",
		UserID: user.ID, PlanID: grantPlan.ID, ExpiresAt: now + 600, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.ApplyAccounting(model.RadiusSession{
		AcctSessionID: "acct-idle-plan", Username: "g_idle_plan", UserID: user.ID,
		GrantID: "g_idle_plan", Active: true, InputOctets: 1, OutputOctets: 1,
	}, DateIn(time.UTC, now)); err != nil {
		t.Fatal(err)
	}
	items, err := st.ListActiveSessionsWithPlanIdle()
	if err != nil || len(items) != 1 {
		t.Fatalf("idle sessions = %d, %v", len(items), err)
	}
	if items[0].PlanIdle != 1 {
		t.Fatalf("plan idle = %d, want 1 from the active entitlement", items[0].PlanIdle)
	}
}

func TestPlanIdleTimeoutAndSessionTraffic(t *testing.T) {
	st := openTestStore(t)
	plan := model.Plan{
		ID: "p_idle", Code: "idle", Name: "Idle", Type: model.PlanFree,
		IdleTimeoutMin: 7, Active: true, CreatedAt: Now(),
	}
	if err := st.InsertPlan(plan); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetPlan(plan.ID)
	if err != nil || got.IdleTimeoutMin != 7 {
		t.Fatalf("idle timeout = %d, err = %v", got.IdleTimeoutMin, err)
	}
	user, err := st.UpsertPhoneUser("hmac-idle", "")
	if err != nil {
		t.Fatal(err)
	}
	now := Now()
	grant := model.Grant{
		ID: "gr_idle", Username: "g_idle", PasswordHash: "x", PasswordEnc: "x",
		UserID: user.ID, PlanID: plan.ID, Kind: model.MethodCall,
		ExpiresAt: now + 600, CreatedAt: now,
	}
	if err := st.CreateGrant(grant); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.ApplyAccounting(model.RadiusSession{
		AcctSessionID: "acct-idle", Username: grant.Username, UserID: user.ID,
		GrantID: grant.ID, Active: true, InputOctets: 10, OutputOctets: 20,
	}, DateIn(time.UTC, now)); err != nil {
		t.Fatal(err)
	}
	items, err := st.ListActiveSessionsWithPlanIdle()
	if err != nil || len(items) != 1 {
		t.Fatalf("idle sessions = %d, err = %v", len(items), err)
	}
	if items[0].PlanIdle != 7 || items[0].Session.LastTrafficAt == 0 {
		t.Fatalf("idle item = %+v", items[0])
	}
	st.DeactivateSession("acct-idle", "idle-timeout")
	items, err = st.ListActiveSessionsWithPlanIdle()
	if err != nil || len(items) != 0 {
		t.Fatalf("after deactivate: %d, err = %v", len(items), err)
	}
}

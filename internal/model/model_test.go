package model

import "testing"

func TestEffectiveSpeeds(t *testing.T) {
	plan := Plan{TrafficBytes: 1000, SpeedDownKbps: 30024, SpeedUpKbps: 30024, ThrottleDownKbps: 1024, ThrottleUpKbps: 1024}
	cases := []struct {
		name     string
		ent      Entitlement
		wantDown int
		wantUp   int
	}{
		{
			name:     "traffic remains, correct pre-limit speed",
			ent:      Entitlement{TrafficQuota: 1000, TrafficLeft: 500, SpeedDownKbps: 30024, SpeedUpKbps: 30024},
			wantDown: 30024, wantUp: 30024,
		},
		{
			name:     "traffic remains, legacy post-limit speed",
			ent:      Entitlement{TrafficQuota: 1000, TrafficLeft: 500, SpeedDownKbps: 1024, SpeedUpKbps: 1024},
			wantDown: 30024, wantUp: 30024,
		},
		{
			name:     "post-limit phase with remaining traffic",
			ent:      Entitlement{TrafficQuota: 1000, TrafficLeft: 500, SpeedDownKbps: 1024, SpeedUpKbps: 1024, Throttled: true},
			wantDown: 1024, wantUp: 1024,
		},
		{
			name:     "exhausted main quota keeps normal speed until the phase switch",
			ent:      Entitlement{TrafficQuota: 1000, TrafficLeft: 0, SpeedDownKbps: 30024, SpeedUpKbps: 30024},
			wantDown: 30024, wantUp: 30024,
		},
		{
			name:     "post-limit phase, unlimited traffic",
			ent:      Entitlement{Throttled: true, TrafficQuota: 0, TrafficLeft: 0, SpeedDownKbps: 1024, SpeedUpKbps: 1024},
			wantDown: 1024, wantUp: 1024,
		},
		{
			name:     "admin custom speed is preserved",
			ent:      Entitlement{TrafficQuota: 1000, TrafficLeft: 500, SpeedDownKbps: 5000, SpeedUpKbps: 5000},
			wantDown: 5000, wantUp: 5000,
		},
		{
			name:     "admin custom speed wins in post-limit phase",
			ent:      Entitlement{Throttled: true, TrafficQuota: 0, SpeedDownKbps: 1024, SpeedUpKbps: 1024, ManualSpeedDn: 20000, ManualSpeedUp: 20000},
			wantDown: 20000, wantUp: 20000,
		},
	}
	for _, tc := range cases {
		down, up := tc.ent.EffectiveSpeeds(plan)
		if down != tc.wantDown || up != tc.wantUp {
			t.Fatalf("%s: got %d/%d, want %d/%d", tc.name, down, up, tc.wantDown, tc.wantUp)
		}
	}
	if down, up := (Entitlement{}).EffectiveSpeeds(Plan{SpeedDownKbps: 30024, SpeedUpKbps: 30024}); down != 30024 || up != 30024 {
		t.Fatalf("unlimited plan falls back to plan speed: got %d/%d", down, up)
	}
}

func TestAdDue(t *testing.T) {
	plan := Plan{AdIntervalMinutes: 60}
	ent := Entitlement{StartsAt: 1000, LastAdAt: 1000}
	if ent.AdDue(plan, false, 1000+59*60) {
		t.Fatal("ad is not due yet")
	}
	if !ent.AdDue(plan, false, 1000+60*60) {
		t.Fatal("ad should be due")
	}
	if ent.AdDue(plan, true, 1000+999*60) {
		t.Fatal("VIP must be exempt")
	}
	if !(Entitlement{StartsAt: 1}).AdDue(plan, false, 2) {
		t.Fatal("the first ad must be due immediately")
	}
	if (Entitlement{StartsAt: 1, LastAdAt: 1}).AdDue(Plan{}, false, 1<<40) {
		t.Fatal("zero interval must disable ads")
	}
}

func TestTrafficExhausted(t *testing.T) {
	plan := Plan{TrafficBytes: 1000}
	if (Entitlement{TrafficQuota: 1000, TrafficLeft: 0}).TrafficExhausted(plan) != true {
		t.Fatal("quota exhausted expected")
	}
	if (Entitlement{TrafficQuota: 1000, TrafficLeft: 1}).TrafficExhausted(plan) != false {
		t.Fatal("traffic remains")
	}
	if (Entitlement{}).TrafficExhausted(Plan{}) != false {
		t.Fatal("unlimited must not be exhausted")
	}
	if (Entitlement{TrafficLeft: 0}).TrafficExhausted(plan) != true {
		t.Fatal("legacy row without quota should use plan traffic")
	}
}

func TestTrafficPhases(t *testing.T) {
	plan := Plan{TrafficBytes: 100, ThrottleBytes: 50, SpeedDownKbps: 30_000, ThrottleDownKbps: 64}
	main := Entitlement{TrafficQuota: 100, TrafficLeft: 0}
	if !main.TrafficExhausted(plan) {
		t.Fatal("main quota must be exhausted")
	}
	if down, _ := main.EffectiveSpeeds(plan); down != 30_000 {
		t.Fatalf("main phase speed = %d, want 30000", down)
	}
	post := Entitlement{Throttled: true, TrafficQuota: 50, TrafficLeft: 50}
	if post.TrafficExhausted(plan) {
		t.Fatal("post-limit traffic remains")
	}
	if down, _ := post.EffectiveSpeeds(plan); down != 64 {
		t.Fatalf("post-limit speed = %d, want 64", down)
	}
	post.TrafficLeft = 0
	if !post.TrafficExhausted(plan) {
		t.Fatal("post-limit quota must be exhausted")
	}
	unlimited := Entitlement{Throttled: true, TrafficQuota: 0, TrafficLeft: 0}
	if unlimited.TrafficExhausted(plan) {
		t.Fatal("zero post-limit quota must be unlimited")
	}
}

func TestSIPTrunkPhoneNumber(t *testing.T) {
	trunk := SIPTrunk{Phone: " +7 495 000-00-01 ", DID: "+74950000002", Enabled: true}
	if got := trunk.PhoneNumber(); got != "+7 495 000-00-01" {
		t.Fatalf("PhoneNumber = %q", got)
	}
	trunk.Phone = ""
	if got := trunk.PhoneNumber(); got != "+74950000002" {
		t.Fatalf("DID fallback = %q", got)
	}
	picked, ok := PickSIPTrunk([]SIPTrunk{
		{Phone: "+74950000001", Enabled: true},
		{Phone: "", DID: "", Enabled: true},
		{Phone: "+74950000003", Enabled: false},
	})
	if !ok || picked.Phone != "+74950000001" {
		t.Fatalf("PickSIPTrunk = %+v, %v", picked, ok)
	}
	if _, ok := PickSIPTrunk(nil); ok {
		t.Fatal("empty trunk list must not pick")
	}
}

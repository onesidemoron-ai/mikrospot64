package web

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"hotspot/internal/model"
	"hotspot/internal/store"
)

func TestRolePermissions(t *testing.T) {
	if level := roleDefaultPermissions("viewer")["users"]; level != "view" {
		t.Fatalf("viewer users = %q, want view", level)
	}
	if level := roleDefaultPermissions("viewer")["settings"]; level != "" {
		t.Fatalf("viewer settings = %q, want none", level)
	}
	if level := roleDefaultPermissions("operator")["users"]; level != "edit" {
		t.Fatalf("operator users = %q, want edit", level)
	}
	if level := roleDefaultPermissions("admin")["users"]; level != "edit" {
		t.Fatalf("admin users = %q, want edit", level)
	}
	if level := roleDefaultPermissions("admin")["admins"]; level != "" {
		t.Fatalf("admin admins = %q, want none", level)
	}
	if level := roleDefaultPermissions("owner")["admins"]; level != "edit" {
		t.Fatalf("owner admins = %q, want edit", level)
	}
	override := store.AdminUser{Role: "operator", Permissions: map[string]string{"plans": "edit"}}
	if level := resolvePermissions(override)["plans"]; level != "edit" {
		t.Fatalf("override plans = %q, want edit", level)
	}
	override.Permissions["sip"] = "edit"
	if level := resolvePermissions(override)["sip"]; level != "" {
		t.Fatalf("operator sip override = %q, want none", level)
	}
}

func TestBackupRequiresSettingsEdit(t *testing.T) {
	srv := &Server{}
	viewer := store.AdminUser{Role: "viewer"}
	operator := store.AdminUser{Role: "operator"}
	owner := store.AdminUser{Role: "owner"}
	admin := store.AdminUser{Role: "admin"}
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/backup"},
		{http.MethodPost, "/backup/ftp"},
		{http.MethodGet, "/backup/download"},
		{http.MethodPost, "/api/backup"},
		{http.MethodGet, "/api/backup/download"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		for _, role := range []store.AdminUser{viewer, operator} {
			if srv.adminAllowed(role, req) {
				t.Fatalf("%s must not access %s %s", role.Role, tc.method, tc.path)
			}
		}
		for _, role := range []store.AdminUser{owner, admin} {
			if !srv.adminAllowed(role, req) {
				t.Fatalf("%s must keep access to %s %s", role.Role, tc.method, tc.path)
			}
		}
	}
	// Unknown paths fail closed for every role.
	req := httptest.NewRequest(http.MethodGet, "/unknown", nil)
	for _, role := range []store.AdminUser{viewer, operator, owner, admin} {
		if srv.adminAllowed(role, req) {
			t.Fatalf("%s must not access an unmapped admin path", role.Role)
		}
	}
}

func TestOperatorRestrictions(t *testing.T) {
	operator := store.AdminUser{Role: "operator"}
	if level := roleDefaultPermissions("operator")["sip"]; level != "" {
		t.Fatalf("operator sip = %q, want none", level)
	}
	srv := &Server{}
	for _, path := range []string{"/sip", "/api/sip-trunks", "/plans/delete", "/users/delete"} {
		req := httptest.NewRequest("POST", path, nil)
		if srv.adminAllowed(operator, req) {
			t.Fatalf("operator must not be allowed to %s", path)
		}
	}
	req := httptest.NewRequest("POST", "/users/revoke", nil)
	if !srv.adminAllowed(operator, req) {
		t.Fatal("operator must keep access to user actions other than delete")
	}
	req = httptest.NewRequest("GET", "/plans", nil)
	if !srv.adminAllowed(operator, req) {
		t.Fatal("operator must keep read access to plans")
	}
}

func TestAdminSectionForPath(t *testing.T) {
	cases := map[string]string{
		"/":                    "dashboard",
		"/users":               "users",
		"/users/vip":           "users",
		"/sessions":            "sessions",
		"/api/sessions":        "sessions",
		"/plans/save":          "plans",
		"/api/plans":           "plans",
		"/ads/save":            "ads",
		"/settings":            "settings",
		"/admins":              "admins",
		"/hotspot-template":    "hotspot",
		"/codes":               "logs",
		"/backup":              "settings",
		"/backup/download":     "settings",
		"/backup/ftp":          "settings",
		"/api/backup":          "settings",
		"/api/backup/download": "settings",
	}
	for path, want := range cases {
		if got := adminSectionForPath(path); got != want {
			t.Fatalf("adminSectionForPath(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestEntitlementSpeedSource(t *testing.T) {
	plan := model.Plan{SpeedDownKbps: 10000, SpeedUpKbps: 10000}
	if got := entitlementSpeedSource(model.Entitlement{SpeedDownKbps: 40000, SpeedUpKbps: 40000}, plan); got != "купон" {
		t.Fatalf("coupon speed source = %q", got)
	}
	if got := entitlementSpeedSource(model.Entitlement{ManualSpeedDn: 20000, ManualSpeedUp: 20000}, plan); got != "вручную" {
		t.Fatalf("manual speed source = %q", got)
	}
	if got := entitlementSpeedSource(model.Entitlement{ManualSpeedDn: 40000, ManualSpeedUp: 40000, CouponSpeed: true}, plan); got != "купон" {
		t.Fatalf("coupon speed source = %q", got)
	}
	if got := entitlementSpeedSource(model.Entitlement{Throttled: true}, plan); got != "после лимита" {
		t.Fatalf("throttle speed source = %q", got)
	}
	if got := entitlementSpeedSource(model.Entitlement{SpeedDownKbps: 10000, SpeedUpKbps: 10000}, plan); got != "" {
		t.Fatalf("plan speed source = %q", got)
	}
}

func TestManualOverrides(t *testing.T) {
	plan := model.Plan{TrafficBytes: 5 << 30, SpeedDownKbps: 30_000, SpeedUpKbps: 30_000, DurationSec: 3600}
	ent := model.Entitlement{
		TrafficQuota: 6 << 30, TrafficLeft: 6 << 30,
		SpeedDownKbps: 30_000, SpeedUpKbps: 30_000,
		StartsAt: 100, EndsAt: 100 + 3600,
	}
	got := manualOverrides(ent, plan)
	if len(got) != 1 || got[0] != "трафик: 6 Гб" {
		t.Fatalf("manualOverrides traffic = %#v", got)
	}
	ent.SpeedDownKbps, ent.SpeedUpKbps = 50_000, 50_000
	ent.EndsAt = 100 + 7200
	got = manualOverrides(ent, plan)
	if len(got) != 3 {
		t.Fatalf("manualOverrides = %#v, want traffic, speed and time", got)
	}

	// Explicit overrides survive internal speed changes such as leaving the
	// post-limit phase: both traffic and speed must be listed together.
	explicit := model.Entitlement{
		TrafficQuota: 5 << 30, TrafficLeft: 5 << 30,
		SpeedDownKbps: plan.SpeedDownKbps, SpeedUpKbps: plan.SpeedUpKbps,
		ManualTraffic: 1 << 30, ManualSpeedDn: 50_000, ManualSpeedUp: 50_000,
		StartsAt: 100, EndsAt: 100 + 3600,
	}
	got = manualOverrides(explicit, plan)
	if len(got) != 2 {
		t.Fatalf("manualOverrides explicit = %#v, want traffic and speed", got)
	}

	// Added time must be visible for plans that count only active time too.
	activePlan := plan
	activePlan.CountActiveTime = true
	active := model.Entitlement{
		TrafficQuota: plan.TrafficBytes,
		StartsAt:     100, EndsAt: 100 + plan.DurationSec + 600,
	}
	got = manualOverrides(active, activePlan)
	if len(got) != 1 || got[0] != "срок: +10 мин" {
		t.Fatalf("manualOverrides active-time added time = %#v", got)
	}
}

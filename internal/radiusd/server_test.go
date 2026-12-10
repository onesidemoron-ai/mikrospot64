package radiusd

import (
	"io"
	"log/slog"
	"testing"

	"hotspot/internal/config"
	"hotspot/internal/model"
	"hotspot/internal/store"
)

func TestNASAllowlistAndSecrets(t *testing.T) {
	st, err := store.Open(t.TempDir()+"/auth.db", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, &config.Config{RadiusSecret: "global-secret"}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if secret, ok := srv.secretForSource("172.16.40.1"); !ok || secret != "global-secret" {
		t.Fatalf("empty NAS list: %q, %v", secret, ok)
	}
	if err := st.CreateNAS(model.NAS{
		Name: "Branch A", NASCIDR: "172.16.40.1/32", ClientCIDR: "172.16.41.0/24",
		GatewayIP: "172.16.41.1", Enabled: true,
	}, "branch-secret"); err != nil {
		t.Fatal(err)
	}
	if secret, ok := srv.secretForSource("172.16.40.1"); !ok || secret != "branch-secret" {
		t.Fatalf("per-NAS secret: %q, %v", secret, ok)
	}
	if _, ok := srv.secretForSource("172.16.40.2"); ok {
		t.Fatal("unknown NAS must be rejected once the list is not empty")
	}
	if secret, ok := srv.secretForNAS("172.16.40.1"); !ok || secret != "branch-secret" {
		t.Fatalf("CoA secret: %q, %v", secret, ok)
	}
	if _, ok := srv.secretForNAS("172.16.40.2"); ok {
		t.Fatal("CoA to unknown NAS must be rejected")
	}
}

func TestEntitlementExhausted(t *testing.T) {
	plan := model.Plan{TrafficBytes: 1000}
	cases := []struct {
		name string
		ent  model.Entitlement
		plan model.Plan
		want bool
	}{
		{"remaining", model.Entitlement{TrafficQuota: 1000, TrafficLeft: 400}, plan, false},
		{"exhausted", model.Entitlement{TrafficQuota: 1000, TrafficLeft: 0}, plan, true},
		{"unlimited by quota", model.Entitlement{TrafficQuota: 0, TrafficLeft: 0}, model.Plan{}, false},
		{"legacy fallback", model.Entitlement{TrafficLeft: 0}, plan, true},
	}
	for _, tc := range cases {
		if got := entitlementExhausted(tc.ent, tc.plan); got != tc.want {
			t.Fatalf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

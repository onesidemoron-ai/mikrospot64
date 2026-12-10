package store

import (
	"testing"

	"hotspot/internal/model"
)

func TestEntitlementQuotaLifecycle(t *testing.T) {
	st := openTestStore(t)
	u, err := st.UpsertPhoneUser("quota-user", "enc")
	if err != nil {
		t.Fatal(err)
	}
	ent, err := st.CreateEntitlement(model.Entitlement{
		UserID: u.ID, StartsAt: Now(), EndsAt: Now() + 3600,
		TrafficLeft: 1000, TrafficQuota: 1000, Active: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if exhausted, err := st.ConsumeEntitlementTraffic(ent, 400); err != nil || exhausted {
		t.Fatalf("first consume: exhausted=%v err=%v", exhausted, err)
	}
	got, err := st.GetActiveEntitlement(u.ID)
	if err != nil || got.TrafficLeft != 600 {
		t.Fatalf("left after 400: %+v, %v", got, err)
	}
	if exhausted, err := st.ConsumeEntitlementTraffic(ent, 600); err != nil || !exhausted {
		t.Fatalf("second consume: exhausted=%v err=%v", exhausted, err)
	}
	if exhausted, err := st.ConsumeEntitlementTraffic(ent, 10); err != nil || exhausted {
		t.Fatalf("consume after exhaustion: exhausted=%v err=%v", exhausted, err)
	}
	if err := st.AddEntitlementTraffic(ent, 500); err != nil {
		t.Fatal(err)
	}
	got, err = st.GetActiveEntitlement(u.ID)
	if err != nil || got.TrafficLeft != 500 || got.TrafficQuota != 1500 || got.Throttled {
		t.Fatalf("after bonus: %+v, %v", got, err)
	}
}

func TestUnlimitedEntitlementIsNeverExhausted(t *testing.T) {
	st := openTestStore(t)
	u, err := st.UpsertPhoneUser("unlimited-user", "enc")
	if err != nil {
		t.Fatal(err)
	}
	ent, err := st.CreateEntitlement(model.Entitlement{
		UserID: u.ID, StartsAt: Now(), EndsAt: Now() + 3600, Active: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if exhausted, err := st.ConsumeEntitlementTraffic(ent, 10_000); err != nil || exhausted {
		t.Fatalf("unlimited consume: exhausted=%v err=%v", exhausted, err)
	}
}

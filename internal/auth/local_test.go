package auth

import (
	"testing"

	"hotspot/internal/security"
)

func TestCreateLocalUser(t *testing.T) {
	svc, st, _ := testService(t)
	plan, err := st.FreePlan()
	if err != nil {
		t.Fatal(err)
	}
	u, err := svc.CreateLocalUser("guest1", "secret123456", plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.GetUserByLogin("guest1")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != u.ID || !security.VerifySecret(got.PasswordHash, "secret123456") {
		t.Fatalf("stored credentials are wrong: %+v", got)
	}
	ent, err := st.GetActiveEntitlement(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ent.PlanID != plan.ID || ent.TrafficQuota != plan.TrafficBytes {
		t.Fatalf("plan was not assigned: %+v", ent)
	}
	if _, err := svc.CreateLocalUser("guest1", "secret123456", ""); err != ErrLoginTaken {
		t.Fatalf("duplicate login: got %v", err)
	}
	if _, err := svc.CreateLocalUser("bad login", "secret123456", ""); err != ErrInvalidLogin {
		t.Fatalf("invalid login: got %v", err)
	}
	if _, err := svc.CreateLocalUser("guest2", "123", ""); err != ErrWeakPassword {
		t.Fatalf("weak password: got %v", err)
	}
	if err := svc.SetUserPassword(u.ID, "newsecret1234"); err != nil {
		t.Fatal(err)
	}
	got, _ = st.GetUserByLogin("guest1")
	if !security.VerifySecret(got.PasswordHash, "newsecret1234") {
		t.Fatal("password was not changed")
	}
	guest, err := svc.VoucherLogin("guest1", "newsecret1234", "")
	if err != nil {
		t.Fatal(err)
	}
	if guest.UserID != u.ID {
		t.Fatalf("local login issued a grant for %q, want %q", guest.UserID, u.ID)
	}
	if _, err := svc.VoucherLogin("guest1", "wrong", ""); err != ErrVoucherInvalid {
		t.Fatalf("wrong password: got %v", err)
	}
}

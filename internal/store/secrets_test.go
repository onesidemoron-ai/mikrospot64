package store

import (
	"strings"
	"testing"

	"hotspot/internal/model"
)

func TestRadiusSecretEncrypted(t *testing.T) {
	st, err := Open(t.TempDir()+"/auth.db", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SetRadiusSecret("super-secret-value"); err != nil {
		t.Fatal(err)
	}
	raw := st.GetSetting(model.SettingRadiusSecret)
	if raw == "" || strings.Contains(raw, "super-secret-value") {
		t.Fatalf("radius secret stored in plaintext: %q", raw)
	}
	if got := st.GetRadiusSecret(); got != "super-secret-value" {
		t.Fatalf("GetRadiusSecret = %q", got)
	}
	// Legacy plaintext values remain readable until saved again.
	if err := st.SetSetting(model.SettingRadiusSecret, "legacy-secret"); err != nil {
		t.Fatal(err)
	}
	if got := st.GetRadiusSecret(); got != "legacy-secret" {
		t.Fatalf("legacy GetRadiusSecret = %q", got)
	}
}

func TestAdminSessionTokenHashedInStorage(t *testing.T) {
	st, err := Open(t.TempDir()+"/auth.db", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rawToken, csrf, err := st.CreateAdminSession("admin-1", 3600)
	if err != nil {
		t.Fatal(err)
	}
	var storedID string
	if err := st.DB().QueryRow(`SELECT id FROM admin_sessions LIMIT 1`).Scan(&storedID); err != nil {
		t.Fatal(err)
	}
	if storedID == rawToken || strings.Contains(storedID, rawToken) {
		t.Fatalf("session token stored in plaintext: %q", storedID)
	}
	sess, err := st.GetAdminSession(rawToken)
	if err != nil || sess.AdminID != "admin-1" || sess.CSRF != csrf {
		t.Fatalf("GetAdminSession = %+v, %v", sess, err)
	}
	if err := st.DeleteAdminSession(rawToken); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetAdminSession(rawToken); err == nil {
		t.Fatal("deleted session still resolves")
	}
}

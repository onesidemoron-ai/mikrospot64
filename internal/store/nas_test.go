package store

import (
	"testing"

	"hotspot/internal/model"
)

func TestNASCRUDAndFilters(t *testing.T) {
	st, err := Open(t.TempDir()+"/auth.db", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	branch := model.NAS{
		Name:       "Branch A",
		NASCIDR:    "172.16.40.1/32",
		ClientCIDR: "172.16.41.0/24",
		GatewayIP:  "172.16.41.1",
		Enabled:    true,
	}
	if err := st.CreateNAS(branch, "branch-secret"); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListNAS(true)
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %d, %v", len(list), err)
	}
	if list[0].Name != "Branch A" || list[0].SecretEnc == "" {
		t.Fatalf("unexpected NAS: %+v", list[0])
	}
	branch = list[0]
	secret, err := st.NASSecret(list[0])
	if err != nil || secret != "branch-secret" {
		t.Fatalf("secret = %q, %v", secret, err)
	}
	if n, ok := st.FindNASBySourceIP("172.16.40.1"); !ok || n.ID != list[0].ID {
		t.Fatalf("source lookup: %+v, %v", n, ok)
	}
	if _, ok := st.FindNASBySourceIP("172.16.40.2"); ok {
		t.Fatal("unexpected source match")
	}
	if n, ok := st.FindNASByClientIP("172.16.41.242"); !ok || n.ID != list[0].ID {
		t.Fatalf("client lookup: %+v, %v", n, ok)
	}
	if _, ok := st.FindNASByClientIP("10.0.0.5"); ok {
		t.Fatal("unexpected client match")
	}

	branch.Name = "Branch A2"
	branch.GatewayIP = "172.16.41.254"
	branch.LoginURL = "https://wifi.example.ru/login"
	branch.Enabled = false
	if err := st.UpdateNAS(branch, "", false); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetNAS(branch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "Branch A2" || got.GatewayIP != "172.16.41.254" || got.Enabled {
		t.Fatalf("updated NAS: %+v", got)
	}
	if got.SecretEnc == "" {
		t.Fatal("empty secret must keep the stored one")
	}
	if err := st.UpdateNAS(got, "", true); err != nil {
		t.Fatal(err)
	}
	got, _ = st.GetNAS(branch.ID)
	if got.SecretEnc != "" {
		t.Fatal("clear secret must remove it")
	}
}

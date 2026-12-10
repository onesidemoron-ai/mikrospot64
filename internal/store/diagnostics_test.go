package store

import "testing"

func TestAuthEventExportQueue(t *testing.T) {
	st, err := Open(t.TempDir()+"/auth.db", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	st.AddAuthEvent(AuthEvent{Username: "g_one", Kind: "radius_accept", IP: "172.16.40.1", MAC: "AA:BB:CC:DD:EE:FF"})
	st.AddAuthEvent(AuthEvent{Username: "g_two", Kind: "radius_reject", Reason: "bad password"})

	pending, err := st.PendingAuthEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 2 {
		t.Fatalf("pending = %d, want 2", len(pending))
	}
	ids := []string{pending[0].ID, pending[1].ID}
	if err := st.MarkAuthEventsExported(ids); err != nil {
		t.Fatal(err)
	}
	pending, err = st.PendingAuthEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("pending after mark = %d, want 0", len(pending))
	}
}

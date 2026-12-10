package sms

import (
	"context"
	"errors"
	"testing"

	"hotspot/internal/config"
	"hotspot/internal/store"
)

func TestEnqueueOTPWithoutGatewayIsLogged(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	st, err := store.Open(t.TempDir()+"/auth.db", key)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := New(st, &config.Config{MasterKey: key, Env: "prod"}, nil)
	if _, err := svc.EnqueueOTP(context.Background(), "+79001234567", "hmac", "enc", "123456", 5); !errors.Is(err, ErrNoGateway) {
		t.Fatalf("expected ErrNoGateway, got %v", err)
	}
	rows, err := st.ListSMSLog(10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("sms log: %d, %v", len(rows), err)
	}
	if rows[0].Status != "failed" || rows[0].Error == "" {
		t.Fatalf("failed message not recorded: %+v", rows[0])
	}
	if rows[0].Text == "" {
		t.Fatal("message text with the code is empty")
	}
	if n := st.CountSMSToPhone("hmac", 0); n != 0 {
		t.Fatalf("failed no-gateway message counted as sent: %d", n)
	}
}

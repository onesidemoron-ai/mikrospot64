package authlog

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hotspot/internal/config"
	"hotspot/internal/model"
	"hotspot/internal/store"
)

func TestExportSessionLogs(t *testing.T) {
	var queries []string
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.Query().Get("query"))
		if strings.HasPrefix(r.URL.Query().Get("query"), "INSERT") {
			b, _ := io.ReadAll(r.Body)
			body = string(b)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st, err := store.Open(t.TempDir()+"/auth.db", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateNAS(model.NAS{
		Name: "Branch A", NASCIDR: "172.16.40.1/32", ClientCIDR: "172.16.41.0/24",
		GatewayIP: "172.16.41.1", Enabled: true,
	}, ""); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if _, err := st.DB().Exec(`INSERT INTO radius_sessions
		(id, acct_session_id, username, user_id, mac, ip, nas_ip, started_at, updated_at,
		 input_octets, output_octets, session_time, active, exported)
		VALUES('rs1','acct1','g_test','','AA:BB:CC:DD:EE:FF','172.16.41.242','172.16.40.1',
		       ?,?,100,200,60,0,0)`, now-60, now); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		AuthExportURL:      srv.URL,
		SessionExportTable: "hotspot.session_logs",
		AuthExportBatch:    10,
		AuthExportInterval: time.Second,
	}
	exp, err := NewSessionExporter(st, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.exportOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(queries) < 3 || !strings.HasPrefix(queries[0], "CREATE DATABASE IF NOT EXISTS") ||
		!strings.HasPrefix(queries[1], "CREATE TABLE IF NOT EXISTS") {
		t.Fatalf("queries = %v", queries)
	}
	if !strings.Contains(queries[1], "TTL started_at + INTERVAL 365 DAY") {
		t.Fatalf("session DDL has no TTL: %s", queries[1])
	}
	if !strings.Contains(body, `"session_id":"rs1"`) || !strings.Contains(body, `"nas_name":"Branch A"`) {
		t.Fatalf("body = %s", body)
	}
	pending, err := st.PendingSessionLogs(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("pending after export = %d", len(pending))
	}
}

func TestExportAuthEvents(t *testing.T) {
	var queries []string
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.Query().Get("query"))
		if strings.HasPrefix(r.URL.Query().Get("query"), "INSERT") {
			b, _ := io.ReadAll(r.Body)
			body = string(b)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st, err := store.Open(t.TempDir()+"/auth.db", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.AddAuthEvent(store.AuthEvent{
		Username: "g_test", Kind: "radius_accept", IP: "172.16.40.1", MAC: "AA:BB:CC:DD:EE:FF",
	})

	cfg := &config.Config{
		AuthExportURL:      srv.URL,
		AuthExportTable:    "hotspot.auth_events",
		AuthExportBatch:    10,
		AuthExportInterval: time.Second,
	}
	exp, err := New(st, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.exportOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(queries) < 3 || !strings.HasPrefix(queries[0], "CREATE DATABASE IF NOT EXISTS") ||
		!strings.HasPrefix(queries[1], "CREATE TABLE IF NOT EXISTS") {
		t.Fatalf("queries = %v", queries)
	}
	if !strings.Contains(queries[1], "TTL created_at + INTERVAL 365 DAY") {
		t.Fatalf("auth DDL has no TTL: %s", queries[1])
	}
	if !strings.Contains(body, `"kind":"radius_accept"`) || !strings.Contains(body, `"event_id"`) {
		t.Fatalf("body = %s", body)
	}
	pending, err := st.PendingAuthEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("pending after export = %d", len(pending))
	}
}

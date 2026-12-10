package netflow

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testStorage(t *testing.T) *flowStorage {
	t.Helper()
	st, err := openFlowStorage(filepath.Join(t.TempDir(), "netflow.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.close() })
	return st
}

func TestFlowStorageLifecycle(t *testing.T) {
	st := testStorage(t)
	now := time.Now().Unix()
	if err := st.insertBatch([]Record{
		{ReceivedAt: now, FirstSeen: now, LastSeen: now, SrcAddr: "10.0.0.2", DstAddr: "8.8.8.8", Octets: 100},
		{ReceivedAt: now, FirstSeen: now, LastSeen: now, SrcAddr: "10.0.0.3", DstAddr: "1.1.1.1", Octets: 200},
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.pending(10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("pending: %d, %v", len(rows), err)
	}
	ids := []int64{rows[0].ID, rows[1].ID}
	if err := st.markExported(ids); err != nil {
		t.Fatal(err)
	}
	rows, _ = st.pending(10)
	if len(rows) != 0 {
		t.Fatalf("records still pending after export: %d", len(rows))
	}
	if n, err := st.count(); err != nil || n != 2 {
		t.Fatalf("count: %d, %v", n, err)
	}
	if _, err := st.purgeBefore(now + 10); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.count(); n != 0 {
		t.Fatalf("purge left %d records", n)
	}
}

func TestLogQueryFiltersAndExport(t *testing.T) {
	st := testStorage(t)
	now := time.Now().Unix()
	if err := st.insertBatch([]Record{
		{ReceivedAt: now, FirstSeen: now, LastSeen: now, SrcAddr: "10.0.0.2", DstAddr: "8.8.8.8",
			SrcPort: 5000, DstPort: 443, Protocol: 6, Octets: 5000, Packets: 10, UserID: "u1", Username: "guest1", MAC: "AA:BB"},
		{ReceivedAt: now, FirstSeen: now, LastSeen: now, SrcAddr: "10.0.0.3", DstAddr: "1.1.1.1",
			SrcPort: 5001, DstPort: 53, Protocol: 17, Octets: 100, Packets: 1, Username: "guest2"},
		{ReceivedAt: now - 7200, FirstSeen: now - 7200, LastSeen: now - 7200, SrcAddr: "10.0.0.2",
			DstAddr: "9.9.9.9", Protocol: 6, Octets: 9000, UserID: "u1", Username: "guest1"},
	}); err != nil {
		t.Fatal(err)
	}
	lg, err := OpenLog(st.path, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	defer lg.Close()

	entries, stats, total, err := lg.Query(context.Background(), Filter{
		From: now - 60, To: now + 60, Query: "guest1", Port: 443,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(entries) != 1 || entries[0].Username != "guest1" {
		t.Fatalf("filtered query: total=%d entries=%d", total, len(entries))
	}
	if stats.Bytes != 5000 || stats.Records != 1 || stats.UniqueUsers != 1 {
		t.Fatalf("stats: %+v", stats)
	}
	if len(stats.TopDest) == 0 || stats.TopDest[0].Name != "8.8.8.8" {
		t.Fatalf("top dest: %+v", stats.TopDest)
	}

	entries, stats, total, err = lg.Query(context.Background(), Filter{From: now - 60, To: now + 60})
	if err != nil || total != 2 || stats.UniqueUsers != 2 {
		t.Fatalf("unfiltered: total=%d stats=%+v err=%v", total, stats, err)
	}

	entries, _, total, err = lg.Query(context.Background(), Filter{UserID: "u1"})
	if err != nil || total != 2 || len(entries) != 2 {
		t.Fatalf("by user id: total=%d entries=%d err=%v", total, len(entries), err)
	}
	entries, _, total, err = lg.Query(context.Background(), Filter{MAC: "AA:BB"})
	if err != nil || total != 1 || len(entries) != 1 || entries[0].MAC != "AA:BB" {
		t.Fatalf("by mac: total=%d entries=%d err=%v", total, len(entries), err)
	}

	var buf strings.Builder
	n, err := lg.ExportCSV(context.Background(), Filter{Query: "guest1"}, &buf, func(e Entry) (string, string, string, string) {
		return e.UserID, e.Username, e.MAC, "+7 (900) 000-00-00"
	})
	if err != nil || n != 2 {
		t.Fatalf("export: n=%d err=%v", n, err)
	}
	out := buf.String()
	if !strings.Contains(out, "received_at;username;phone") || !strings.Contains(out, "guest1") ||
		!strings.Contains(out, "+7 (900) 000-00-00") {
		t.Fatalf("csv = %s", out)
	}
}

func TestExporterSendsJSONEachRow(t *testing.T) {
	now := time.Now().Unix()
	var gotQuery, gotBody, gotUser string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query().Get("query")
		gotUser = r.Header.Get("X-ClickHouse-User")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exp, err := newExporter(srv.URL, "hotspot.netflow", "default", "secret", 10, time.Second, 100,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	exp.phone = func(userID string) string { return "+7 (915) 300-64-00" }
	exp.enqueue([]Record{{
		ReceivedAt: now, FirstSeen: now, LastSeen: now,
		SrcAddr: "10.0.0.2", DstAddr: "8.8.8.8", SrcPort: 1234, DstPort: 443,
		Protocol: 6, Octets: 1500, Packets: 3, UserID: "u1", Username: "guest1",
	}})
	if err := exp.exportOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotQuery != "INSERT INTO netflow FORMAT JSONEachRow" {
		t.Fatalf("query = %q", gotQuery)
	}
	if gotUser != "default" {
		t.Fatalf("user header = %q", gotUser)
	}
	if !strings.Contains(gotBody, `"username":"guest1"`) || !strings.Contains(gotBody, `"dst_port":443`) ||
		!strings.Contains(gotBody, `"phone":"+7 (915) 300-64-00"`) {
		t.Fatalf("body = %s", gotBody)
	}
}

package store

import "testing"

func TestLegacySchemaRemoved(t *testing.T) {
	st := openTestStore(t)
	for _, table := range []string{"payments", "refunds", "devices", "jobs", "netflow_rollups"} {
		var n int
		if err := st.db.QueryRow(`SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("legacy table %q still exists", table)
		}
	}
	for _, tc := range []struct{ table, column string }{
		{"plans", "daily_bytes"},
		{"plans", "queue_parent"},
		{"entitlements", "daily_bytes"},
	} {
		rows, err := st.db.Query(`PRAGMA table_info(` + tc.table + `)`)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for rows.Next() {
			var cid int
			var name, ctype string
			var notnull, pk int
			var dflt any
			if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			if name == tc.column {
				found = true
			}
		}
		rows.Close()
		if found {
			t.Fatalf("legacy column %s.%s still exists", tc.table, tc.column)
		}
	}
}

package backup

import (
	"testing"
	"time"

	"hotspot/internal/config"
	"hotspot/internal/model"
	"hotspot/internal/store"
)

func TestDueSchedule(t *testing.T) {
	st, err := store.Open(t.TempDir()+"/auth.db", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := &config.Config{Location: time.UTC}
	if Due(st, cfg, time.Date(2026, 11, 22, 4, 0, 0, 0, time.UTC)) {
		t.Fatal("disabled FTP backup must not be due")
	}
	_ = st.SetSetting(model.SettingBackupFTPEnabled, "true")
	_ = st.SetSetting(model.SettingBackupFTPTime, "03:00")
	if Due(st, cfg, time.Date(2026, 11, 22, 2, 0, 0, 0, time.UTC)) {
		t.Fatal("must wait for the scheduled time")
	}
	if !Due(st, cfg, time.Date(2026, 11, 22, 4, 0, 0, 0, time.UTC)) {
		t.Fatal("must be due after the scheduled time")
	}
	_ = st.SetSetting(model.SettingBackupFTPLastAt, "1795000000") // 2026-11-18
	now := time.Date(2026, 11, 22, 4, 0, 0, 0, time.UTC)
	if !Due(st, cfg, now) {
		t.Fatal("a previous day upload must not block today")
	}
	_ = st.SetSetting(model.SettingBackupFTPLastAt, "1795316700")
	if Due(st, cfg, now) {
		t.Fatal("an upload today must block a second one")
	}
}

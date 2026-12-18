// Package backup schedules and uploads database backups to an FTP server.
package backup

import (
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"hotspot/internal/config"
	"hotspot/internal/ftp"
	"hotspot/internal/model"
	"hotspot/internal/security"
	"hotspot/internal/store"
)

// Enabled reports whether scheduled FTP backups are enabled.
func Enabled(st *store.Store) bool {
	return st.GetSetting(model.SettingBackupFTPEnabled) == "true"
}

// Due reports whether a scheduled upload should run now. The schedule is a
// local-time HH:MM value; at most one upload is made per calendar day.
func Due(st *store.Store, cfg *config.Config, now time.Time) bool {
	if !Enabled(st) {
		return false
	}
	loc := cfg.Location
	if loc == nil {
		loc = time.Local
	}
	now = now.In(loc)
	at, err := time.Parse("15:04", strings.TrimSpace(st.GetSetting(model.SettingBackupFTPTime)))
	if err != nil {
		at, _ = time.Parse("15:04", "03:00")
	}
	scheduled := time.Date(now.Year(), now.Month(), now.Day(), at.Hour(), at.Minute(), 0, 0, loc)
	if now.Before(scheduled) {
		return false
	}
	last := LastAt(st)
	if last > 0 {
		lastTime := time.Unix(last, 0).In(loc)
		if lastTime.Year() == now.Year() && lastTime.YearDay() == now.YearDay() {
			return false
		}
	}
	return true
}

// LastAt returns the Unix time of the last successful upload.
func LastAt(st *store.Store) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(st.GetSetting(model.SettingBackupFTPLastAt)), 10, 64)
	return n
}

// Run creates a fresh database backup and uploads it to FTP.
func Run(st *store.Store, cfg *config.Config, log *slog.Logger) error {
	if !Enabled(st) {
		return fmt.Errorf("FTP backup is disabled")
	}
	host := strings.TrimSpace(st.GetSetting(model.SettingBackupFTPHost))
	if host == "" {
		return fmt.Errorf("FTP host is not set")
	}
	port, _ := strconv.Atoi(strings.TrimSpace(st.GetSetting(model.SettingBackupFTPPort)))
	if port <= 0 {
		port = 21
	}
	user := strings.TrimSpace(st.GetSetting(model.SettingBackupFTPUser))
	pass := ""
	if enc := st.GetSetting(model.SettingBackupFTPPasswordEnc); enc != "" {
		pass, _ = security.Decrypt(cfg.MasterKey, enc)
	}
	dir := strings.TrimSpace(st.GetSetting(model.SettingBackupFTPDir))
	if dir == "" {
		dir = "/"
	}
	keep, _ := strconv.Atoi(strings.TrimSpace(st.GetSetting(model.SettingBackupFTPKeep)))
	if keep < 0 {
		keep = 0
	}
	local, err := st.Backup(cfg.BackupsDir)
	if err != nil {
		return err
	}
	useTLS := st.GetSetting(model.SettingBackupFTPTLS) != "false"
	if err := ftp.Upload(host, port, user, pass, dir, local, keep, useTLS); err != nil {
		return err
	}
	_ = st.SetSetting(model.SettingBackupFTPLastAt, strconv.FormatInt(store.Now(), 10))
	st.AddAudit("system", "backup.ftp", "backup", "", `{}`, "")
	if log != nil {
		log.Info("FTP backup uploaded", "file", local, "host", host, "dir", dir)
	}
	return nil
}

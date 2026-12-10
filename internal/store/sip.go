package store

import (
	"time"

	"hotspot/internal/model"
	"hotspot/internal/security"
)

const trunkColumns = `id, name, host, port, transport, registration_mode, username, password_enc,
	did, phone, call_note, outbound_proxy, external_ip, expiry_sec, hangup_mode, allowed_cidr, enabled, created_at`

func scanTrunk(row scanner) (model.SIPTrunk, error) {
	var t model.SIPTrunk
	var enabled int
	err := row.Scan(&t.ID, &t.Name, &t.Host, &t.Port, &t.Transport, &t.RegistrationMode,
		&t.Username, &t.PasswordEnc, &t.DID, &t.Phone, &t.CallNote, &t.OutboundProxy, &t.ExternalIP,
		&t.ExpirySec, &t.HangupMode, &t.AllowedCIDR, &enabled, &t.CreatedAt)
	t.Enabled = intBool(enabled)
	return t, err
}

// CreateTrunk inserts a SIP trunk.
func (s *Store) CreateTrunk(t model.SIPTrunk) (string, error) {
	if t.ID == "" {
		t.ID = security.RandomHex(12)
	}
	if t.CreatedAt == 0 {
		t.CreatedAt = Now()
	}
	if t.Port == 0 {
		t.Port = 5060
	}
	if t.ExpirySec == 0 {
		t.ExpirySec = 300
	}
	if t.HangupMode == "" {
		t.HangupMode = "reject"
	}
	_, err := s.db.Exec(`INSERT INTO sip_trunks(`+trunkColumns+`)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, t.Name, t.Host, t.Port, t.Transport, t.RegistrationMode, t.Username,
		t.PasswordEnc, t.DID, t.Phone, t.CallNote, t.OutboundProxy, t.ExternalIP, t.ExpirySec, t.HangupMode,
		t.AllowedCIDR, boolInt(t.Enabled), t.CreatedAt)
	return t.ID, err
}

// UpdateTrunk updates a SIP trunk.
func (s *Store) UpdateTrunk(t model.SIPTrunk) error {
	_, err := s.db.Exec(`UPDATE sip_trunks SET name=?, host=?, port=?, transport=?,
		registration_mode=?, username=?, password_enc=?, did=?, phone=?, call_note=?, outbound_proxy=?, external_ip=?,
		expiry_sec=?, hangup_mode=?, allowed_cidr=?, enabled=? WHERE id=?`,
		t.Name, t.Host, t.Port, t.Transport, t.RegistrationMode, t.Username, t.PasswordEnc,
		t.DID, t.Phone, t.CallNote, t.OutboundProxy, t.ExternalIP, t.ExpirySec, t.HangupMode, t.AllowedCIDR,
		boolInt(t.Enabled), t.ID)
	return err
}

// GetTrunk returns a trunk by id.
func (s *Store) GetTrunk(id string) (model.SIPTrunk, error) {
	return scanTrunk(s.db.QueryRow(`SELECT `+trunkColumns+` FROM sip_trunks WHERE id = ?`, id))
}

// ListTrunks returns configured trunks.
func (s *Store) ListTrunks(enabledOnly bool) ([]model.SIPTrunk, error) {
	q := `SELECT ` + trunkColumns + ` FROM sip_trunks`
	if enabledOnly {
		q += ` WHERE enabled = 1`
	}
	q += ` ORDER BY created_at`
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.SIPTrunk
	for rows.Next() {
		t, err := scanTrunk(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteTrunk removes a trunk.
func (s *Store) DeleteTrunk(id string) error {
	_, err := s.db.Exec(`DELETE FROM sip_trunks WHERE id = ?`, id)
	return err
}

// ListAds returns active ads for a slot, filtered by the local schedule.
func (s *Store) ListAds(slot string, now time.Time) ([]model.Ad, error) {
	rows, err := s.db.Query(`SELECT id, slot_code, title, text, image_url, target_url, weight,
		enabled, starts_at, ends_at, start_time, end_time, days_mask, views, clicks FROM ads
		WHERE slot_code = ? AND enabled = 1 AND (starts_at = 0 OR starts_at <= ?)
		AND (ends_at = 0 OR ends_at > ?) ORDER BY weight DESC`, slot, now.Unix(), now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Ad
	for rows.Next() {
		var a model.Ad
		var enabled int
		if err := rows.Scan(&a.ID, &a.SlotCode, &a.Title, &a.Text, &a.ImageURL, &a.TargetURL,
			&a.Weight, &enabled, &a.StartsAt, &a.EndsAt, &a.StartTime, &a.EndTime,
			&a.DaysMask, &a.Views, &a.Clicks); err != nil {
			return nil, err
		}
		a.Enabled = intBool(enabled)
		if adScheduled(a, now) {
			out = append(out, a)
		}
	}
	return out, rows.Err()
}

func adScheduled(a model.Ad, now time.Time) bool {
	if a.DaysMask != 0 {
		dayBit := 1 << ((int(now.Weekday()) + 6) % 7)
		if a.DaysMask&dayBit == 0 {
			return false
		}
	}
	if a.StartTime == "" || a.EndTime == "" {
		return true
	}
	start, err1 := time.Parse("15:04", a.StartTime)
	end, err2 := time.Parse("15:04", a.EndTime)
	if err1 != nil || err2 != nil {
		return true
	}
	cur := now.Hour()*60 + now.Minute()
	from := start.Hour()*60 + start.Minute()
	to := end.Hour()*60 + end.Minute()
	if from == to {
		return true
	}
	if from < to {
		return cur >= from && cur < to
	}
	return cur >= from || cur < to
}

// CreateAd inserts an advertising creative.
func (s *Store) CreateAd(a model.Ad) (string, error) {
	if a.ID == "" {
		a.ID = security.RandomHex(12)
	}
	if a.Weight == 0 {
		a.Weight = 100
	}
	_, err := s.db.Exec(`INSERT INTO ads(id, slot_code, title, text, image_url, target_url, weight,
		enabled, starts_at, ends_at, start_time, end_time, days_mask)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.SlotCode, a.Title, a.Text, a.ImageURL, a.TargetURL, a.Weight,
		boolInt(a.Enabled), a.StartsAt, a.EndsAt, a.StartTime, a.EndTime, a.DaysMask)
	return a.ID, err
}

// ListAdSlots returns configured slots.
func (s *Store) ListAdSlots() ([]model.AdSlot, error) {
	rows, err := s.db.Query(`SELECT code, title, enabled FROM ad_slots ORDER BY code`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AdSlot
	for rows.Next() {
		var slot model.AdSlot
		var enabled int
		if err := rows.Scan(&slot.Code, &slot.Title, &enabled); err != nil {
			return nil, err
		}
		slot.Enabled = intBool(enabled)
		out = append(out, slot)
	}
	return out, rows.Err()
}

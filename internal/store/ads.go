package store

import (
	"hotspot/internal/model"
)

// ListAllAds returns every advertising creative, including disabled ones.
func (s *Store) ListAllAds() ([]model.Ad, error) {
	rows, err := s.db.Query(`SELECT id, slot_code, title, text, image_url, target_url, weight,
		enabled, starts_at, ends_at, start_time, end_time, days_mask, views, clicks
		FROM ads ORDER BY slot_code, weight DESC, id`)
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
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetAdEnabled toggles an advertising creative.
func (s *Store) SetAdEnabled(id string, enabled bool) error {
	_, err := s.db.Exec(`UPDATE ads SET enabled = ? WHERE id = ?`, boolInt(enabled), id)
	return err
}

// UpdateAd saves edited creative fields.
func (s *Store) UpdateAd(a model.Ad) error {
	_, err := s.db.Exec(`UPDATE ads SET slot_code = ?, title = ?, text = ?, image_url = ?,
		target_url = ?, weight = ?, enabled = ?, ends_at = ?, start_time = ?, end_time = ?,
		days_mask = ? WHERE id = ?`,
		a.SlotCode, a.Title, a.Text, a.ImageURL, a.TargetURL, a.Weight,
		boolInt(a.Enabled), a.EndsAt, a.StartTime, a.EndTime, a.DaysMask, a.ID)
	return err
}

// DeleteAd removes an advertising creative.
func (s *Store) DeleteAd(id string) error {
	_, err := s.db.Exec(`DELETE FROM ads WHERE id = ?`, id)
	return err
}

// GetAd returns one creative.
func (s *Store) GetAd(id string) (model.Ad, error) {
	var a model.Ad
	var enabled int
	err := s.db.QueryRow(`SELECT id, slot_code, title, text, image_url, target_url, weight,
		enabled, starts_at, ends_at, start_time, end_time, days_mask, views, clicks
		FROM ads WHERE id = ?`, id).
		Scan(&a.ID, &a.SlotCode, &a.Title, &a.Text, &a.ImageURL, &a.TargetURL,
			&a.Weight, &enabled, &a.StartsAt, &a.EndsAt, &a.StartTime, &a.EndTime,
			&a.DaysMask, &a.Views, &a.Clicks)
	a.Enabled = intBool(enabled)
	return a, err
}

func (s *Store) IncrementAdView(id string) error {
	_, err := s.db.Exec(`UPDATE ads SET views = views + 1 WHERE id = ?`, id)
	return err
}

func (s *Store) IncrementAdClick(id string) error {
	_, err := s.db.Exec(`UPDATE ads SET clicks = clicks + 1 WHERE id = ?`, id)
	return err
}

// AdTotals returns total impressions and clicks.
func (s *Store) AdTotals() (int64, int64) {
	var views, clicks int64
	_ = s.db.QueryRow(`SELECT COALESCE(SUM(views),0), COALESCE(SUM(clicks),0) FROM ads`).
		Scan(&views, &clicks)
	return views, clicks
}

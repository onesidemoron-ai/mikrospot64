package store

import (
	"hotspot/internal/security"
)

// InsertRollup writes one 1-minute NetFlow aggregate.
func (s *Store) InsertRollup(siteID string, ts int64, userID, dstPrefix string, proto int, bytes, packets int64) error {
	_, err := s.db.Exec(`INSERT INTO netflow_rollups(id, site_id, ts, user_id, dst_prefix, proto, bytes, packets)
		VALUES(?,?,?,?,?,?,?,?)`, security.RandomHex(12), siteID, ts, userID, dstPrefix, proto, bytes, packets)
	return err
}

// TopDestination is an aggregate row for reports.
type TopDestination struct {
	DstPrefix string `json:"dst_prefix"`
	Bytes     int64  `json:"bytes"`
	Packets   int64  `json:"packets"`
}

// TopDestinations returns the largest destinations since a timestamp.
func (s *Store) TopDestinations(since int64, limit int) ([]TopDestination, error) {
	if limit <= 0 || limit > 200 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT dst_prefix, SUM(bytes) AS b, SUM(packets) AS p
		FROM netflow_rollups WHERE ts >= ? GROUP BY dst_prefix ORDER BY b DESC LIMIT ?`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TopDestination
	for rows.Next() {
		var d TopDestination
		if err := rows.Scan(&d.DstPrefix, &d.Bytes, &d.Packets); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// CleanupNetflow drops old rollups.
func (s *Store) CleanupNetflow(before int64) error {
	_, err := s.db.Exec(`DELETE FROM netflow_rollups WHERE ts < ?`, before)
	return err
}

// TrafficByUser returns per-user traffic for a period.
type UserTraffic struct {
	UserID string `json:"user_id"`
	Bytes  int64  `json:"bytes"`
}

// TrafficByUser aggregates usage_daily for reports.
func (s *Store) TrafficByUser(sinceDate string, limit int) ([]UserTraffic, error) {
	if limit <= 0 || limit > 200 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT user_id, SUM(bytes_in + bytes_out) AS b FROM usage_daily
		WHERE date >= ? GROUP BY user_id ORDER BY b DESC LIMIT ?`, sinceDate, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserTraffic
	for rows.Next() {
		var u UserTraffic
		if err := rows.Scan(&u.UserID, &u.Bytes); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

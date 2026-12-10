package store

// DailySessions returns session starts per local date since a timestamp.
func (s *Store) DailySessions(since int64) map[string]int {
	out := map[string]int{}
	rows, err := s.db.Query(`SELECT date(started_at, 'unixepoch', 'localtime') d, COUNT(1)
		FROM radius_sessions WHERE started_at >= ? GROUP BY d`, since)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var day string
		var n int
		if err := rows.Scan(&day, &n); err == nil {
			out[day] = n
		}
	}
	return out
}

// DailyGrants returns authorizations per local date since a timestamp.
func (s *Store) DailyGrants(since int64) map[string]int {
	out := map[string]int{}
	rows, err := s.db.Query(`SELECT date(created_at, 'unixepoch', 'localtime') d, COUNT(1)
		FROM grants WHERE created_at >= ? GROUP BY d`, since)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var day string
		var n int
		if err := rows.Scan(&day, &n); err == nil {
			out[day] = n
		}
	}
	return out
}

// RecentMACs returns distinct MAC addresses seen in recent sessions and users.
func (s *Store) RecentMACs(since int64) []string {
	rows, err := s.db.Query(`SELECT mac FROM radius_sessions
		WHERE started_at >= ? AND mac <> ''
		UNION
		SELECT last_mac FROM users WHERE last_mac IS NOT NULL AND last_mac <> ''`, since)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var mac string
		if err := rows.Scan(&mac); err == nil && mac != "" {
			out = append(out, mac)
		}
	}
	return out
}

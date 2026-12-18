package store

import (
	"database/sql"
	"strings"

	"hotspot/internal/model"
	"hotspot/internal/security"
)

const authRequestColumns = `id, phone_hmac, phone_enc, method, code_hash, status, expires_at,
	attempts, max_attempts, ip, mac_hash, link_login, user_id, grant_id, created_at, updated_at`

func scanAuthRequest(row scanner) (model.AuthRequest, error) {
	var a model.AuthRequest
	err := row.Scan(&a.ID, &a.PhoneHMAC, &a.PhoneEnc, &a.Method, &a.CodeHash, &a.Status,
		&a.ExpiresAt, &a.Attempts, &a.MaxAttempts, &a.IP, &a.MACHash, &a.LinkLogin,
		&a.UserID, &a.GrantID, &a.CreatedAt, &a.UpdatedAt)
	return a, err
}

// CreateAuthRequest inserts an OTP request.
func (s *Store) CreateAuthRequest(a model.AuthRequest) error {
	if a.ID == "" {
		a.ID = newID("ar")
	}
	now := Now()
	if a.CreatedAt == 0 {
		a.CreatedAt = now
	}
	a.UpdatedAt = now
	_, err := s.db.Exec(`INSERT INTO auth_requests(`+authRequestColumns+`)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.PhoneHMAC, a.PhoneEnc, a.Method, a.CodeHash, a.Status, a.ExpiresAt,
		a.Attempts, a.MaxAttempts, a.IP, a.MACHash, a.LinkLogin, a.UserID, a.GrantID,
		a.CreatedAt, a.UpdatedAt)
	return err
}

// GetAuthRequest returns an OTP request by id.
func (s *Store) GetAuthRequest(id string) (model.AuthRequest, error) {
	return scanAuthRequest(s.db.QueryRow(`SELECT `+authRequestColumns+` FROM auth_requests WHERE id = ?`, id))
}

// SetAuthRequestCode replaces the OTP hash and expiry.
func (s *Store) SetAuthRequestCode(id, hash string, expiresAt int64) error {
	_, err := s.db.Exec(`UPDATE auth_requests SET code_hash = ?, expires_at = ?, status = ?,
		attempts = 0, updated_at = ? WHERE id = ?`, hash, expiresAt, model.StatusPending, Now(), id)
	return err
}

// IncAuthAttempts increments the attempt counter and returns the new value.
func (s *Store) IncAuthAttempts(id string) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE auth_requests SET attempts = attempts + 1, updated_at = ? WHERE id = ?`, Now(), id); err != nil {
		return 0, err
	}
	var attempts int
	if err := tx.QueryRow(`SELECT attempts FROM auth_requests WHERE id = ?`, id).Scan(&attempts); err != nil {
		return 0, err
	}
	return attempts, tx.Commit()
}

// UpdateAuthRequestStatus changes status and optionally links a grant/user.
func (s *Store) UpdateAuthRequestStatus(id, status, grantID, userID string) error {
	_, err := s.db.Exec(`UPDATE auth_requests SET status = ?, grant_id = ?, user_id = ?, updated_at = ? WHERE id = ?`,
		status, grantID, userID, Now(), id)
	return err
}

// CountAuthRequestsSince counts OTP requests for a phone hash.
func (s *Store) CountAuthRequestsSince(phoneHMAC string, since int64) int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM auth_requests WHERE phone_hmac = ? AND created_at >= ?`,
		phoneHMAC, since).Scan(&n)
	return n
}

// LastAuthRequestForPhone returns the latest request for a phone.
func (s *Store) LastAuthRequestForPhone(phoneHMAC string) (model.AuthRequest, error) {
	return scanAuthRequest(s.db.QueryRow(`SELECT `+authRequestColumns+`
		FROM auth_requests WHERE phone_hmac = ? ORDER BY created_at DESC LIMIT 1`, phoneHMAC))
}

// FindPendingAuthRequest returns a pending request for a phone and method.
func (s *Store) FindPendingAuthRequest(phoneHMAC, method string, now int64) (model.AuthRequest, error) {
	return scanAuthRequest(s.db.QueryRow(`SELECT `+authRequestColumns+` FROM auth_requests
		WHERE phone_hmac = ? AND method = ? AND status = ? AND expires_at > ?
		ORDER BY created_at DESC LIMIT 1`,
		phoneHMAC, method, model.StatusPending, now))
}

// CancelPendingAuthRequests cancels duplicate pending requests for a phone/method.
func (s *Store) CancelPendingAuthRequests(phoneHMAC, method string) error {
	_, err := s.db.Exec(`UPDATE auth_requests SET status = ?, updated_at = ?
		WHERE phone_hmac = ? AND method = ? AND status = ?`,
		model.StatusCancelled, Now(), phoneHMAC, method, model.StatusPending)
	return err
}

// ListPendingAuthRequests returns non-expired OTP/manual requests for the
// admin approval queue.
func (s *Store) ListPendingAuthRequests(limit int) ([]model.AuthRequest, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT `+authRequestColumns+` FROM auth_requests
		WHERE status = ? AND expires_at > ? ORDER BY created_at DESC LIMIT ?`,
		model.StatusPending, Now(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AuthRequest
	for rows.Next() {
		a, err := scanAuthRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ExpireAuthRequests marks stale pending requests as expired.
func (s *Store) ExpireAuthRequests(now int64) error {
	_, err := s.db.Exec(`UPDATE auth_requests SET status = ?, updated_at = ?
		WHERE status = ? AND expires_at <= ?`, model.StatusExpired, now, model.StatusPending, now)
	return err
}

// CleanupAuthRequests removes old requests.
func (s *Store) CleanupAuthRequests(cutoff int64) error {
	_, err := s.db.Exec(`DELETE FROM auth_requests WHERE created_at < ?`, cutoff)
	return err
}

// ---- call auth ----

const callColumns = `id, phone_hmac, phone_enc, site_id, trunk_id, did, status, expires_at,
	call_id, from_number_enc, grant_id, ip, mac_hash, created_at, updated_at`

func scanCall(row scanner) (model.CallAuthRequest, error) {
	var c model.CallAuthRequest
	err := row.Scan(&c.ID, &c.PhoneHMAC, &c.PhoneEnc, &c.SiteID, &c.TrunkID, &c.DID,
		&c.Status, &c.ExpiresAt, &c.CallID, &c.FromNumberEnc, &c.GrantID, &c.IP,
		&c.MACHash, &c.CreatedAt, &c.UpdatedAt)
	return c, err
}

// CreateCallAuth expires older pending requests for the phone and inserts a new one.
func (s *Store) CreateCallAuth(c model.CallAuthRequest) error {
	if c.ID == "" {
		c.ID = newID("ca")
	}
	now := Now()
	if c.CreatedAt == 0 {
		c.CreatedAt = now
	}
	c.UpdatedAt = now
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE call_auth_requests SET status = ?, updated_at = ?
		WHERE phone_hmac = ? AND status = ?`, model.StatusCancelled, now, c.PhoneHMAC, model.StatusPending); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO call_auth_requests(`+callColumns+`)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.PhoneHMAC, c.PhoneEnc, c.SiteID, c.TrunkID, c.DID, c.Status, c.ExpiresAt,
		c.CallID, c.FromNumberEnc, c.GrantID, c.IP, c.MACHash, c.CreatedAt, c.UpdatedAt); err != nil {
		return err
	}
	return tx.Commit()
}

// CountCallRequestsForPhone counts call requests for a phone since a timestamp.
func (s *Store) CountCallRequestsForPhone(phoneHMAC string, since int64) int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM call_auth_requests
		WHERE phone_hmac = ? AND created_at >= ?`, phoneHMAC, since).Scan(&n)
	return n
}

// CountCallRequestsFromIP counts call requests originating from an IP since a timestamp.
func (s *Store) CountCallRequestsFromIP(ip string, since int64) int {
	if strings.TrimSpace(ip) == "" {
		return 0
	}
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM call_auth_requests
		WHERE ip = ? AND created_at >= ?`, ip, since).Scan(&n)
	return n
}

// CountManualRequestsFromIP counts manual approval requests from an IP since a timestamp.
func (s *Store) CountManualRequestsFromIP(ip string, since int64) int {
	if strings.TrimSpace(ip) == "" {
		return 0
	}
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM auth_requests
		WHERE method = ? AND ip = ? AND created_at >= ?`, model.MethodManual, ip, since).Scan(&n)
	return n
}

// GetCallAuth returns a call request by id.
func (s *Store) GetCallAuth(id string) (model.CallAuthRequest, error) {
	return scanCall(s.db.QueryRow(`SELECT `+callColumns+` FROM call_auth_requests WHERE id = ?`, id))
}

// FindPendingCall matches a pending request by phone hash and DID.
func (s *Store) FindPendingCall(phoneHMAC, did string, now int64) (model.CallAuthRequest, error) {
	q := `SELECT ` + callColumns + ` FROM call_auth_requests
		WHERE phone_hmac = ? AND status = ? AND expires_at > ?`
	args := []any{phoneHMAC, model.StatusPending, now}
	if did != "" {
		q += ` AND (did = '' OR did = ?)`
		args = append(args, did)
	}
	q += ` ORDER BY created_at DESC LIMIT 1`
	return scanCall(s.db.QueryRow(q, args...))
}

// ListPendingCallAuth returns non-expired incoming-call requests.
func (s *Store) ListPendingCallAuth(limit int) ([]model.CallAuthRequest, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT `+callColumns+` FROM call_auth_requests
		WHERE status = ? AND expires_at > ? ORDER BY created_at DESC LIMIT ?`,
		model.StatusPending, Now(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.CallAuthRequest
	for rows.Next() {
		c, err := scanCall(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListCallAuth returns the newest incoming-call authorization requests.
func (s *Store) ListCallAuth(limit int) ([]model.CallAuthRequest, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.Query(`SELECT `+callColumns+` FROM call_auth_requests
		ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.CallAuthRequest
	for rows.Next() {
		c, err := scanCall(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// MarkCallVerified completes a call request.
func (s *Store) MarkCallVerified(id, callID, fromEnc, grantID string) error {
	_, err := s.db.Exec(`UPDATE call_auth_requests SET status = ?, call_id = ?, from_number_enc = ?,
		grant_id = ?, updated_at = ? WHERE id = ?`, model.StatusVerified, callID, fromEnc, grantID, Now(), id)
	return err
}

// UpdateCallAuthStatus changes a call request status.
func (s *Store) UpdateCallAuthStatus(id, status string) error {
	_, err := s.db.Exec(`UPDATE call_auth_requests SET status = ?, updated_at = ? WHERE id = ?`, status, Now(), id)
	return err
}

// ExpireCallAuth marks stale pending calls as expired.
func (s *Store) ExpireCallAuth(now int64) error {
	_, err := s.db.Exec(`UPDATE call_auth_requests SET status = ?, updated_at = ?
		WHERE status = ? AND expires_at <= ?`, model.StatusExpired, now, model.StatusPending, now)
	return err
}

// CleanupCallAuth removes old call requests.
func (s *Store) CleanupCallAuth(cutoff int64) error {
	_, err := s.db.Exec(`DELETE FROM call_auth_requests WHERE created_at < ?`, cutoff)
	return err
}

// ---- grants ----

const grantColumns = `id, username, password_hash, password_enc, user_id, plan_id, kind,
	expires_at, used_at, session_id, ad_confirmed, created_at, user_agent`

func scanGrant(row scanner) (model.Grant, error) {
	var g model.Grant
	var adConfirmed int
	err := row.Scan(&g.ID, &g.Username, &g.PasswordHash, &g.PasswordEnc, &g.UserID,
		&g.PlanID, &g.Kind, &g.ExpiresAt, &g.UsedAt, &g.SessionID, &adConfirmed, &g.CreatedAt, &g.UserAgent)
	g.AdConfirmed = intBool(adConfirmed)
	return g, err
}

// CreateGrant inserts a grant.
func (s *Store) CreateGrant(g model.Grant) error {
	if g.ID == "" {
		g.ID = newID("gr")
	}
	if g.CreatedAt == 0 {
		g.CreatedAt = Now()
	}
	_, err := s.db.Exec(`INSERT INTO grants(`+grantColumns+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		g.ID, g.Username, g.PasswordHash, g.PasswordEnc, g.UserID, g.PlanID, g.Kind,
		g.ExpiresAt, g.UsedAt, g.SessionID, boolInt(g.AdConfirmed), g.CreatedAt, g.UserAgent)
	return err
}

// SetGrantUserAgent records the browser/device that opened the portal for a
// grant. It is shown in session history and never used for authorization.
func (s *Store) SetGrantUserAgent(id, ua string) error {
	if len(ua) > 512 {
		ua = ua[:512]
	}
	_, err := s.db.Exec(`UPDATE grants SET user_agent = ? WHERE id = ?`, ua, id)
	return err
}

// GetGrantByUsername returns a grant for RADIUS authentication.
func (s *Store) GetGrantByUsername(username string) (model.Grant, error) {
	return scanGrant(s.db.QueryRow(`SELECT `+grantColumns+` FROM grants WHERE username = ?`, username))
}

// GetGrant returns a grant by id.
func (s *Store) GetGrant(id string) (model.Grant, error) {
	return scanGrant(s.db.QueryRow(`SELECT `+grantColumns+` FROM grants WHERE id = ?`, id))
}

// GetLatestGrantForUser returns the newest grant for the admin user view.
func (s *Store) GetLatestGrantForUser(userID string) (model.Grant, error) {
	return scanGrant(s.db.QueryRow(`SELECT `+grantColumns+` FROM grants
		WHERE user_id = ? ORDER BY created_at DESC LIMIT 1`, userID))
}

// DeleteUser removes a user and the data that belongs to them. It is used to
// clean up test or mistaken accounts.
func (s *Store) DeleteUser(userID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmts := []string{
		`DELETE FROM ledger_entries WHERE wallet_id IN (SELECT id FROM wallets WHERE user_id = ?)`,
		`DELETE FROM wallets WHERE user_id = ?`,
		`DELETE FROM orders WHERE user_id = ?`,
		`DELETE FROM coupon_redemptions WHERE user_id = ?`,
		`DELETE FROM grants WHERE user_id = ?`,
		`DELETE FROM entitlements WHERE user_id = ?`,
		`DELETE FROM radius_sessions WHERE user_id = ?`,
		`DELETE FROM usage_daily WHERE user_id = ?`,
		`DELETE FROM auth_requests WHERE user_id = ?`,
		`DELETE FROM auth_events WHERE user_id = ?`,
		`DELETE FROM portal_resets WHERE user_id = ?`,
		`DELETE FROM users WHERE id = ?`,
	}
	for _, q := range stmts {
		if _, err := tx.Exec(q, userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RevokeUserAccess deactivates entitlements and expires all grants. The admin
// handler should also send a RADIUS Disconnect for active sessions.
func (s *Store) RevokeUserAccess(userID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := Now()
	if _, err := tx.Exec(`UPDATE entitlements SET active = 0, revoked_at = ?,
		ended_at = CASE WHEN ended_at > 0 THEN ended_at
			WHEN ends_at > 0 AND ends_at <= ? THEN ends_at ELSE ? END
		WHERE user_id = ? AND active = 1`, now, now, now, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE grants SET expires_at = ? WHERE user_id = ? AND expires_at > ?`,
		now-1, userID, now); err != nil {
		return err
	}
	return tx.Commit()
}

// ExpireUserGrants expires all grant credentials of a user.
func (s *Store) ExpireUserGrants(userID string) error {
	now := Now()
	_, err := s.db.Exec(`UPDATE grants SET expires_at = ? WHERE user_id = ? AND expires_at > ?`,
		now-1, userID, now)
	return err
}

// MarkGrantUsed records the first successful RADIUS authentication.
func (s *Store) MarkGrantUsed(id string) error {
	_, err := s.db.Exec(`UPDATE grants SET used_at = ? WHERE id = ? AND used_at = 0`, Now(), id)
	return err
}

// SetGrantSession links a grant to an accounting session.
func (s *Store) SetGrantSession(id, sessionID string) error {
	_, err := s.db.Exec(`UPDATE grants SET session_id = ? WHERE id = ?`, sessionID, id)
	return err
}

// SetGrantAdConfirmed records whether the forced ad was confirmed for a grant.
func (s *Store) SetGrantAdConfirmed(id string, confirmed bool) error {
	_, err := s.db.Exec(`UPDATE grants SET ad_confirmed = ? WHERE id = ?`, boolInt(confirmed), id)
	return err
}

// ResetUserGrantsAd makes the next portal visit show ads again for all grants
// of a user. It is called when a RADIUS session stops, so a reconnect after a
// roaming break can show the ad again. The ad interval still applies.
func (s *Store) ResetUserGrantsAd(userID string) error {
	_, err := s.db.Exec(`UPDATE grants SET ad_confirmed = 0 WHERE user_id = ?`, userID)
	return err
}

// ResetUserAdState marks ads as pending for all of the user's grants and for
// the active entitlement in one transaction.
func (s *Store) ResetUserAdState(userID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE grants SET ad_confirmed = 0 WHERE user_id = ?`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE entitlements SET last_ad_at = 0 WHERE user_id = ?`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

// CountActiveGrants counts non-expired grants for a user.
func (s *Store) CountActiveGrants(userID string) int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM grants WHERE user_id = ? AND expires_at > ?`, userID, Now()).Scan(&n)
	return n
}

// CleanupGrants removes grants older than the cutoff.
func (s *Store) CleanupGrants(cutoff int64) error {
	_, err := s.db.Exec(`DELETE FROM grants WHERE created_at < ?`, cutoff)
	return err
}

// ExpireGrants is a no-op marker: expiry is evaluated at read time.
func (s *Store) ExpireGrants(now int64) error { return nil }

// AuthCounters summarizes authorization attempts since a timestamp.
type AuthCounters struct {
	SMSStarted   int `json:"sms_started"`
	SMSVerified  int `json:"sms_verified"`
	CallStarted  int `json:"call_started"`
	CallVerified int `json:"call_verified"`
	Grants       int `json:"grants"`
}

// AuthCounters aggregates authorization funnel metrics.
func (s *Store) AuthCounters(since int64) AuthCounters {
	var c AuthCounters
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM auth_requests WHERE created_at >= ?`, since).Scan(&c.SMSStarted)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM auth_requests WHERE created_at >= ? AND status = ?`, since, model.StatusVerified).Scan(&c.SMSVerified)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM call_auth_requests WHERE created_at >= ?`, since).Scan(&c.CallStarted)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM call_auth_requests WHERE created_at >= ? AND status = ?`, since, model.StatusVerified).Scan(&c.CallVerified)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM grants WHERE created_at >= ?`, since).Scan(&c.Grants)
	return c
}

// SMSSummary aggregates SMS delivery state since a timestamp.
type SMSSummary struct {
	Total     int   `json:"total"`
	Sent      int   `json:"sent"`
	Delivered int   `json:"delivered"`
	Failed    int   `json:"failed"`
	CostMinor int64 `json:"-"`
}

// SMSSummary aggregates messages for the dashboard.
func (s *Store) SMSSummary(since int64) SMSSummary {
	var out SMSSummary
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM sms_messages WHERE created_at >= ?`, since).Scan(&out.Total)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM sms_messages WHERE created_at >= ? AND status = 'sent'`, since).Scan(&out.Sent)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM sms_messages WHERE created_at >= ? AND status = 'delivered'`, since).Scan(&out.Delivered)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM sms_messages WHERE created_at >= ? AND status IN ('failed','expired')`, since).Scan(&out.Failed)
	_ = s.db.QueryRow(`SELECT COALESCE(SUM(cost_minor),0) FROM sms_messages WHERE created_at >= ?`, since).Scan(&out.CostMinor)
	return out
}

func newID(prefix string) string {
	return prefix + "_" + randomID()
}

func randomID() string {
	return security.RandomHex(10)
}

var _ = sql.ErrNoRows

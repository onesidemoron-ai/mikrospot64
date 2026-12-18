package radiusd

import (
	"context"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"hotspot/internal/config"
	"hotspot/internal/model"
	"hotspot/internal/security"
	"hotspot/internal/store"
)

// Server is a RADIUS auth/accounting listener with CoA support.
type Server struct {
	store *store.Store
	cfg   *config.Config
	log   *slog.Logger

	mu       sync.Mutex
	authConn *net.UDPConn
	acctConn *net.UDPConn
	closed   bool
	sem      chan struct{}
}

// New creates a RADIUS server.
func New(st *store.Store, cfg *config.Config, log *slog.Logger) *Server {
	return &Server{store: st, cfg: cfg, log: log, sem: make(chan struct{}, 512)}
}

// secretForSource resolves the RADIUS secret for an incoming packet. When no
// NAS entries are configured the global secret is used and every source is
// accepted, which keeps old single-router installations working.
func (s *Server) secretForSource(ip string) (string, bool) {
	list, err := s.store.ListNAS(true)
	if err != nil {
		s.log.Error("radius NAS list", "err", err)
		return "", false
	}
	if len(list) == 0 {
		return s.cfg.RadiusSecret, true
	}
	n, ok := s.store.FindNASBySourceIP(ip)
	if !ok {
		return "", false
	}
	secret, err := s.store.NASSecret(n)
	if err != nil {
		s.log.Error("radius NAS secret", "nas", n.Name, "err", err)
		return "", false
	}
	if secret == "" {
		secret = s.cfg.RadiusSecret
	}
	return secret, true
}

// secretForNAS resolves the secret used for CoA/Disconnect to a NAS address.
func (s *Server) secretForNAS(ip string) (string, bool) {
	return s.secretForSource(ip)
}

// Start binds both listeners and starts serving.
func (s *Server) Start(ctx context.Context) error {
	authAddr, err := net.ResolveUDPAddr("udp", s.cfg.RadiusAuthAddr)
	if err != nil {
		return err
	}
	acctAddr, err := net.ResolveUDPAddr("udp", s.cfg.RadiusAcctAddr)
	if err != nil {
		return err
	}
	authConn, err := net.ListenUDP("udp", authAddr)
	if err != nil {
		return fmt.Errorf("radius auth listen: %w", err)
	}
	acctConn, err := net.ListenUDP("udp", acctAddr)
	if err != nil {
		authConn.Close()
		return fmt.Errorf("radius accounting listen: %w", err)
	}
	s.mu.Lock()
	s.authConn, s.acctConn = authConn, acctConn
	s.mu.Unlock()
	go s.serve(ctx, authConn, s.handleAuth)
	go s.serve(ctx, acctConn, s.handleAccounting)
	go s.enforceLoop(ctx)
	go func() {
		<-ctx.Done()
		s.Close()
	}()
	s.log.Info("radius listening", "auth", s.cfg.RadiusAuthAddr, "acct", s.cfg.RadiusAcctAddr)
	return nil
}

// Close stops the listeners.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.authConn != nil {
		s.authConn.Close()
	}
	if s.acctConn != nil {
		s.acctConn.Close()
	}
}

func (s *Server) serve(ctx context.Context, conn *net.UDPConn, handler func([]byte, *net.UDPAddr)) {
	buf := make([]byte, 8192)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if s.closed {
				return
			}
			s.log.Warn("radius read", "err", err)
			continue
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])
		select {
		case s.sem <- struct{}{}:
			go func() {
				defer func() { <-s.sem }()
				handler(raw, addr)
			}()
		default:
			// Drop under flood instead of spawning unbounded goroutines.
		}
	}
}

func (s *Server) handleAuth(raw []byte, addr *net.UDPAddr) {
	req, err := Parse(raw)
	if err != nil || req.Code != CodeAccessRequest {
		return
	}
	secret, ok := s.secretForSource(addr.IP.String())
	if !ok {
		s.log.Warn("radius NAS not allowed", "from", addr.IP.String())
		return
	}
	if !VerifyMessageAuthenticator(raw, secret) {
		s.log.Warn("radius bad message-authenticator", "from", addr.IP.String())
		return
	}
	username := req.GetString(AttrUserName)
	passwordBytes, _ := req.Get(AttrUserPassword)
	password, err := DecryptUserPassword(passwordBytes, secret, req.Authenticator)
	if err != nil {
		s.reject(req, addr, "bad credentials", secret)
		return
	}
	mac := normalizeMAC(req.GetString(AttrCallingStationID))
	if s.store.GetSetting(model.SettingBlockRandomMAC) != "false" {
		valid, random := security.MACInfo(mac)
		if !valid || random {
			s.log.Info("radius reject random or invalid mac", "user", username, "mac", mac, "from", addr.IP.String())
			s.diagnosticReject(username, "random or invalid MAC", addr.IP.String(), mac)
			s.reject(req, addr, "random or invalid MAC address", secret)
			return
		}
	}
	grant, voucher, plan, userID, class, err := s.authenticate(username, password, mac)
	if err != nil {
		s.log.Info("radius reject", "user", username, "from", addr.IP.String(), "reason", err.Error())
		s.diagnosticReject(username, err.Error(), addr.IP.String(), mac)
		s.reject(req, addr, "access denied", secret)
		return
	}
	s.diagnostic(userID, username, "radius_accept", "", class, addr.IP.String(), mac)
	if userID != "" && mac != "" {
		_ = s.store.SetUserMAC(userID, mac)
	}
	resp := &Packet{Code: CodeAccessAccept, ID: req.ID}
	ent, entErr := s.store.GetActiveEntitlement(userID)
	down, up := plan.SpeedDownKbps, plan.SpeedUpKbps
	if entErr == nil {
		down, up = ent.EffectiveSpeeds(plan)
		if down != ent.SpeedDownKbps || up != ent.SpeedUpKbps {
			_ = s.store.SetEntitlementSpeed(ent.ID, down, up)
		}
		_ = s.store.SetEntitlementActiveAt(ent.ID, store.Now())
	}
	// Do not send Session-Timeout: the NAS would drop the session at the
	// original expiry time even after the administrator extends it. Expiry is
	// enforced by the service from the current entitlement data.
	resp.AddUint32(AttrAcctInterimInterval, 300)
	resp.AddString(AttrClass, class)
	if down > 0 || up > 0 {
		if down > 0 {
			resp.AddVendor(vendorWISPr, wisprMaxDown, uint32Bytes(uint32(down*1000)))
		}
		if up > 0 {
			resp.AddVendor(vendorWISPr, wisprMaxUp, uint32Bytes(uint32(up*1000)))
		}
		limit := mikrotikRate(down) + "/" + mikrotikRate(up)
		resp.AddVendor(vendorMikrotik, mikrotikRateLim, []byte(limit))
	}
	SignResponse(resp, req.Authenticator, secret)
	_, _ = s.authConn.WriteToUDP(resp.Encode(), addr)
	if grant != nil {
		s.log.Info("radius accept", "user", username, "kind", grant.Kind, "from", addr.IP.String())
	} else if voucher != nil {
		s.log.Info("radius accept", "user", username, "kind", "voucher", "from", addr.IP.String())
	} else if strings.HasPrefix(class, "local:") {
		s.log.Info("radius accept", "user", username, "kind", "local", "from", addr.IP.String())
	}
}

func (s *Server) authenticate(username, password, mac string) (*model.Grant, *model.Voucher, model.Plan, string, string, error) {
	if username == "" {
		return nil, nil, model.Plan{}, "", "", errors.New("empty username")
	}
	if g, err := s.store.GetGrantByUsername(username); err == nil {
		if g.ExpiresAt <= store.Now() {
			return nil, nil, model.Plan{}, "", "", errors.New("grant expired")
		}
		if !security.VerifySecret(g.PasswordHash, password) {
			return nil, nil, model.Plan{}, "", "", errors.New("bad password")
		}
		user, err := s.store.GetUser(g.UserID)
		if err != nil || user.Status != "active" {
			return nil, nil, model.Plan{}, "", "", errors.New("user blocked")
		}
		plan, err := s.store.GetPlan(g.PlanID)
		if err != nil {
			return nil, nil, model.Plan{}, "", "", errors.New("plan missing")
		}
		_ = s.store.ActivateOfflineTime(g.UserID, store.Now())
		if err := s.checkEntitlement(g.UserID, plan); err != nil {
			return nil, nil, model.Plan{}, "", "", err
		}
		if s.store.AdDue(g.UserID, plan, g, user.AdExempt) {
			return nil, nil, model.Plan{}, "", "", errors.New("ad required")
		}
		_ = s.store.MarkGrantUsed(g.ID)
		return &g, nil, plan, g.UserID, "grant:" + g.ID, nil
	}
	if u, err := s.store.GetUserByLogin(username); err == nil && u.Kind == model.UserLocal {
		if u.PasswordHash == "" || !security.VerifySecret(u.PasswordHash, password) {
			return nil, nil, model.Plan{}, "", "", errors.New("bad password")
		}
		if u.Status != "active" {
			return nil, nil, model.Plan{}, "", "", errors.New("user blocked")
		}
		ent, err := s.store.GetActiveEntitlement(u.ID)
		if err != nil {
			return nil, nil, model.Plan{}, "", "", errors.New("plan expired or exhausted")
		}
		plan, err := s.store.GetPlan(ent.PlanID)
		if err != nil {
			return nil, nil, model.Plan{}, "", "", errors.New("plan missing")
		}
		_ = s.store.ActivateOfflineTime(u.ID, store.Now())
		if err := s.checkEntitlement(u.ID, plan); err != nil {
			return nil, nil, model.Plan{}, "", "", err
		}
		return nil, nil, plan, u.ID, "local:" + u.ID, nil
	}
	v, err := s.store.GetVoucherByLogin(username)
	if err != nil {
		return nil, nil, model.Plan{}, "", "", errors.New("unknown user")
	}
	if v.Status != model.StateActive {
		return nil, nil, model.Plan{}, "", "", errors.New("voucher inactive")
	}
	if v.ExpiresAt > 0 && v.ExpiresAt <= store.Now() {
		return nil, nil, model.Plan{}, "", "", errors.New("voucher expired")
	}
	if v.BoundMACHash != "" && !strings.EqualFold(v.BoundMACHash, security.HMAC(s.cfg.MasterKey, mac)) {
		return nil, nil, model.Plan{}, "", "", errors.New("voucher bound to another device")
	}
	if !security.VerifySecret(v.PasswordHash, password) {
		return nil, nil, model.Plan{}, "", "", errors.New("bad voucher password")
	}
	ok, err := s.store.ConsumeVoucherUse(v.ID)
	if err != nil || !ok {
		return nil, nil, model.Plan{}, "", "", errors.New("voucher exhausted")
	}
	user, err := s.store.EnsureVoucherUser(v.Login)
	if err != nil {
		return nil, nil, model.Plan{}, "", "", err
	}
	if user.Status != "active" {
		return nil, nil, model.Plan{}, "", "", errors.New("user blocked")
	}
	plan, err := s.store.GetPlan(v.PlanID)
	if err != nil {
		return nil, nil, model.Plan{}, "", "", errors.New("voucher plan missing")
	}
	return nil, &v, plan, user.ID, "voucher:" + v.ID, nil
}

func (s *Server) reject(req *Packet, addr *net.UDPAddr, message, secret string) {
	resp := &Packet{Code: CodeAccessReject, ID: req.ID}
	resp.AddString(AttrReplyMessage, message)
	SignResponse(resp, req.Authenticator, secret)
	_, _ = s.authConn.WriteToUDP(resp.Encode(), addr)
}

func hasThrottle(p model.Plan) bool {
	return p.ThrottleDownKbps > 0 || p.ThrottleUpKbps > 0
}

// entitlementExhausted reports whether the traffic allowance of an entitlement
// is used up. A zero quota means unlimited traffic.
func entitlementExhausted(e model.Entitlement, p model.Plan) bool {
	return e.TrafficExhausted(p)
}

// checkEntitlement verifies that the user still has an active entitlement and
// applies throttling or daily-limit rules before an Access-Accept is sent.
func (s *Server) checkEntitlement(userID string, plan model.Plan) error {
	ent, err := s.store.GetActiveEntitlement(userID)
	if err != nil {
		return errors.New("plan expired or exhausted")
	}
	exhausted := entitlementExhausted(ent, plan)
	if exhausted {
		switch {
		case ent.Throttled:
			// The post-limit traffic allowance is used up.
			return errors.New("after-limit traffic exhausted")
		case plan.HasThrottle():
			// Main traffic is used up: start the post-limit phase.
			if err := s.store.StartThrottlePhase(ent.ID, plan); err != nil {
				return errors.New("cannot start post-limit phase")
			}
		default:
			return errors.New("plan expired or exhausted")
		}
	} else if down, up := ent.EffectiveSpeeds(plan); down != ent.SpeedDownKbps || up != ent.SpeedUpKbps {
		_ = s.store.SetEntitlementSpeed(ent.ID, down, up)
	}
	if s.adDue(userID, ent, plan) {
		return errors.New("ad view required")
	}
	return nil
}

// adDue reports whether the user must open the portal and watch an ad before
// the next authorization. VIP users are exempt.
func (s *Server) adDue(userID string, ent model.Entitlement, plan model.Plan) bool {
	if plan.AdIntervalMinutes <= 0 {
		return false
	}
	u, err := s.store.GetUser(userID)
	if err != nil {
		return false
	}
	return ent.AdDue(plan, u.AdExempt, store.Now())
}

func throttleDown(p model.Plan) int {
	if p.ThrottleDownKbps > 0 {
		return p.ThrottleDownKbps
	}
	return p.SpeedDownKbps
}

func throttleUp(p model.Plan) int {
	if p.ThrottleUpKbps > 0 {
		return p.ThrottleUpKbps
	}
	return p.SpeedUpKbps
}

func mikrotikRate(kbps int) string {
	if kbps <= 0 {
		return "0"
	}
	if kbps%1_000 == 0 {
		return fmt.Sprintf("%dM", kbps/1_000)
	}
	return fmt.Sprintf("%dK", kbps)
}

func (s *Server) handleAccounting(raw []byte, addr *net.UDPAddr) {
	req, err := Parse(raw)
	if err != nil || req.Code != CodeAccountingRequest {
		return
	}
	secret, ok := s.secretForSource(addr.IP.String())
	if !ok {
		s.log.Warn("radius accounting NAS not allowed", "from", addr.IP.String())
		return
	}
	if !VerifyMessageAuthenticator(raw, secret) {
		s.log.Warn("radius bad accounting message-authenticator", "from", addr.IP.String())
		return
	}
	if findAttr(raw, AttrMessageAuthenticator) < 0 && !VerifyRequestAuthenticator(raw, secret) {
		s.log.Warn("radius bad accounting authenticator", "from", addr.IP.String())
		return
	}
	status := req.GetUint32(AttrAcctStatusType)
	if status == AcctOn || status == AcctOff {
		s.accountingReply(req, addr, secret)
		return
	}
	username := req.GetString(AttrUserName)
	acctID := req.GetString(AttrAcctSessionID)
	if acctID == "" {
		acctID = username + "-" + strconv.FormatInt(time.Now().Unix(), 10)
	}
	userID, grantID := "", ""
	var plan model.Plan
	var planOK bool
	if g, err := s.store.GetGrantByUsername(username); err == nil {
		userID, grantID = g.UserID, g.ID
		if p, err := s.store.GetPlan(g.PlanID); err == nil {
			plan, planOK = p, true
		}
	} else if u, err := s.store.GetUserByLogin(username); err == nil {
		userID = u.ID
		if v, err := s.store.GetVoucherByLogin(username); err == nil {
			if p, err := s.store.GetPlan(v.PlanID); err == nil {
				plan, planOK = p, true
			}
		} else if ent, eerr := s.store.GetActiveEntitlement(u.ID); eerr == nil {
			if p, perr := s.store.GetPlan(ent.PlanID); perr == nil {
				plan, planOK = p, true
			}
		}
	}
	ip := ""
	if v, ok := req.Get(AttrFramedIPAddress); ok && len(v) == 4 {
		ip = net.IP(v).String()
	}
	nasIP := addr.IP.String()
	if v, ok := req.Get(AttrNASIPAddress); ok {
		switch len(v) {
		case 4, 16:
			nasIP = net.IP(v).String()
		}
	}
	callerMAC := normalizeMAC(req.GetString(AttrCallingStationID))
	sess := model.RadiusSession{
		AcctSessionID:  acctID,
		Username:       username,
		UserID:         userID,
		GrantID:        grantID,
		MACHash:        security.HMAC(s.cfg.MasterKey, callerMAC),
		MAC:            callerMAC,
		IP:             ip,
		NASIP:          nasIP,
		InputOctets:    int64(req.GetUint32(AttrAcctInputOctets)),
		OutputOctets:   int64(req.GetUint32(AttrAcctOutputOctets)),
		SessionTime:    int64(req.GetUint32(AttrAcctSessionTime)),
		TerminateCause: strconv.FormatUint(uint64(req.GetUint32(AttrAcctTerminateCause)), 10),
		Active:         status != AcctStop,
	}
	date := store.DateIn(s.cfg.Location, store.Now())
	updated, deltaIn, deltaOut, err := s.store.ApplyAccounting(sess, date)
	if err != nil {
		s.log.Error("radius accounting", "err", err)
		s.accountingReply(req, addr, secret)
		return
	}
	if status == AcctStart && grantID != "" {
		_ = s.store.SetGrantSession(grantID, acctID)
	}
	if status == AcctStop && userID != "" {
		// Freeze active-time plans at the moment the session ended, then let
		// the next authorization show the ad again.
		_ = s.store.ActivateOfflineTime(userID, store.Now())
		_ = s.store.ResetUserGrantsAd(userID)
	} else if userID != "" {
		if ent, eerr := s.store.GetActiveEntitlement(userID); eerr == nil {
			_ = s.store.SetEntitlementActiveAt(ent.ID, store.Now())
		}
	}
	s.accountingReply(req, addr, secret)
	s.enforceQuota(updated, plan, planOK, deltaIn+deltaOut)
}

func (s *Server) accountingReply(req *Packet, addr *net.UDPAddr, secret string) {
	resp := &Packet{Code: CodeAccountingResponse, ID: req.ID}
	SignResponse(resp, req.Authenticator, secret)
	_, _ = s.acctConn.WriteToUDP(resp.Encode(), addr)
}

func (s *Server) enforceQuota(sess model.RadiusSession, plan model.Plan, planOK bool, delta int64) {
	if sess.UserID == "" || delta <= 0 {
		return
	}
	if expired, err := s.store.GetLatestEntitlement(sess.UserID); err == nil {
		if expired.EndsAt > 0 && expired.EndsAt <= store.Now() {
			_ = s.store.DeactivateEntitlement(expired.ID)
			s.log.Info("plan time exhausted", "user_id", sess.UserID, "session", sess.AcctSessionID)
			s.diagnostic(sess.UserID, sess.Username, "expired", "", sess.AcctSessionID, sess.NASIP, sess.MAC)
			go s.DisconnectSessionCause(sess, "plan-timeout")
			return
		}
	}
	if ent, err := s.store.GetActiveEntitlement(sess.UserID); err == nil {
		exhausted, _ := s.store.ConsumeEntitlementTraffic(ent.ID, delta)
		if exhausted {
			if planOK && !ent.Throttled && plan.HasThrottle() {
				_ = s.store.StartThrottlePhase(ent.ID, plan)
				s.log.Info("main quota exhausted, starting post-limit phase",
					"user_id", sess.UserID, "session", sess.AcctSessionID,
					"post_limit_bytes", plan.ThrottleBytes)
				s.diagnostic(sess.UserID, sess.Username, "post_limit", "", sess.AcctSessionID, sess.NASIP, sess.MAC)
				// Apply the post-limit speed without dropping the session.
				if err := s.CoAUser(sess.UserID); err == nil {
					s.log.Info("post-limit speed applied via CoA", "user_id", sess.UserID, "session", sess.AcctSessionID)
					return
				} else {
					s.log.Warn("coa after post-limit failed, disconnecting",
						"user_id", sess.UserID, "session", sess.AcctSessionID, "err", err)
				}
			} else {
				s.log.Info("quota exhausted", "user_id", sess.UserID, "session", sess.AcctSessionID)
				s.diagnostic(sess.UserID, sess.Username, "quota_exhausted", "", sess.AcctSessionID, sess.NASIP, sess.MAC)
			}
			// Access ended or CoA failed: drop the session. The next RADIUS
			// authorization builds the queue from the new entitlement speed.
			_ = s.store.DeactivateEntitlement(ent.ID)
			go s.DisconnectSessionCause(sess, "quota")
			return
		}
		if planOK && !entitlementExhausted(ent, plan) {
			// Traffic was added or the daily allowance was reset while the
			// session was still running, or a stale post-limit speed is
			// stored from an older version: go back to the normal speed.
			down, up := ent.EffectiveSpeeds(plan)
			if down != ent.SpeedDownKbps || up != ent.SpeedUpKbps {
				_ = s.store.SetEntitlementSpeed(ent.ID, down, up)
				if err := s.CoAUser(sess.UserID); err != nil {
					s.log.Warn("coa to restore speed", "user_id", sess.UserID, "err", err)
				}
			}
		}
	}
}

// CoAAllActive re-applies entitlement speed/time limits to all active
// sessions. Used after a scheduled daily traffic reset.
func (s *Server) CoAAllActive() {
	sessions, err := s.store.ListActiveSessions(1000)
	if err != nil {
		return
	}
	seen := map[string]bool{}
	for _, sess := range sessions {
		if sess.UserID == "" || seen[sess.UserID] {
			continue
		}
		seen[sess.UserID] = true
		if err := s.CoAUser(sess.UserID); err != nil {
			s.log.Warn("coa after daily reset", "user_id", sess.UserID, "err", err)
		}
	}
}

// EnforceExpired disconnects sessions whose entitlement time has expired and
// applies the periodic forced-ad break.
func (s *Server) EnforceExpired() {
	sessions, err := s.store.ListActiveSessions(1000)
	if err != nil {
		return
	}
	for _, sess := range sessions {
		if sess.UserID == "" {
			continue
		}
		ent, err := s.store.GetLatestEntitlement(sess.UserID)
		if err != nil {
			continue
		}
		if ent.EndsAt > 0 && ent.EndsAt <= store.Now() {
			_ = s.store.DeactivateEntitlement(ent.ID)
			s.log.Info("plan time exhausted, disconnecting", "user_id", sess.UserID, "session", sess.AcctSessionID)
			s.diagnostic(sess.UserID, sess.Username, "expired", "", sess.AcctSessionID, sess.NASIP, sess.MAC)
			if err := s.DisconnectSessionCause(sess, "plan-timeout"); err != nil {
				s.log.Warn("disconnect expired session", "session", sess.AcctSessionID, "err", err)
			}
			continue
		}
	}
}

func (s *Server) enforceLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if n, err := s.store.DeactivateStaleSessions(store.Now() - 15*60); err == nil && n > 0 {
				s.log.Info("stale radius sessions deactivated", "count", n)
			}
			if n, err := s.store.ResetDailyTraffic(store.Now(), s.cfg.Location); err != nil {
				s.log.Warn("daily traffic reset", "err", err)
			} else if n > 0 {
				s.log.Info("daily traffic reset", "entitlements", n)
				s.CoAAllActive()
			}
			if s.cfg.AuthExportURL != "" {
				cutoff := store.Now() - int64(s.cfg.AuthLogBufferHours)*3600
				s.store.CleanupExportedAuthEvents(cutoff)
				s.store.CleanupExportedSessionLogs(cutoff)
			} else {
				cutoff := store.Now() - int64(s.store.LogRetentionDays())*86400
				s.store.CleanupAuthEvents(cutoff)
				s.store.CleanupRadiusSessions(cutoff)
			}
			s.enforceIdleTimeouts(store.Now())
			s.EnforceExpired()
		}
	}
}

// enforceIdleTimeouts disconnects sessions that have not passed any traffic
// for the effective idle timeout. The plan value overrides the global one;
// -1 means inherit and 0 means disabled.
func (s *Server) enforceIdleTimeouts(now int64) {
	global := 0
	if v := strings.TrimSpace(s.store.GetSetting(model.SettingIdleTimeoutMinutes)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			global = n
		}
	}
	items, err := s.store.ListActiveSessionsWithPlanIdle()
	if err != nil {
		s.log.Warn("idle sessions", "err", err)
		return
	}
	for _, item := range items {
		minutes := item.PlanIdle
		if minutes < 0 {
			minutes = global
		}
		if minutes <= 0 {
			continue
		}
		last := item.Session.LastTrafficAt
		if last <= 0 {
			last = item.Session.StartedAt
		}
		if last <= 0 || now-last < int64(minutes)*60 {
			continue
		}
		if err := s.DisconnectSessionCause(item.Session, "idle-timeout"); err != nil {
			s.log.Warn("idle disconnect", "acct_session_id", item.Session.AcctSessionID, "err", err)
			continue
		}
		s.log.Info("idle session disconnected",
			"acct_session_id", item.Session.AcctSessionID,
			"username", item.Session.Username,
			"minutes", minutes)
	}
}

// DisconnectUser disconnects all active sessions of a user as an explicit
// administrative action.
func (s *Server) DisconnectUser(userID string) error {
	return s.DisconnectUserCause(userID, "admin-disconnect")
}

// DisconnectUserCause disconnects all active sessions and records the given
// local terminate cause. Internal enforcers use it to distinguish timeouts
// from manual administrator actions.
func (s *Server) DisconnectUserCause(userID, cause string) error {
	sessions, err := s.store.SessionsForUser(userID)
	if err != nil {
		return err
	}
	var last error
	for _, sess := range sessions {
		if err := s.DisconnectSessionCause(sess, cause); err != nil {
			last = err
		}
	}
	return last
}

// DisconnectSession sends a Disconnect-Request to the NAS. It is kept for
// explicit administrator actions; internal enforcement must use
// DisconnectSessionCause.
func (s *Server) DisconnectSession(sess model.RadiusSession) error {
	return s.DisconnectSessionCause(sess, "admin-disconnect")
}

// DisconnectSessionCause sends a Disconnect-Request to the NAS and records
// the supplied local terminate cause.
func (s *Server) DisconnectSessionCause(sess model.RadiusSession, cause string) error {
	nas := normalizeNASIP(sess.NASIP)
	if nas == "" {
		s.store.DeactivateSession(sess.AcctSessionID, cause)
		s.freezeAfterDisconnect(sess)
		return errors.New("session has no NAS address")
	}
	if cause == "" {
		cause = "admin-disconnect"
	}
	attempt := func(withAcctID, withIP bool) (string, bool) {
		p := &Packet{Code: CodeDisconnectRequest, ID: randomID()}
		p.AddString(AttrUserName, sess.Username)
		if withAcctID && sess.AcctSessionID != "" {
			p.AddString(AttrAcctSessionID, sess.AcctSessionID)
		}
		if withIP && sess.IP != "" {
			p.AddIP(AttrFramedIPAddress, sess.IP)
		}
		resp, err := s.exchange(p, nas, sess.AcctSessionID)
		if err == nil && resp.Code == CodeDisconnectACK {
			return "", true
		}
		return responseError(resp, err), false
	}

	// RouterOS HotSpot identifies the session best with User-Name,
	// Acct-Session-Id and Framed-IP-Address.
	first, ok := attempt(true, true)
	if ok {
		_ = s.store.MarkSessionClosed(sess.AcctSessionID, cause)
		s.freezeAfterDisconnect(sess)
		return nil
	}
	// Some versions NAK Acct-Session-Id but accept User-Name + IP.
	second, ok := attempt(false, true)
	if ok {
		_ = s.store.MarkSessionClosed(sess.AcctSessionID, cause)
		s.freezeAfterDisconnect(sess)
		return nil
	}
	// Last resort: User-Name only. This disconnects all sessions of the user.
	third, ok := attempt(false, false)
	if ok {
		_ = s.store.MarkSessionClosed(sess.AcctSessionID, cause)
		s.freezeAfterDisconnect(sess)
		return nil
	}
	s.store.DeactivateSession(sess.AcctSessionID, cause)
	s.freezeAfterDisconnect(sess)
	return fmt.Errorf("disconnect: %s; with IP: %s; user only: %s", first, second, third)
}

func (s *Server) freezeAfterDisconnect(sess model.RadiusSession) {
	if sess.UserID == "" {
		return
	}
	_ = s.store.ActivateOfflineTime(sess.UserID, store.Now())
}

func responseError(resp *Packet, err error) string {
	if err != nil {
		return err.Error()
	}
	if resp == nil {
		return "no response"
	}
	msg := fmt.Sprintf("code %d", resp.Code)
	if cause := resp.GetUint32(AttrErrorCause); cause != 0 {
		msg += fmt.Sprintf(", error-cause %d", cause)
	}
	if text := resp.GetString(AttrReplyMessage); text != "" {
		msg += ": " + text
	}
	return msg
}

// CoAUser pushes new speed/time limits to active sessions. If CoA is not
// acknowledged, the session is disconnected so the client re-authenticates.
func (s *Server) CoAUser(userID string) error {
	ent, err := s.store.GetActiveEntitlement(userID)
	if err != nil {
		return s.DisconnectUserCause(userID, "coa-failed")
	}
	plan, err := s.store.GetPlan(ent.PlanID)
	if err != nil {
		return err
	}
	sessions, err := s.store.SessionsForUser(userID)
	if err != nil {
		return err
	}
	var last error
	for _, sess := range sessions {
		p := &Packet{Code: CodeCoARequest, ID: randomID()}
		p.AddString(AttrUserName, sess.Username)
		p.AddString(AttrAcctSessionID, sess.AcctSessionID)
		if sess.IP != "" {
			p.AddIP(AttrFramedIPAddress, sess.IP)
		}
		timeout := store.RemainingSeconds(ent.EndsAt, plan.DurationSec)
		if timeout > 0 {
			p.AddUint32(AttrSessionTimeout, uint32(timeout))
		}
		down, up := ent.EffectiveSpeeds(plan)
		if down > 0 {
			p.AddVendor(vendorWISPr, wisprMaxDown, uint32Bytes(uint32(down*1000)))
		}
		if up > 0 {
			p.AddVendor(vendorWISPr, wisprMaxUp, uint32Bytes(uint32(up*1000)))
		}
		p.AddVendor(vendorMikrotik, mikrotikRateLim, []byte(mikrotikRate(down)+"/"+mikrotikRate(up)))
		resp, err := s.exchange(p, normalizeNASIP(sess.NASIP), sess.AcctSessionID)
		if err != nil || (resp.Code != CodeCoAACK && resp.Code != CodeDisconnectACK) {
			last = fmt.Errorf("coa failed: %v", err)
			s.diagnostic(userID, sess.Username, "coa_fail", last.Error(), sess.AcctSessionID, sess.NASIP, sess.MAC)
			if err := s.DisconnectSessionCause(sess, "coa-failed"); err != nil {
				last = err
			}
		} else {
			s.diagnostic(userID, sess.Username, "coa_ok", "", sess.AcctSessionID, sess.NASIP, sess.MAC)
		}
	}
	return last
}

// diagnostic records an authorization event for the user diagnostics page.
func (s *Server) diagnostic(userID, username, kind, reason, detail, ip, mac string) {
	s.store.AddAuthEvent(store.AuthEvent{
		UserID: userID, Username: username, Kind: kind, Reason: reason,
		Detail: detail, IP: ip, MAC: mac,
	})
}

// diagnosticReject records a rejected authorization and resolves the user ID
// from the grant username or local login when possible.
func (s *Server) diagnosticReject(username, reason, ip, mac string) {
	userID := ""
	if g, err := s.store.GetGrantByUsername(username); err == nil {
		userID = g.UserID
	} else if u, err := s.store.GetUserByLogin(username); err == nil {
		userID = u.ID
	}
	s.diagnostic(userID, username, "radius_reject", reason, "", ip, mac)
}

func (s *Server) exchange(p *Packet, nasIP, acctID string) (*Packet, error) {
	nasIP = normalizeNASIP(nasIP)
	if nasIP == "" {
		return nil, errors.New("invalid NAS address")
	}
	secret, ok := s.secretForNAS(nasIP)
	if !ok {
		return nil, errors.New("NAS is not allowed")
	}
	raw := SignCoARequest(p, secret)
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(nasIP, "3799"))
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(raw); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	resp, err := Parse(buf[:n])
	if err != nil {
		return nil, err
	}
	// Verify the response authenticator in constant time.
	want := ResponseAuthenticator(resp.Code, resp.ID, n, p.Authenticator, buf[20:n], secret)
	if !hmac.Equal(want[:], resp.Authenticator[:]) {
		return nil, errors.New("radius: invalid response authenticator")
	}
	_ = acctID
	return resp, nil
}

func normalizeNASIP(v string) string {
	v = strings.TrimSpace(v)
	if ip := net.ParseIP(v); ip != nil {
		return ip.String()
	}
	if len(v) == 4 || len(v) == 16 {
		return net.IP([]byte(v)).String()
	}
	return v
}

func randomID() uint8 {
	b := []byte(security.RandomHex(1))
	if len(b) == 0 {
		return uint8(time.Now().UnixNano())
	}
	v, _ := strconv.ParseUint(string(b), 16, 8)
	return uint8(v)
}

func uint32Bytes(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func normalizeMAC(v string) string {
	var hexPart strings.Builder
	for _, r := range strings.ToUpper(v) {
		if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'F') {
			hexPart.WriteRune(r)
		}
	}
	raw := hexPart.String()
	if len(raw) != 12 {
		return strings.ToUpper(strings.TrimSpace(v))
	}
	return raw[0:2] + ":" + raw[2:4] + ":" + raw[4:6] + ":" + raw[6:8] + ":" + raw[8:10] + ":" + raw[10:12]
}

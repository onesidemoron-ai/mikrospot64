// Package auth implements phone/SMS/call/voucher authorization and grants.
package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"hotspot/internal/config"
	"hotspot/internal/model"
	"hotspot/internal/phone"
	"hotspot/internal/security"
	"hotspot/internal/sms"
	"hotspot/internal/store"
)

var (
	ErrInvalidPhone   = errors.New("invalid phone number")
	ErrRateLimited    = errors.New("too many requests")
	ErrNoTrunk        = errors.New("no sip trunk configured")
	ErrInvalidCode    = errors.New("invalid code")
	ErrExpired        = errors.New("request expired")
	ErrTooManyTries   = errors.New("too many attempts")
	ErrNotFound       = errors.New("request not found")
	ErrVoucherInvalid = errors.New("voucher invalid")
	ErrCouponInvalid  = errors.New("coupon invalid")
	ErrNoActivePlan   = errors.New("no active plan")
	ErrReauthDenied   = errors.New("reauthorization denied")
	ErrLoginTaken     = errors.New("login already in use")
	ErrInvalidLogin   = errors.New("invalid login")
	ErrWeakPassword   = errors.New("password too short")
	ErrSMSUnavailable = errors.New("sms is unavailable")
)

// ReuseCooldownError reports that a plan with scheduled reuse cannot be issued
// yet. Until is the Unix timestamp when the next issue becomes possible.
type ReuseCooldownError struct {
	Until int64
}

func (e *ReuseCooldownError) Error() string {
	return fmt.Sprintf("plan reuse cooldown until %d", e.Until)
}

// NoActivePlanError reports that the guest's previous plan has ended. PlanName
// lets the portal show the plan the guest actually had instead of the default.
type NoActivePlanError struct {
	PlanName string
}

func (e *NoActivePlanError) Error() string {
	if e.PlanName == "" {
		return "no active plan"
	}
	return "no active plan: " + e.PlanName
}

func (e *NoActivePlanError) Unwrap() error { return ErrNoActivePlan }

// Credentials are HotSpot login credentials returned to the portal.
type Credentials struct {
	Username  string `json:"username"`
	Password  string `json:"password"`
	ExpiresAt int64  `json:"expires_at"`
	LinkLogin string `json:"link_login,omitempty"`
}

// Status is a polled authorization status.
type Status struct {
	Status    string       `json:"status"`
	Method    string       `json:"method"`
	ExpiresIn int64        `json:"expires_in"`
	Fallback  string       `json:"fallback_method,omitempty"`
	Grant     *Credentials `json:"grant,omitempty"`
	SIPNumber string       `json:"sip_number,omitempty"`
	CallNote  string       `json:"call_note,omitempty"`
}

// Service coordinates authorization requests.
type Service struct {
	store *store.Store
	cfg   *config.Config
	sms   *sms.Service
	log   *slog.Logger
	// callMu serializes call completion. SIP retransmissions arrive as
	// separate goroutines; without it the same INVITE can create duplicate
	// grants and entitlements.
	callMu sync.Mutex
	// OnEntitlementChange is called after a coupon change so the caller can
	// send CoA/Disconnect to the NAS.
	OnEntitlementChange func(userID string)
}

// New creates an auth service.
func New(st *store.Store, cfg *config.Config, smsSvc *sms.Service, log *slog.Logger) *Service {
	return &Service{store: st, cfg: cfg, sms: smsSvc, log: log}
}

// NormalizePhone validates and normalizes a phone number.
func (s *Service) NormalizePhone(raw string) (string, error) {
	e164, err := phone.Normalize(raw, s.cfg.SMSDefaultCountry, s.cfg.SMSAllowedCountries)
	if err != nil {
		return "", ErrInvalidPhone
	}
	return e164, nil
}

// StartCall creates a pending call authorization request.
// checkReauthAllowed blocks a new phone authorization when the last plan
// explicitly forbids re-authorization after it has ended.
func (s *Service) checkReauthAllowed(e164 string) error {
	u, err := s.store.GetUserByPhoneHMAC(security.HMAC(s.cfg.MasterKey, e164))
	if err != nil {
		return nil
	}
	if _, err := s.store.GetActiveEntitlement(u.ID); err == nil {
		return nil
	}
	last, err := s.store.GetLastEntitlement(u.ID)
	if err != nil {
		return nil
	}
	if last.RevokedAt > 0 {
		return ErrReauthDenied
	}
	plan, perr := s.store.GetPlan(last.PlanID)
	if perr != nil {
		return nil
	}
	if plan.Active && plan.ReuseIntervalMin > 0 && last.RevokedAt == 0 {
		until := reuseAvailableAt(last, plan)
		if store.Now() < until {
			return &ReuseCooldownError{Until: until}
		}
		return nil
	}
	if plan.DenyReauth {
		return ErrReauthDenied
	}
	return nil
}

// StartCall creates a pending call authorization request.
func (s *Service) StartCall(phoneRaw, ip, macHash string) (model.CallAuthRequest, error) {
	e164, err := s.NormalizePhone(phoneRaw)
	if err != nil {
		return model.CallAuthRequest{}, err
	}
	if err := s.checkReauthAllowed(e164); err != nil {
		return model.CallAuthRequest{}, err
	}
	phoneHMAC := security.HMAC(s.cfg.MasterKey, e164)
	now := store.Now()
	if s.store.CountCallRequestsForPhone(phoneHMAC, now-600) >= 5 {
		return model.CallAuthRequest{}, ErrRateLimited
	}
	if strings.TrimSpace(ip) != "" && s.store.CountCallRequestsFromIP(ip, now-600) >= 30 {
		return model.CallAuthRequest{}, ErrRateLimited
	}
	trunks, err := s.store.ListTrunks(true)
	if err != nil || len(trunks) == 0 || !s.cfg.SIPEnabled {
		return model.CallAuthRequest{}, ErrNoTrunk
	}
	trunk, ok := model.PickSIPTrunk(trunks)
	if !ok {
		return model.CallAuthRequest{}, ErrNoTrunk
	}
	phoneEnc, err := security.Encrypt(s.cfg.MasterKey, e164)
	if err != nil {
		return model.CallAuthRequest{}, err
	}
	req := model.CallAuthRequest{
		PhoneHMAC: phoneHMAC,
		PhoneEnc:  phoneEnc,
		TrunkID:   trunk.ID,
		DID:       phone.Digits(trunk.PhoneNumber()),
		Status:    model.StatusPending,
		ExpiresAt: store.Now() + int64(s.cfg.CallTTL.Seconds()),
		IP:        ip,
		MACHash:   macHash,
	}
	if err := s.store.CreateCallAuth(req); err != nil {
		return model.CallAuthRequest{}, err
	}
	// Re-read so the generated id is returned.
	return s.store.FindPendingCall(req.PhoneHMAC, req.DID, store.Now())
}

// StartSMS creates an OTP request and queues an SMS.
func (s *Service) StartSMS(phoneRaw, ip, macHash, linkLogin string) (model.AuthRequest, error) {
	e164, err := s.NormalizePhone(phoneRaw)
	if err != nil {
		return model.AuthRequest{}, err
	}
	if err := s.checkReauthAllowed(e164); err != nil {
		return model.AuthRequest{}, err
	}
	phoneHMAC := security.HMAC(s.cfg.MasterKey, e164)
	if s.cfg.SMSMaxPerPhoneDay > 0 {
		used := s.store.CountSMSToPhone(phoneHMAC, startOfDay(s.cfg.Location))
		if used >= s.cfg.SMSMaxPerPhoneDay {
			return model.AuthRequest{}, ErrRateLimited
		}
	}
	code := security.RandomCode(6)
	phoneEnc, err := security.Encrypt(s.cfg.MasterKey, e164)
	if err != nil {
		return model.AuthRequest{}, err
	}
	_ = s.store.CancelPendingAuthRequests(phoneHMAC, model.MethodSMS)
	req := model.AuthRequest{
		ID:          "ar_" + security.RandomHex(12),
		PhoneHMAC:   phoneHMAC,
		PhoneEnc:    phoneEnc,
		Method:      model.MethodSMS,
		CodeHash:    security.HashSecret(code),
		Status:      model.StatusPending,
		ExpiresAt:   store.Now() + int64(s.cfg.OTPTTL.Seconds()),
		MaxAttempts: s.cfg.OTPMaxAttempts,
		IP:          ip,
		MACHash:     macHash,
		LinkLogin:   linkLogin,
	}
	if err := s.store.CreateAuthRequest(req); err != nil {
		return model.AuthRequest{}, err
	}
	created, err := s.store.GetAuthRequest(req.ID)
	if err != nil {
		return model.AuthRequest{}, err
	}
	if s.sms == nil {
		_ = s.store.UpdateAuthRequestStatus(created.ID, model.StatusFailed, "", "")
		return model.AuthRequest{}, ErrSMSUnavailable
	}
	if _, err := s.sms.EnqueueOTP(context.Background(), e164, phoneHMAC, phoneEnc, code, int(s.cfg.OTPTTL.Minutes())); err != nil {
		// With no gateway the code is still valid and is written to the SMS
		// log, so an administrator can read it to the guest. Keep the request
		// pending instead of failing it.
		if errors.Is(err, sms.ErrNoGateway) {
			return created, nil
		}
		_ = s.store.UpdateAuthRequestStatus(created.ID, model.StatusFailed, "", "")
		return model.AuthRequest{}, ErrSMSUnavailable
	}
	return created, nil
}

// StartManual creates a pending request for manual approval by an operator.
// It does not send SMS and does not require a SIP trunk, which makes it usable
// for testing and for guests without a working SMS/call channel.
func (s *Service) StartManual(phoneRaw, ip, macHash, linkLogin string) (model.AuthRequest, error) {
	e164, err := s.NormalizePhone(phoneRaw)
	if err != nil {
		return model.AuthRequest{}, err
	}
	phoneHMAC := security.HMAC(s.cfg.MasterKey, e164)
	if existing, err := s.store.FindPendingAuthRequest(phoneHMAC, model.MethodManual, store.Now()); err == nil {
		return existing, nil
	}
	if s.store.CountManualRequestsSince(phoneHMAC, store.Now()-600) >= 10 {
		return model.AuthRequest{}, ErrRateLimited
	}
	if strings.TrimSpace(ip) != "" && s.store.CountManualRequestsFromIP(ip, store.Now()-600) >= 30 {
		return model.AuthRequest{}, ErrRateLimited
	}
	phoneEnc, err := security.Encrypt(s.cfg.MasterKey, e164)
	if err != nil {
		return model.AuthRequest{}, err
	}
	req := model.AuthRequest{
		ID:        "ar_" + security.RandomHex(12),
		PhoneHMAC: phoneHMAC,
		PhoneEnc:  phoneEnc,
		Method:    model.MethodManual,
		Status:    model.StatusPending,
		ExpiresAt: store.Now() + 15*60,
		IP:        ip,
		MACHash:   macHash,
		LinkLogin: linkLogin,
	}
	if err := s.store.CreateAuthRequest(req); err != nil {
		return model.AuthRequest{}, err
	}
	return s.store.GetAuthRequest(req.ID)
}

// ResendSMS replaces the OTP code and queues a new SMS.
func (s *Service) ResendSMS(requestID string) (model.AuthRequest, error) {
	req, err := s.store.GetAuthRequest(requestID)
	if err != nil {
		return model.AuthRequest{}, ErrNotFound
	}
	if req.Status != model.StatusPending || req.ExpiresAt <= store.Now() {
		return model.AuthRequest{}, ErrExpired
	}
	if store.Now()-req.UpdatedAt < int64(s.cfg.OTPResend.Seconds()) {
		return model.AuthRequest{}, ErrRateLimited
	}
	e164, err := security.Decrypt(s.cfg.MasterKey, req.PhoneEnc)
	if err != nil {
		return model.AuthRequest{}, err
	}
	if s.cfg.SMSMaxPerPhoneDay > 0 {
		used := s.store.CountSMSToPhone(req.PhoneHMAC, startOfDay(s.cfg.Location))
		if used >= s.cfg.SMSMaxPerPhoneDay {
			return model.AuthRequest{}, ErrRateLimited
		}
	}
	code := security.RandomCode(6)
	if err := s.store.SetAuthRequestCode(req.ID, security.HashSecret(code), store.Now()+int64(s.cfg.OTPTTL.Seconds())); err != nil {
		return model.AuthRequest{}, err
	}
	if s.sms == nil {
		return model.AuthRequest{}, ErrSMSUnavailable
	}
	if _, err := s.sms.EnqueueOTP(context.Background(), e164, req.PhoneHMAC, req.PhoneEnc, code, int(s.cfg.OTPTTL.Minutes())); err != nil {
		if errors.Is(err, sms.ErrNoGateway) {
			req, _ = s.store.GetAuthRequest(req.ID)
			return req, nil
		}
		return model.AuthRequest{}, ErrSMSUnavailable
	}
	req, _ = s.store.GetAuthRequest(req.ID)
	return req, nil
}

// VerifySMS checks an OTP and issues a grant.
func (s *Service) VerifySMS(requestID, code, macHash string) (model.Grant, error) {
	req, err := s.store.GetAuthRequest(requestID)
	if err != nil {
		return model.Grant{}, ErrNotFound
	}
	if req.Status != model.StatusPending {
		if req.Status == model.StatusVerified && req.GrantID != "" {
			return s.store.GetGrant(req.GrantID)
		}
		return model.Grant{}, ErrExpired
	}
	if req.ExpiresAt <= store.Now() {
		_ = s.store.UpdateAuthRequestStatus(req.ID, model.StatusExpired, "", "")
		return model.Grant{}, ErrExpired
	}
	attempts, err := s.store.IncAuthAttempts(req.ID)
	if err != nil {
		return model.Grant{}, err
	}
	if attempts > req.MaxAttempts {
		_ = s.store.UpdateAuthRequestStatus(req.ID, model.StatusFailed, "", "")
		return model.Grant{}, ErrTooManyTries
	}
	if !security.VerifySecret(req.CodeHash, strings.TrimSpace(code)) {
		if attempts >= req.MaxAttempts {
			_ = s.store.UpdateAuthRequestStatus(req.ID, model.StatusFailed, "", "")
			return model.Grant{}, ErrTooManyTries
		}
		return model.Grant{}, ErrInvalidCode
	}
	e164, err := security.Decrypt(s.cfg.MasterKey, req.PhoneEnc)
	if err != nil {
		return model.Grant{}, err
	}
	user, err := s.store.UpsertPhoneUser(req.PhoneHMAC, req.PhoneEnc)
	if err != nil {
		return model.Grant{}, err
	}
	plan, err := s.defaultPlan()
	if err != nil {
		return model.Grant{}, err
	}
	grant, err := s.createGrant(user.ID, plan, model.MethodSMS, false)
	if err != nil {
		return model.Grant{}, err
	}
	if err := s.store.UpdateAuthRequestStatus(req.ID, model.StatusVerified, grant.ID, user.ID); err != nil {
		return model.Grant{}, err
	}
	_ = e164
	return grant, nil
}

// CompleteCall is called by the SIP listener after a matching INVITE.
func (s *Service) CompleteCall(call model.CallAuthRequest, callID, fromE164 string) (model.Grant, error) {
	s.callMu.Lock()
	defer s.callMu.Unlock()
	if fresh, err := s.store.GetCallAuth(call.ID); err == nil {
		call = fresh
	}
	if call.Status == model.StatusVerified && call.GrantID != "" {
		return s.store.GetGrant(call.GrantID)
	}
	if call.Status != model.StatusPending || call.ExpiresAt <= store.Now() {
		return model.Grant{}, ErrExpired
	}
	e164, err := security.Decrypt(s.cfg.MasterKey, call.PhoneEnc)
	if err != nil {
		return model.Grant{}, err
	}
	user, err := s.store.UpsertPhoneUser(call.PhoneHMAC, call.PhoneEnc)
	if err != nil {
		return model.Grant{}, err
	}
	plan, err := s.defaultPlan()
	if err != nil {
		return model.Grant{}, err
	}
	grant, err := s.createGrant(user.ID, plan, model.MethodCall, false)
	if err != nil {
		return model.Grant{}, err
	}
	fromEnc, _ := security.Encrypt(s.cfg.MasterKey, fromE164)
	if err := s.store.MarkCallVerified(call.ID, callID, fromEnc, grant.ID); err != nil {
		return model.Grant{}, err
	}
	_ = e164
	return grant, nil
}

// ApproveAuthRequest manually approves a pending OTP or manual request and
// issues a grant. The portal polling this request receives the credentials on
// its next poll, so the guest does not need SMS or a call.
func (s *Service) ApproveAuthRequest(requestID, planID string) (model.Grant, error) {
	req, err := s.store.GetAuthRequest(requestID)
	if err != nil {
		return model.Grant{}, ErrNotFound
	}
	if req.Status == model.StatusVerified && req.GrantID != "" {
		return s.store.GetGrant(req.GrantID)
	}
	if req.Status != model.StatusPending {
		return model.Grant{}, ErrExpired
	}
	if req.ExpiresAt <= store.Now() {
		_ = s.store.UpdateAuthRequestStatus(req.ID, model.StatusExpired, "", "")
		return model.Grant{}, ErrExpired
	}
	plan, err := s.planForApproval(planID)
	if err != nil {
		return model.Grant{}, err
	}
	user, err := s.store.UpsertPhoneUser(req.PhoneHMAC, req.PhoneEnc)
	if err != nil {
		return model.Grant{}, err
	}
	kind := req.Method
	if kind != model.MethodSMS {
		kind = model.MethodManual
	}
	grant, err := s.createGrant(user.ID, plan, kind, true)
	if err != nil {
		return model.Grant{}, err
	}
	if err := s.store.UpdateAuthRequestStatus(req.ID, model.StatusVerified, grant.ID, user.ID); err != nil {
		return model.Grant{}, err
	}
	return grant, nil
}

// ApproveCall manually approves a pending incoming-call request.
func (s *Service) ApproveCall(callID, planID string) (model.Grant, error) {
	call, err := s.store.GetCallAuth(callID)
	if err != nil {
		return model.Grant{}, ErrNotFound
	}
	if call.Status == model.StatusVerified && call.GrantID != "" {
		return s.store.GetGrant(call.GrantID)
	}
	if call.Status != model.StatusPending {
		return model.Grant{}, ErrExpired
	}
	if call.ExpiresAt <= store.Now() {
		_ = s.store.UpdateCallAuthStatus(call.ID, model.StatusExpired)
		return model.Grant{}, ErrExpired
	}
	plan, err := s.planForApproval(planID)
	if err != nil {
		return model.Grant{}, err
	}
	user, err := s.store.UpsertPhoneUser(call.PhoneHMAC, call.PhoneEnc)
	if err != nil {
		return model.Grant{}, err
	}
	grant, err := s.createGrant(user.ID, plan, model.MethodCall, true)
	if err != nil {
		return model.Grant{}, err
	}
	fromEnc := call.FromNumberEnc
	if fromEnc == "" {
		fromEnc = call.PhoneEnc
	}
	if err := s.store.MarkCallVerified(call.ID, "manual-"+call.ID, fromEnc, grant.ID); err != nil {
		return model.Grant{}, err
	}
	return grant, nil
}

// RejectAuthRequest cancels a pending OTP/manual request.
func (s *Service) RejectAuthRequest(requestID string) error {
	return s.store.UpdateAuthRequestStatus(requestID, model.StatusCancelled, "", "")
}

// RejectCall cancels a pending incoming-call request.
func (s *Service) RejectCall(callID string) error {
	return s.store.UpdateCallAuthStatus(callID, model.StatusCancelled)
}

func (s *Service) planForApproval(planID string) (model.Plan, error) {
	if strings.TrimSpace(planID) != "" {
		plan, err := s.store.GetPlan(planID)
		if err != nil || !plan.Active {
			return model.Plan{}, ErrNoActivePlan
		}
		return plan, nil
	}
	return s.defaultPlan()
}

// VoucherLogin validates a voucher and issues a grant.
func (s *Service) VoucherLogin(login, password, macHash string) (model.Grant, error) {
	login = strings.TrimSpace(login)
	if u, err := s.store.GetUserByLogin(login); err == nil && u.Kind == model.UserLocal {
		return s.localLogin(u, password)
	}
	v, err := s.store.GetVoucherByLogin(login)
	if err != nil {
		return model.Grant{}, ErrVoucherInvalid
	}
	if v.Status != model.StateActive {
		return model.Grant{}, ErrVoucherInvalid
	}
	if v.ExpiresAt > 0 && v.ExpiresAt <= store.Now() {
		return model.Grant{}, ErrVoucherInvalid
	}
	if v.BoundMACHash != "" && !strings.EqualFold(v.BoundMACHash, macHash) {
		return model.Grant{}, ErrVoucherInvalid
	}
	if !security.VerifySecret(v.PasswordHash, password) {
		return model.Grant{}, ErrVoucherInvalid
	}
	ok, err := s.store.ConsumeVoucherUse(v.ID)
	if err != nil || !ok {
		return model.Grant{}, ErrVoucherInvalid
	}
	user, err := s.store.EnsureVoucherUser(v.Login)
	if err != nil {
		return model.Grant{}, err
	}
	if user.Status != "active" {
		return model.Grant{}, ErrVoucherInvalid
	}
	plan, err := s.store.GetPlan(v.PlanID)
	if err != nil {
		return model.Grant{}, ErrVoucherInvalid
	}
	return s.createGrant(user.ID, plan, model.MethodVoucher, true)
}

// localLogin verifies an admin-managed login and issues HotSpot credentials
// for its active entitlement.
func (s *Service) localLogin(u model.User, password string) (model.Grant, error) {
	if u.PasswordHash == "" || !security.VerifySecret(u.PasswordHash, password) {
		return model.Grant{}, ErrVoucherInvalid
	}
	if u.Status != "active" {
		return model.Grant{}, ErrVoucherInvalid
	}
	ent, err := s.store.GetActiveEntitlement(u.ID)
	if err != nil {
		return model.Grant{}, ErrNoActivePlan
	}
	plan, err := s.store.GetPlan(ent.PlanID)
	if err != nil {
		return model.Grant{}, ErrNoActivePlan
	}
	if ent.TrafficExhausted(plan) && (ent.Throttled || !plan.HasThrottle()) {
		return model.Grant{}, ErrNoActivePlan
	}
	return s.createGrant(u.ID, plan, model.UserLocal, false)
}

// StatusForCall returns the current state and, if verified, credentials.
func (s *Service) StatusForCall(id string) (Status, error) {
	call, err := s.store.GetCallAuth(id)
	if err != nil {
		return Status{}, ErrNotFound
	}
	out := Status{Status: call.Status, Method: model.MethodCall, Fallback: s.cfg.AuthFallback, SIPNumber: call.DID}
	if trunk, terr := s.store.GetTrunk(call.TrunkID); terr == nil {
		if v := trunk.PhoneNumber(); v != "" {
			out.SIPNumber = v
		}
		out.CallNote = trunk.CallNoteText()
	} else {
		out.CallNote = model.DefaultCallNote
	}
	if call.ExpiresAt > store.Now() {
		out.ExpiresIn = call.ExpiresAt - store.Now()
	}
	if call.Status == model.StatusPending && call.ExpiresAt <= store.Now() {
		_ = s.store.UpdateCallAuthStatus(call.ID, model.StatusExpired)
		out.Status = model.StatusExpired
	}
	if call.GrantID != "" {
		if cred, err := s.credentialsForGrantID(call.GrantID); err == nil {
			out.Grant = cred
		}
	}
	return out, nil
}

// StatusForSMS returns the current state and, if verified, credentials.
func (s *Service) StatusForSMS(id string) (Status, error) {
	req, err := s.store.GetAuthRequest(id)
	if err != nil {
		return Status{}, ErrNotFound
	}
	out := Status{Status: req.Status, Method: req.Method, Fallback: s.cfg.AuthFallback}
	if out.Method == "" {
		out.Method = model.MethodSMS
	}
	if req.ExpiresAt > store.Now() {
		out.ExpiresIn = req.ExpiresAt - store.Now()
	}
	if req.Status == model.StatusPending && req.ExpiresAt <= store.Now() {
		_ = s.store.UpdateAuthRequestStatus(req.ID, model.StatusExpired, "", "")
		out.Status = model.StatusExpired
	}
	if req.GrantID != "" {
		if cred, err := s.credentialsForGrantID(req.GrantID); err == nil {
			out.Grant = cred
		}
	}
	return out, nil
}

// CredentialsForGrant returns decrypted credentials.
func (s *Service) CredentialsForGrant(g model.Grant) (*Credentials, error) {
	password, err := security.Decrypt(s.cfg.MasterKey, g.PasswordEnc)
	if err != nil {
		return nil, err
	}
	return &Credentials{Username: g.Username, Password: password, ExpiresAt: g.ExpiresAt}, nil
}

func (s *Service) credentialsForGrantID(id string) (*Credentials, error) {
	g, err := s.store.GetGrant(id)
	if err != nil {
		return nil, err
	}
	if g.ExpiresAt <= store.Now() && g.UsedAt == 0 {
		return nil, ErrExpired
	}
	return s.CredentialsForGrant(g)
}

// Grant returns a grant by id.
func (s *Service) Grant(id string) (model.Grant, error) { return s.store.GetGrant(id) }

// GrantByUsername returns a grant by HotSpot username.
func (s *Service) GrantByUsername(username string) (model.Grant, error) {
	return s.store.GetGrantByUsername(username)
}

// SessionInfo is the data shown on the status page.
type SessionInfo struct {
	Username          string `json:"username"`
	PlanName          string `json:"plan_name"`
	PlanCode          string `json:"plan_code"`
	ExpiresAt         int64  `json:"expires_at"`
	RemainingSec      int64  `json:"remaining_sec"`
	TrafficLeft       int64  `json:"traffic_left"`
	TrafficQuota      int64  `json:"traffic_quota"`
	TrafficBytes      int64  `json:"traffic_bytes"`
	ThrottleBytes     int64  `json:"throttle_bytes"`
	TrafficUnlimited  bool   `json:"traffic_unlimited"`
	TrafficExhausted  bool   `json:"traffic_exhausted"`
	TrafficUnknown    bool   `json:"traffic_unknown"`
	PlanDurationSec   int64  `json:"plan_duration_sec"`
	NextResetAt       int64  `json:"next_reset_at"`
	NextUseAt         int64  `json:"next_use_at"`
	CanReuse          bool   `json:"can_reuse"`
	ReuseIntervalMin  int    `json:"reuse_interval_minutes"`
	ThrottleDownKbps  int    `json:"throttle_down_kbps"`
	ThrottleUpKbps    int    `json:"throttle_up_kbps"`
	HasThrottle       bool   `json:"has_throttle"`
	DenyReauth        bool   `json:"deny_reauth"`
	Ended             bool   `json:"ended"`
	EndReason         string `json:"end_reason"`
	UsedToday         int64  `json:"used_today"`
	SpeedDownKbps     int    `json:"speed_down_kbps"`
	SpeedUpKbps       int    `json:"speed_up_kbps"`
	PlanSpeedDownKbps int    `json:"plan_speed_down_kbps"`
	PlanSpeedUpKbps   int    `json:"plan_speed_up_kbps"`
	Throttled         bool   `json:"throttled"`
	AdDue             bool   `json:"ad_due"`
	AdIntervalMin     int    `json:"ad_interval_minutes"`
	AdExempt          bool   `json:"ad_exempt"`
	Active            bool   `json:"active"`
}

// SessionInfo returns plan and quota for a grant.
func (s *Service) SessionInfo(grantID string) (SessionInfo, error) {
	g, err := s.store.GetGrant(grantID)
	if err != nil {
		return SessionInfo{}, ErrNotFound
	}
	_ = s.store.ActivateOfflineTime(g.UserID, store.Now())
	plan, err := s.store.GetPlan(g.PlanID)
	if err != nil {
		return SessionInfo{}, err
	}
	info := SessionInfo{
		Username:          g.Username,
		PlanName:          plan.Name,
		PlanCode:          plan.Code,
		ExpiresAt:         g.ExpiresAt,
		SpeedDownKbps:     plan.SpeedDownKbps,
		SpeedUpKbps:       plan.SpeedUpKbps,
		PlanSpeedDownKbps: plan.SpeedDownKbps,
		PlanSpeedUpKbps:   plan.SpeedUpKbps,
		TrafficBytes:      plan.TrafficBytes,
		ThrottleBytes:     plan.ThrottleBytes,
		PlanDurationSec:   plan.DurationSec,
		ThrottleDownKbps:  plan.ThrottleDownKbps,
		ThrottleUpKbps:    plan.ThrottleUpKbps,
		HasThrottle:       plan.HasThrottle(),
		DenyReauth:        plan.DenyReauth,
		Active:            g.ExpiresAt > store.Now(),
	}
	now := store.Now()
	if ent, err := s.store.GetActiveEntitlement(g.UserID); err == nil {
		info.PlanName = plan.Name
		info.ExpiresAt = ent.EndsAt
		info.TrafficLeft = ent.TrafficLeft
		quota := ent.TrafficQuota
		if ent.Throttled {
			if quota == 0 {
				quota = plan.ThrottleBytes
			}
		} else if quota == 0 {
			quota = plan.TrafficBytes
		}
		info.TrafficQuota = quota
		info.TrafficUnlimited = quota == 0
		info.TrafficExhausted = quota > 0 && ent.TrafficLeft == 0
		info.SpeedDownKbps, info.SpeedUpKbps = ent.EffectiveSpeeds(plan)
		info.Throttled = ent.Throttled
		info.RemainingSec = store.RemainingSeconds(ent.EndsAt, plan.DurationSec)
		if plan.DailyReset && (ent.EndsAt == 0 || ent.EndsAt > now) {
			info.NextResetAt = nextDailyReset(now, s.cfg.Location, plan.ResetMinute)
		}
		switch {
		case ent.EndsAt > 0 && ent.EndsAt <= now:
			info.Ended, info.EndReason = true, "time"
		case ent.Throttled && info.TrafficExhausted:
			info.Ended, info.EndReason = true, "post_limit"
		case !ent.Throttled && info.TrafficExhausted && !plan.HasThrottle():
			info.Ended, info.EndReason = true, "traffic"
		}
		info.ReuseIntervalMin = plan.ReuseIntervalMin
		if info.Ended {
			info.CanReuse, info.NextUseAt = reuseWindow(ent, plan)
		}
	} else if last, lerr := s.store.GetLastEntitlement(g.UserID); lerr == nil {
		lastPlan := plan
		if lp, perr := s.store.GetPlan(last.PlanID); perr == nil {
			lastPlan = lp
		}
		info.RemainingSec = 0
		info.TrafficLeft = last.TrafficLeft
		quota := last.TrafficQuota
		if last.Throttled {
			if quota == 0 {
				quota = lastPlan.ThrottleBytes
			}
		} else if quota == 0 {
			quota = lastPlan.TrafficBytes
		}
		info.TrafficQuota = quota
		info.TrafficUnlimited = quota == 0
		info.TrafficExhausted = quota > 0 && last.TrafficLeft == 0
		info.Ended, info.EndReason = true, "time"
		info.PlanName = lastPlan.Name
		info.PlanCode = lastPlan.Code
		info.TrafficBytes = lastPlan.TrafficBytes
		info.ThrottleBytes = lastPlan.ThrottleBytes
		info.PlanDurationSec = lastPlan.DurationSec
		info.PlanSpeedDownKbps = lastPlan.SpeedDownKbps
		info.PlanSpeedUpKbps = lastPlan.SpeedUpKbps
		info.ThrottleDownKbps = lastPlan.ThrottleDownKbps
		info.ThrottleUpKbps = lastPlan.ThrottleUpKbps
		info.HasThrottle = lastPlan.HasThrottle()
		info.DenyReauth = lastPlan.DenyReauth
		info.ReuseIntervalMin = lastPlan.ReuseIntervalMin
		info.CanReuse, info.NextUseAt = reuseWindow(last, lastPlan)
	} else {
		info.RemainingSec = 0
		info.TrafficUnknown = true
		info.Ended, info.EndReason = true, "time"
	}
	// Ads are tied to the portal authorization, not to the plan interval:
	// every new grant shows them again. The interval only controls the
	// periodic forced session break.
	if u, uerr := s.store.GetUser(g.UserID); uerr == nil {
		info.AdExempt = u.AdExempt
	}
	info.AdIntervalMin = plan.AdIntervalMinutes
	info.AdDue = s.adDue(g.UserID, plan, g, info.AdExempt)
	if u, err := s.store.GetUsage(g.UserID, store.DateIn(s.cfg.Location, store.Now())); err == nil {
		info.UsedToday = u.BytesIn + u.BytesOut
	}
	return info, nil
}

// SessionInfoForUser builds the ended-session view for a remembered portal
// identity when no valid grant remains.
func (s *Service) SessionInfoForUser(userID string) (SessionInfo, error) {
	user, err := s.store.GetUser(userID)
	if err != nil {
		return SessionInfo{}, ErrNotFound
	}
	var ent model.Entitlement
	has := false
	active := false
	_ = s.store.ActivateOfflineTime(userID, store.Now())
	if e, eerr := s.store.GetActiveEntitlement(userID); eerr == nil {
		ent, has, active = e, true, true
	} else if e, eerr := s.store.GetLastEntitlement(userID); eerr == nil {
		ent, has = e, true
	}
	if !has {
		return SessionInfo{}, ErrNoActivePlan
	}
	plan, err := s.store.GetPlan(ent.PlanID)
	if err != nil {
		return SessionInfo{}, err
	}
	quota := ent.TrafficQuota
	if ent.Throttled {
		if quota == 0 {
			quota = plan.ThrottleBytes
		}
	} else if quota == 0 {
		quota = plan.TrafficBytes
	}
	down, up := ent.EffectiveSpeeds(plan)
	info := SessionInfo{
		PlanName:          plan.Name,
		PlanCode:          plan.Code,
		ExpiresAt:         ent.EndsAt,
		TrafficLeft:       ent.TrafficLeft,
		TrafficQuota:      quota,
		TrafficBytes:      plan.TrafficBytes,
		ThrottleBytes:     plan.ThrottleBytes,
		TrafficUnlimited:  quota == 0,
		TrafficExhausted:  quota > 0 && ent.TrafficLeft == 0,
		PlanDurationSec:   plan.DurationSec,
		ThrottleDownKbps:  plan.ThrottleDownKbps,
		ThrottleUpKbps:    plan.ThrottleUpKbps,
		HasThrottle:       plan.HasThrottle(),
		DenyReauth:        plan.DenyReauth,
		SpeedDownKbps:     down,
		SpeedUpKbps:       up,
		PlanSpeedDownKbps: plan.SpeedDownKbps,
		PlanSpeedUpKbps:   plan.SpeedUpKbps,
		Throttled:         ent.Throttled,
		AdExempt:          user.AdExempt,
		Ended:             !active,
		Active:            active,
		RemainingSec:      store.RemainingSeconds(ent.EndsAt, plan.DurationSec),
	}
	now := store.Now()
	if !active {
		switch {
		case ent.EndsAt > 0 && ent.EndsAt <= now:
			info.EndReason = "time"
		case ent.Throttled && info.TrafficExhausted:
			info.EndReason = "post_limit"
		case !ent.Throttled && info.TrafficExhausted && !plan.HasThrottle():
			info.EndReason = "traffic"
		default:
			info.EndReason = "time"
		}
	}
	if u, uerr := s.store.GetUsage(userID, store.DateIn(s.cfg.Location, now)); uerr == nil {
		info.UsedToday = u.BytesIn + u.BytesOut
	}
	if !active {
		info.ReuseIntervalMin = plan.ReuseIntervalMin
		info.CanReuse, info.NextUseAt = reuseWindow(ent, plan)
	}
	if plan.DailyReset && (ent.EndsAt == 0 || ent.EndsAt > now) {
		info.NextResetAt = nextDailyReset(now, s.cfg.Location, plan.ResetMinute)
	}
	return info, nil
}

// reuseWindow reports whether the plan allows scheduled reuse and when the
// next issue becomes possible. A zero Until means reuse is not configured.
func reuseWindow(ent model.Entitlement, plan model.Plan) (bool, int64) {
	if !plan.Active || plan.ReuseIntervalMin <= 0 || ent.RevokedAt > 0 {
		return false, 0
	}
	return true, reuseAvailableAt(ent, plan)
}

// reuseAvailableAt returns the earliest moment the plan can be issued again.
// The cooldown starts when the previous access actually stopped.
func reuseAvailableAt(ent model.Entitlement, plan model.Plan) int64 {
	base := ent.EndedAt
	if base == 0 {
		base = ent.EndsAt
	}
	if base == 0 {
		base = ent.StartsAt
	}
	return base + int64(plan.ReuseIntervalMin)*60
}

func nextDailyReset(now int64, loc *time.Location, minute int) int64 {
	if loc == nil {
		loc = time.UTC
	}
	if minute < 0 || minute > 1439 {
		minute = 0
	}
	local := time.Unix(now, 0).In(loc)
	boundary := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, loc).
		Add(time.Duration(minute) * time.Minute)
	if !boundary.After(local) {
		boundary = boundary.Add(24 * time.Hour)
	}
	return boundary.Unix()
}

func couponLookalike(r rune) rune {
	switch r {
	case 'А':
		return 'A'
	case 'В':
		return 'B'
	case 'Е':
		return 'E'
	case 'К':
		return 'K'
	case 'М':
		return 'M'
	case 'Н':
		return 'H'
	case 'О':
		return 'O'
	case 'Р':
		return 'P'
	case 'С':
		return 'C'
	case 'Т':
		return 'T'
	case 'У':
		return 'Y'
	case 'Х':
		return 'X'
	case 'З':
		return '3'
	case 'Ч':
		return '4'
	}
	return r
}

func normalizeCouponCode(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	compact := strings.Map(func(r rune) rune {
		r = couponLookalike(r)
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, code)
	if len(compact) == 9 {
		return compact[0:3] + "-" + compact[3:6] + "-" + compact[6:9]
	}
	return code
}

// ValidateCoupon checks that a coupon code exists, matches its hash and is
// currently usable. It does not consume the coupon.
func (s *Service) ValidateCoupon(code string) (model.Coupon, error) {
	code = normalizeCouponCode(code)
	if code == "" {
		return model.Coupon{}, ErrCouponInvalid
	}
	hmac := security.HMAC(s.cfg.MasterKey, code)
	coupon, err := s.store.GetCouponByHMAC(hmac)
	if err != nil {
		return model.Coupon{}, ErrCouponInvalid
	}
	if !security.VerifySecret(coupon.CodeHash, code) {
		return model.Coupon{}, ErrCouponInvalid
	}
	now := store.Now()
	if coupon.RevokedAt > 0 || coupon.UsedCount >= coupon.MaxUses {
		return model.Coupon{}, ErrCouponInvalid
	}
	if coupon.ValidFrom > 0 && now < coupon.ValidFrom {
		return model.Coupon{}, ErrCouponInvalid
	}
	if coupon.ValidTo > 0 && now > coupon.ValidTo {
		return model.Coupon{}, ErrCouponInvalid
	}
	return coupon, nil
}

// RedeemCoupon applies a coupon to a user's active entitlement.
func (s *Service) RedeemCoupon(userID, code, deviceID string) (string, error) {
	coupon, err := s.ValidateCoupon(code)
	if err != nil {
		return "", err
	}
	ent, entErr := s.store.GetActiveEntitlement(userID)
	if entErr != nil {
		// A top-up coupon may arrive after the previous entitlement expired or
		// was deactivated. Traffic/time/speed coupons reactivate it.
		if last, lerr := s.store.GetLastEntitlement(userID); lerr == nil {
			ent = last
			entErr = nil
		}
	}
	if entErr != nil && coupon.Type != model.CouponPlan {
		return "", ErrNoActivePlan
	}
	ok, err := s.store.ConsumeCoupon(coupon.ID)
	if err != nil || !ok {
		return "", ErrCouponInvalid
	}
	fail := func(err error) (string, error) {
		_ = s.store.ReleaseCoupon(coupon.ID)
		return "", err
	}
	result := ""
	switch coupon.Type {
	case model.CouponTraffic:
		if err := s.store.AddEntitlementTraffic(ent.ID, coupon.Value); err != nil {
			return fail(err)
		}
		if plan, perr := s.store.GetPlan(ent.PlanID); perr == nil {
			_ = s.store.RestoreEntitlementSpeed(ent.ID, plan)
		}
		_ = s.store.AddBonusBytes(userID, store.DateIn(s.cfg.Location, store.Now()), coupon.Value)
		result = "+" + humanBytes(coupon.Value) + " трафика"
	case model.CouponTime:
		if err := s.store.ExtendEntitlement(ent.ID, coupon.Value); err != nil {
			return fail(err)
		}
		result = "+" + humanDuration(coupon.Value) + " времени"
	case model.CouponSpeed:
		up := int(coupon.Value)
		if err := s.store.SetEntitlementCouponSpeed(ent.ID, int(coupon.Value), up); err != nil {
			return fail(err)
		}
		result = "скорость до " + humanRate(int(coupon.Value))
	case model.CouponCombo:
		parts := make([]string, 0, 3)
		if coupon.AddTimeSec > 0 {
			if err := s.store.ExtendEntitlement(ent.ID, coupon.AddTimeSec); err != nil {
				return fail(err)
			}
			parts = append(parts, "+"+humanDuration(coupon.AddTimeSec))
		}
		if coupon.AddTrafficBytes > 0 {
			if err := s.store.AddEntitlementTraffic(ent.ID, coupon.AddTrafficBytes); err != nil {
				return fail(err)
			}
			parts = append(parts, "+"+humanBytes(coupon.AddTrafficBytes)+" трафика")
		}
		if coupon.SpeedDownKbps > 0 {
			up := coupon.SpeedUpKbps
			if up <= 0 {
				up = coupon.SpeedDownKbps
			}
			if err := s.store.SetEntitlementCouponSpeed(ent.ID, coupon.SpeedDownKbps, up); err != nil {
				return fail(err)
			}
			parts = append(parts, "скорость до "+humanRate(coupon.SpeedDownKbps))
		} else if coupon.AddTrafficBytes > 0 {
			if plan, perr := s.store.GetPlan(ent.PlanID); perr == nil {
				_ = s.store.RestoreEntitlementSpeed(ent.ID, plan)
			}
		}
		if len(parts) == 0 {
			return fail(ErrCouponInvalid)
		}
		result = strings.Join(parts, ", ")
	case model.CouponPlan:
		plan, err := s.store.GetPlan(coupon.PlanID)
		if err != nil {
			return fail(ErrNoActivePlan)
		}
		if entErr == nil {
			_ = s.store.DeactivateEntitlement(ent.ID)
		}
		_, err = s.store.CreateEntitlement(model.Entitlement{
			UserID:        userID,
			PlanID:        plan.ID,
			StartsAt:      store.Now(),
			EndsAt:        store.Now() + plan.DurationSec,
			TrafficLeft:   plan.TrafficBytes,
			TrafficQuota:  plan.TrafficBytes,
			SpeedDownKbps: plan.SpeedDownKbps,
			SpeedUpKbps:   plan.SpeedUpKbps,
			Source:        "coupon",
			Active:        true,
		})
		if err != nil {
			return fail(err)
		}
		result = "тариф изменён: " + plan.Name
	default:
		_ = s.store.ReleaseCoupon(coupon.ID)
		return "", ErrCouponInvalid
	}
	_ = s.store.AddCouponRedemption(model.CouponRedemption{
		CouponID: coupon.ID,
		UserID:   userID,
		DeviceID: deviceID,
		Result:   result,
	})
	if s.OnEntitlementChange != nil {
		s.OnEntitlementChange(userID)
	}
	return result, nil
}

// IssueGrantForUser creates HotSpot credentials for an already identified
// user, reusing any active entitlement. It is used after coupon redemption
// when there was no valid grant yet.
func (s *Service) IssueGrantForUser(userID string) (model.Grant, error) {
	plan, err := s.defaultPlan()
	if err != nil {
		return model.Grant{}, err
	}
	return s.createGrant(userID, plan, model.MethodManual, false)
}

// RefreshGrantForUser issues fresh HotSpot credentials for an existing active
// entitlement without creating a new entitlement. It is used when a portal
// page stays open longer than the grant lifetime.
func (s *Service) RefreshGrantForUser(userID string) (model.Grant, error) {
	user, uerr := s.store.GetUser(userID)
	if uerr != nil || user.Status != "active" {
		return model.Grant{}, ErrNoActivePlan
	}
	_ = s.store.ActivateOfflineTime(userID, store.Now())
	ent, err := s.store.GetActiveEntitlement(userID)
	if err != nil {
		return model.Grant{}, ErrNoActivePlan
	}
	plan, err := s.store.GetPlan(ent.PlanID)
	if err != nil {
		return model.Grant{}, err
	}
	return s.createGrant(userID, plan, model.MethodManual, false)
}

// ApplyCurrentPlan recalculates the user's active entitlement against the
// current plan after the administrator edits the plan.
func (s *Service) ApplyCurrentPlan(userID string) error {
	_ = s.store.ActivateOfflineTime(userID, store.Now())
	ent, err := s.store.GetActiveEntitlement(userID)
	if err != nil {
		return ErrNoActivePlan
	}
	plan, err := s.store.GetPlan(ent.PlanID)
	if err != nil {
		return err
	}
	return s.store.ApplyPlanLimits(ent.ID, plan, store.Now())
}

// ChangeUserPlan replaces the active entitlement with a new plan.
func (s *Service) ChangeUserPlan(userID, planID string) (model.Plan, error) {
	plan, err := s.store.GetPlan(planID)
	if err != nil || !plan.Active {
		return model.Plan{}, ErrNoActivePlan
	}
	now := store.Now()
	var usedTime, usedTraffic int64
	if old, lerr := s.store.GetActiveEntitlement(userID); lerr == nil {
		if old.StartsAt > 0 {
			usedTime = now - old.StartsAt
			if usedTime < 0 {
				usedTime = 0
			}
		}
		if old.Throttled {
			usedTraffic = old.PlanTraffic
			if old.TrafficQuota > 0 {
				usedTraffic += old.TrafficQuota - old.TrafficLeft
			}
		} else if old.TrafficQuota > 0 {
			usedTraffic = old.TrafficQuota - old.TrafficLeft
			if usedTraffic < 0 {
				usedTraffic = 0
			}
		}
	}
	if err := s.store.DeactivateUserEntitlements(userID); err != nil {
		return model.Plan{}, err
	}
	endsAt := int64(0)
	startsAt := now
	if plan.DurationSec > 0 {
		remaining := plan.DurationSec - usedTime
		if remaining < 0 {
			remaining = 0
		}
		endsAt = now + remaining
		// Keep the nominal plan start consistent with the carried-over used
		// time, so the admin card does not show a phantom "manual" term change.
		startsAt = endsAt - plan.DurationSec
	}
	trafficLeft := int64(0)
	if plan.TrafficBytes > 0 {
		trafficLeft = plan.TrafficBytes - usedTraffic
		if trafficLeft < 0 {
			trafficLeft = 0
		}
	}
	if _, err := s.store.CreateEntitlement(model.Entitlement{
		UserID: userID, PlanID: plan.ID, StartsAt: startsAt,
		EndsAt: endsAt, TrafficLeft: trafficLeft,
		TrafficQuota:  plan.TrafficBytes,
		PlanDuration:  plan.DurationSec,
		PlanTraffic:   plan.TrafficBytes,
		SpeedDownKbps: plan.SpeedDownKbps,
		SpeedUpKbps:   plan.SpeedUpKbps, Source: "admin", Active: true,
	}); err != nil {
		return model.Plan{}, err
	}
	_ = s.store.ExpireUserGrants(userID)
	if s.OnEntitlementChange != nil {
		s.OnEntitlementChange(userID)
	}
	return plan, nil
}

// AddUserTraffic adds traffic to the user's newest entitlement.
func (s *Service) AddUserTraffic(userID string, bytes int64) error {
	if bytes <= 0 {
		return errors.New("traffic must be positive")
	}
	ent, err := s.store.GetLastEntitlement(userID)
	if err != nil {
		return ErrNoActivePlan
	}
	if err := s.store.AddEntitlementTrafficManual(ent.ID, bytes); err != nil {
		return err
	}
	if ent.Throttled {
		// Leaving the post-limit phase: restore the custom speed if the
		// administrator set one, otherwise the plan's main speed.
		if plan, perr := s.store.GetPlan(ent.PlanID); perr == nil {
			down, up := plan.SpeedDownKbps, plan.SpeedUpKbps
			if ent.ManualSpeedDn > 0 {
				down = ent.ManualSpeedDn
			}
			if ent.ManualSpeedUp > 0 {
				up = ent.ManualSpeedUp
			}
			_ = s.store.SetEntitlementSpeed(ent.ID, down, up)
		}
	}
	if s.OnEntitlementChange != nil {
		s.OnEntitlementChange(userID)
	}
	return nil
}

// AddUserTime adds seconds to the user's newest entitlement.
func (s *Service) AddUserTime(userID string, seconds int64) error {
	if seconds <= 0 {
		return errors.New("time must be positive")
	}
	ent, err := s.store.GetLastEntitlement(userID)
	if err != nil {
		return ErrNoActivePlan
	}
	if err := s.store.ExtendEntitlement(ent.ID, seconds); err != nil {
		return err
	}
	if s.OnEntitlementChange != nil {
		s.OnEntitlementChange(userID)
	}
	return nil
}

// CreateLocalUser creates an admin-managed login/password account and
// optionally assigns a plan to it.
func (s *Service) CreateLocalUser(login, password, planID string) (model.User, error) {
	login = strings.TrimSpace(login)
	if !validLocalLogin(login) {
		return model.User{}, ErrInvalidLogin
	}
	if len([]rune(password)) < 12 {
		return model.User{}, ErrWeakPassword
	}
	if strings.HasPrefix(strings.ToLower(login), "g_") {
		return model.User{}, ErrInvalidLogin
	}
	if _, err := s.store.GetUserByLogin(login); err == nil {
		return model.User{}, ErrLoginTaken
	}
	if _, err := s.store.GetGrantByUsername(login); err == nil {
		return model.User{}, ErrLoginTaken
	}
	if _, err := s.store.GetVoucherByLogin(login); err == nil {
		return model.User{}, ErrLoginTaken
	}
	if planID != "" {
		plan, err := s.store.GetPlan(planID)
		if err != nil || !plan.Active {
			return model.User{}, ErrNoActivePlan
		}
	}
	u, err := s.store.CreateLocalUser(login, security.HashSecret(password))
	if err != nil {
		return model.User{}, err
	}
	if planID != "" {
		if _, err := s.ChangeUserPlan(u.ID, planID); err != nil {
			return u, err
		}
	}
	return u, nil
}

func validLocalLogin(login string) bool {
	if len(login) < 3 || len(login) > 32 {
		return false
	}
	for i, r := range login {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-'
		if !ok {
			return false
		}
		if i == 0 && (r == '.' || r == '-') {
			return false
		}
	}
	return true
}

// SetUserPassword changes the password of a local user.
func (s *Service) SetUserPassword(userID, password string) error {
	if len([]rune(password)) < 12 {
		return ErrWeakPassword
	}
	return s.store.SetUserPassword(userID, security.HashSecret(password))
}

// SetUserExpiry sets an explicit expiry time for the active entitlement.
func (s *Service) SetUserExpiry(userID string, endsAt int64) error {
	if endsAt <= store.Now() {
		return errors.New("expiry must be in the future")
	}
	ent, err := s.store.GetActiveEntitlement(userID)
	if err != nil {
		ent, err = s.store.GetLastEntitlement(userID)
	}
	if err != nil {
		return ErrNoActivePlan
	}
	if err := s.store.SetEntitlementEndsAt(ent.ID, endsAt); err != nil {
		return err
	}
	if s.OnEntitlementChange != nil {
		s.OnEntitlementChange(userID)
	}
	return nil
}

// SetUserSpeed sets the speed of the user's newest entitlement.
func (s *Service) SetUserSpeed(userID string, kbps int) error {
	if kbps <= 0 {
		return errors.New("speed must be positive")
	}
	ent, err := s.store.GetLastEntitlement(userID)
	if err != nil {
		return ErrNoActivePlan
	}
	if err := s.store.SetEntitlementManualSpeed(ent.ID, kbps, kbps); err != nil {
		return err
	}
	if s.OnEntitlementChange != nil {
		s.OnEntitlementChange(userID)
	}
	return nil
}

// ResetUserQuota restores the user's plan quota. With planID empty the last
// plan is used, otherwise the selected plan becomes the new entitlement.
func (s *Service) ResetUserQuota(userID, planID string) error {
	last, lastErr := s.store.GetLastEntitlement(userID)
	var plan model.Plan
	var err error
	if planID != "" {
		plan, err = s.store.GetPlan(planID)
	} else if lastErr == nil {
		plan, err = s.store.GetPlan(last.PlanID)
	} else {
		plan, err = s.defaultPlan()
	}
	if err != nil || !plan.Active {
		return ErrNoActivePlan
	}
	if lastErr == nil {
		if err := s.store.ResetEntitlement(last.ID, plan); err != nil {
			return err
		}
	} else {
		if _, err := s.store.CreateEntitlement(model.Entitlement{
			UserID: userID, PlanID: plan.ID, StartsAt: store.Now(),
			EndsAt: store.Now() + plan.DurationSec, TrafficLeft: plan.TrafficBytes,
			TrafficQuota:  plan.TrafficBytes,
			SpeedDownKbps: plan.SpeedDownKbps,
			SpeedUpKbps:   plan.SpeedUpKbps, Source: "admin", Active: true,
		}); err != nil {
			return err
		}
	}
	// The grant stays valid when the plan did not change, so the guest can
	// continue or reconnect immediately. A plan change needs fresh credentials.
	if lastErr != nil || last.PlanID != plan.ID {
		_ = s.store.ExpireUserGrants(userID)
	}
	if s.OnEntitlementChange != nil {
		s.OnEntitlementChange(userID)
	}
	return nil
}

// adDue reports whether the forced ad must be shown before access.
func (s *Service) adDue(userID string, plan model.Plan, grant model.Grant, adExempt bool) bool {
	return s.store.AdDue(userID, plan, grant, adExempt)
}

// ConfirmAdForGrant records the forced-ad view for a portal grant and updates
// the entitlement timestamp used by the ad frequency check.
func (s *Service) ConfirmAdForGrant(g model.Grant) error {
	if err := s.store.SetGrantAdConfirmed(g.ID, true); err != nil {
		return err
	}
	if ent, err := s.store.GetActiveEntitlement(g.UserID); err == nil {
		_ = s.store.SetEntitlementAdAt(ent.ID, store.Now())
	}
	return nil
}

// PlanForGrant returns the plan attached to a grant.
func (s *Service) PlanForGrant(g model.Grant) (model.Plan, error) {
	return s.store.GetPlan(g.PlanID)
}

func humanBytes(v int64) string {
	if v <= 0 {
		return "0 Б"
	}
	units := []string{"Б", "КБ", "МБ", "ГБ", "ТБ"}
	val := float64(v)
	idx := 0
	for val >= 1024 && idx < len(units)-1 {
		val /= 1024
		idx++
	}
	if idx == 0 {
		return fmt.Sprintf("%d %s", v, units[idx])
	}
	return strings.ReplaceAll(fmt.Sprintf("%.1f %s", val, units[idx]), ".", ",")
}

func humanRate(kbps int) string {
	if kbps >= 1024 && kbps%1024 == 0 {
		return fmt.Sprintf("%d Мбит/с", kbps/1024)
	}
	if kbps >= 1000 && kbps%1000 == 0 {
		return fmt.Sprintf("%d Мбит/с", kbps/1000)
	}
	return fmt.Sprintf("%d Кбит/с", kbps)
}

func humanDuration(sec int64) string {
	if sec <= 0 {
		return "0 мин"
	}
	days := sec / 86400
	hours := (sec % 86400) / 3600
	mins := (sec % 3600) / 60
	switch {
	case days > 0:
		return fmt.Sprintf("%d д %d ч", days, hours)
	case hours > 0:
		return fmt.Sprintf("%d ч %d мин", hours, mins)
	case mins > 0:
		return fmt.Sprintf("%d мин", mins)
	default:
		return fmt.Sprintf("%d сек", sec)
	}
}

func humanMoney(minor int64, currency string) string {
	if currency == "" {
		currency = "RUB"
	}
	sign := ""
	if minor < 0 {
		sign = "-"
		minor = -minor
	}
	return fmt.Sprintf("%s%d,%02d %s", sign, minor/100, minor%100, currency)
}

// FindPendingCall matches an incoming phone number.
func (s *Service) FindPendingCall(phoneE164, did string) (model.CallAuthRequest, error) {
	hmac := security.HMAC(s.cfg.MasterKey, phoneE164)
	return s.store.FindPendingCall(hmac, did, store.Now())
}

func (s *Service) createGrant(userID string, plan model.Plan, kind string, forceNewEntitlement bool) (model.Grant, error) {
	_ = s.store.ActivateOfflineTime(userID, store.Now())

	reissue := false
	if !forceNewEntitlement {
		if ent, err := s.store.GetActiveEntitlement(userID); err == nil {
			if activePlan, err := s.store.GetPlan(ent.PlanID); err == nil {
				plan = activePlan
				switch {
				case ent.Throttled && ent.TrafficExhausted(activePlan):
					// The post-limit allowance is gone. A plan with scheduled
					// reuse can issue a fresh allowance after its cooldown.
					_ = s.store.DeactivateEntitlement(ent.ID)
					rp, ok, rerr := s.reuseAfterExhausted(userID)
					if rerr != nil {
						return model.Grant{}, rerr
					}
					if !ok {
						return model.Grant{}, ErrNoActivePlan
					}
					plan, reissue = rp, true
				case !ent.Throttled && ent.TrafficExhausted(activePlan):
					if activePlan.HasThrottle() {
						if err := s.store.StartThrottlePhase(ent.ID, activePlan); err != nil {
							return model.Grant{}, err
						}
					} else {
						_ = s.store.DeactivateEntitlement(ent.ID)
						rp, ok, rerr := s.reuseAfterExhausted(userID)
						if rerr != nil {
							return model.Grant{}, rerr
						}
						if !ok {
							return model.Grant{}, ErrNoActivePlan
						}
						plan, reissue = rp, true
					}
				default:
					if down, up := ent.EffectiveSpeeds(activePlan); down != ent.SpeedDownKbps || up != ent.SpeedUpKbps {
						_ = s.store.SetEntitlementSpeed(ent.ID, down, up)
					}
				}
			}
		} else if s.store.HasEntitlementHistory(userID) {
			last, lerr := s.store.GetLastEntitlement(userID)
			if lerr == nil {
				if last.RevokedAt > 0 {
					return model.Grant{}, ErrReauthDenied
				}
				lastPlan, perr := s.store.GetPlan(last.PlanID)
				if perr == nil {
					// Show and renew the plan the guest actually had, not the
					// global default plan. The default is only for new users.
					plan = lastPlan
				}
				if perr == nil && lastPlan.Active && lastPlan.ReuseIntervalMin > 0 && last.RevokedAt == 0 {
					// The same plan is issued again after its cooldown, even
					// when the plan normally forbids reauthorization.
					until := reuseAvailableAt(last, lastPlan)
					if store.Now() < until {
						return model.Grant{}, &ReuseCooldownError{Until: until}
					}
					_ = s.store.DeactivateEntitlement(last.ID)
					plan, reissue = lastPlan, true
				} else {
					if perr == nil && lastPlan.DenyReauth {
						return model.Grant{}, ErrReauthDenied
					}
					expiredByTime := last.EndsAt > 0 && last.EndsAt <= store.Now()
					switch {
					case perr != nil:
						// The old plan was deleted. Keep the default only when
						// the previous entitlement expired by time.
						if !expiredByTime {
							return model.Grant{}, ErrNoActivePlan
						}
					case !lastPlan.Active:
						return model.Grant{}, &NoActivePlanError{PlanName: lastPlan.Name}
					case !expiredByTime:
						return model.Grant{}, &NoActivePlanError{PlanName: lastPlan.Name}
					}
				}
			}
		}
	}
	username := "g_" + security.RandomHex(8)
	password := security.RandomPassword(12)
	enc, err := security.Encrypt(s.cfg.MasterKey, password)
	if err != nil {
		return model.Grant{}, err
	}
	g := model.Grant{
		ID:           "gr_" + security.RandomHex(12),
		Username:     username,
		PasswordHash: security.HashSecret(password),
		PasswordEnc:  enc,
		UserID:       userID,
		PlanID:       plan.ID,
		Kind:         kind,
		ExpiresAt:    store.Now() + int64(s.cfg.GrantTTL.Seconds()),
		CreatedAt:    store.Now(),
	}
	if err := s.store.CreateGrant(g); err != nil {
		return model.Grant{}, err
	}
	if !forceNewEntitlement && !reissue {
		if _, err := s.store.GetActiveEntitlement(userID); err == nil {
			return g, nil
		}
	}
	_, err = s.store.CreateEntitlement(model.Entitlement{
		UserID:        userID,
		PlanID:        plan.ID,
		StartsAt:      store.Now(),
		EndsAt:        store.Now() + plan.DurationSec,
		TrafficLeft:   plan.TrafficBytes,
		TrafficQuota:  plan.TrafficBytes,
		SpeedDownKbps: plan.SpeedDownKbps,
		SpeedUpKbps:   plan.SpeedUpKbps,
		Source:        kind,
		Active:        true,
	})
	if err != nil {
		return model.Grant{}, err
	}
	return g, nil
}

// reuseAfterExhausted returns the plan to issue again after an exhausted
// entitlement when scheduled reuse is enabled and its cooldown has elapsed.
func (s *Service) reuseAfterExhausted(userID string) (model.Plan, bool, error) {
	last, err := s.store.GetLastEntitlement(userID)
	if err != nil || last.RevokedAt > 0 {
		return model.Plan{}, false, nil
	}
	plan, err := s.store.GetPlan(last.PlanID)
	if err != nil || !plan.Active || plan.ReuseIntervalMin <= 0 {
		return model.Plan{}, false, nil
	}
	until := reuseAvailableAt(last, plan)
	if store.Now() < until {
		return model.Plan{}, false, &ReuseCooldownError{Until: until}
	}
	return plan, true, nil
}

func (s *Service) defaultPlan() (model.Plan, error) {
	if id := s.store.GetSetting(model.SettingDefaultPlan); id != "" {
		if p, err := s.store.GetPlan(id); err == nil && p.Active {
			return p, nil
		}
	}
	if p, err := s.store.FreePlan(); err == nil {
		return p, nil
	}
	plans, err := s.store.ListPlans(true)
	if err != nil || len(plans) == 0 {
		return model.Plan{}, ErrNoActivePlan
	}
	return plans[0], nil
}

func startOfDay(loc *time.Location) int64 {
	if loc == nil {
		loc = time.UTC
	}
	now := time.Now().In(loc)
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc).Unix()
}

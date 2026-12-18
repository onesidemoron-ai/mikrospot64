package web

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"hotspot/internal/auth"
	"hotspot/internal/model"
	"hotspot/internal/security"
	"hotspot/internal/store"
)

func (s *Server) handlePortal(w http.ResponseWriter, r *http.Request) {
	// The portal HTML embeds its JavaScript, so it must never be cached:
	// a stale page keeps the old authorization flow after an update.
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	if s.portalSessionSliding() {
		if uid, _, ok := s.portalIdentity(r); ok {
			s.refreshPortalIdentity(w, r, uid)
		}
	}
	s.resetAdOnPageLoad(r)
	data := s.baseData(r)
	data["Title"] = "Подключение к Wi-Fi"
	data["AuthPrimary"] = s.authPrimary()
	data["AuthFallback"] = s.authFallback()
	data["CallEnabled"] = s.authPrimary() == model.MethodCall || s.authFallback() == model.MethodCall
	data["PhoneAuthEnabled"] = data["CallEnabled"].(bool)
	defaultMethod := "voucher"
	if data["CallEnabled"].(bool) {
		defaultMethod = "call"
	}
	data["DefaultMethod"] = defaultMethod
	data["AgeConfirmText"] = s.settingOr(model.SettingAgeConfirmText, model.DefaultAgeConfirmText)
	data["DataConsentText"] = s.settingOr(model.SettingDataConsentText, model.DefaultDataConsentText)
	data["SIPNumber"] = s.sipNumber()
	data["CallNote"] = s.callNote()
	data["HotspotLoginURL"] = s.hotspotLoginURLFor(r)
	data["BlockRandomMAC"] = s.blockRandomMAC()
	if r.URL.Query().Get("debug") == "1" {
		data["Debug"] = true
		data["DebugRemoteIP"] = remoteIP(r)
		data["DebugRealIP"] = r.Header.Get("X-Real-IP")
		data["DebugForwardedFor"] = r.Header.Get("X-Forwarded-For")
		data["UserAgent"] = r.UserAgent()
		s.log.Info("portal debug", "remote", remoteIP(r),
			"x_real_ip", r.Header.Get("X-Real-IP"),
			"x_forwarded_for", r.Header.Get("X-Forwarded-For"),
			"hotspot_login_url", data["HotspotLoginURL"])
	}
	_ = s.render(w, "portal", data)
}

func (s *Server) rememberGrantUA(r *http.Request, grant model.Grant) {
	if grant.ID == "" || grant.UserAgent != "" {
		return
	}
	ua := strings.TrimSpace(r.UserAgent())
	if ua == "" {
		return
	}
	_ = s.store.SetGrantUserAgent(grant.ID, ua)
}

// checkPortalMAC enforces the real/random MAC policy on API requests. It
// returns false after writing an error response.
func (s *Server) checkPortalMAC(w http.ResponseWriter, r *http.Request, mac string) bool {
	if !s.blockRandomMAC() {
		return true
	}
	mac = strings.TrimSpace(mac)
	if mac == "" {
		s.writeError(w, r, http.StatusBadRequest, "mac_required",
			"Не удалось определить MAC-адрес. Откройте страницу через Wi-Fi HotSpot.")
		return false
	}
	valid, random := security.MACInfo(mac)
	if !valid {
		s.writeError(w, r, http.StatusBadRequest, "mac_invalid",
			"Некорректный MAC-адрес устройства. Переподключитесь к Wi-Fi.")
		return false
	}
	if random {
		s.writeError(w, r, http.StatusForbidden, "mac_random",
			"Включён случайный MAC-адрес. Отключите приватный MAC для этой Wi-Fi сети и подключитесь заново.")
		return false
	}
	return true
}

// checkPortalMACOptional is used for voucher and coupon logins: they have
// their own secrets and may be used from a direct portal visit without a
// HotSpot MAC in the URL.
func (s *Server) checkPortalMACOptional(w http.ResponseWriter, r *http.Request, mac string) bool {
	if strings.TrimSpace(mac) == "" {
		return true
	}
	return s.checkPortalMAC(w, r, mac)
}

// remoteIP returns the caller address without its port. The device lookup
// below must not trust X-Real-IP: that header is controlled by the client and
// would let a guest read another subscriber's session.
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// deviceSession resolves the subscriber that currently has an active RADIUS
// session on the caller's address. It lets a second browser on an already
// authorized device see the plan, expiry and renewal form without repeating
// phone verification.
func (s *Server) deviceSession(r *http.Request) (model.RadiusSession, bool) {
	ip := strings.TrimSpace(s.clientIP(r))
	if ip == "" || ip == "127.0.0.1" || ip == "::1" {
		return model.RadiusSession{}, false
	}
	sess, err := s.store.FindActiveSessionByIP(ip)
	if err != nil || strings.TrimSpace(sess.UserID) == "" {
		return model.RadiusSession{}, false
	}
	if reset := s.store.GetPortalReset(sess.UserID); reset > 0 && sess.StartedAt < reset {
		// The admin forced a new portal login after this session started.
		return model.RadiusSession{}, false
	}
	return sess, true
}

type portalPlan struct {
	ID            string `json:"id"`
	Code          string `json:"code"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	DurationSec   int64  `json:"duration_sec"`
	TrafficBytes  int64  `json:"traffic_bytes"`
	ThrottleBytes int64  `json:"throttle_bytes"`
	SpeedDownKbps int    `json:"speed_down_kbps"`
	SpeedUpKbps   int    `json:"speed_up_kbps"`
	ThrottleDown  int    `json:"throttle_down_kbps"`
	ThrottleUp    int    `json:"throttle_up_kbps"`
	CountActive   bool   `json:"count_active_time"`
}

// asciiURL converts an internationalized host name to its ASCII (punycode)
// form. Browsers and some servers reject Cyrillic host names in image URLs.
func asciiURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	host := u.Hostname()
	port := u.Port()
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return raw
	}
	if port != "" {
		ascii += ":" + port
	}
	u.Host = ascii
	return u.String()
}

func (s *Server) apiContext(w http.ResponseWriter, r *http.Request) {
	plans, _ := s.store.ListPlans(true)
	out := make([]portalPlan, 0, len(plans))
	for _, p := range plans {
		out = append(out, portalPlan{
			ID: p.ID, Code: p.Code, Name: p.Name, Type: p.Type,
			DurationSec:  p.DurationSec,
			TrafficBytes: p.TrafficBytes, ThrottleBytes: p.ThrottleBytes,
			SpeedDownKbps: p.SpeedDownKbps, SpeedUpKbps: p.SpeedUpKbps,
			ThrottleDown: p.ThrottleDownKbps, ThrottleUp: p.ThrottleUpKbps,
			CountActive: p.CountActiveTime,
		})
	}
	ads, _ := s.store.ListAds("portal_top", s.adNow())
	adsBottom, _ := s.store.ListAds("portal_bottom", s.adNow())
	for i := range ads {
		ads[i].ImageURL = asciiURL(ads[i].ImageURL)
		ads[i].TargetURL = asciiURL(ads[i].TargetURL)
	}
	for i := range adsBottom {
		adsBottom[i].ImageURL = asciiURL(adsBottom[i].ImageURL)
		adsBottom[i].TargetURL = asciiURL(adsBottom[i].TargetURL)
	}
	ip := remoteIP(r)
	for _, a := range ads {
		s.recordAdView(a.ID, ip)
	}
	for _, a := range adsBottom {
		s.recordAdView(a.ID, ip)
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"site_name":      s.baseData(r)["SiteName"],
		"auth_primary":   s.authPrimary(),
		"auth_fallback":  s.authFallback(),
		"sip_number":     s.sipNumber(),
		"call_note":      s.callNote(),
		"setup_complete": s.store.SetupComplete(),
		"plans":          out,
		"ads_top":        ads,
		"ads_bottom":     adsBottom,
		"request_id":     requestID(r),
	})
}

type startRequest struct {
	Phone     string `json:"phone"`
	Method    string `json:"method"`
	MAC       string `json:"mac"`
	IP        string `json:"ip"`
	LinkLogin string `json:"link_login"`
	Consent   bool   `json:"consent"`
	Age18     bool   `json:"age18"`
}

func (s *Server) apiAuthStart(w http.ResponseWriter, r *http.Request) {
	var req startRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "bad_request", "Некорректный запрос.")
		return
	}
	if !req.Age18 {
		s.writeError(w, r, http.StatusBadRequest, "age_required", "Подтвердите, что вам 18 лет.")
		return
	}
	if !req.Consent {
		s.writeError(w, r, http.StatusBadRequest, "consent_required", "Подтвердите согласие на сбор и хранение данных.")
		return
	}
	// A direct visit to the portal has no MAC in the URL. The phone
	// verification is itself the secret, so the MAC policy is enforced only
	// when the device supplied a MAC (i.e. came from the HotSpot login page).
	if !s.checkPortalMACOptional(w, r, req.MAC) {
		return
	}
	if !s.rateAllow("auth-start:"+s.clientIP(r), 120, 600) {
		s.writeError(w, r, http.StatusTooManyRequests, "rate_limited", "Слишком много попыток. Подождите немного.")
		return
	}
	method := strings.TrimSpace(strings.ToLower(req.Method))
	callEnabled := s.authPrimary() == model.MethodCall || s.authFallback() == model.MethodCall
	if method == "" && callEnabled {
		method = model.MethodCall
	}
	switch method {
	case model.MethodCall:
		if !callEnabled {
			s.writeError(w, r, http.StatusForbidden, "auth_disabled", "Авторизация звонком отключена")
			return
		}
	case model.MethodManual:
		if !callEnabled {
			s.writeError(w, r, http.StatusForbidden, "auth_disabled", "Авторизация по телефону отключена")
			return
		}
	default:
		s.writeError(w, r, http.StatusForbidden, "auth_disabled", "Авторизация по телефону отключена")
		return
	}
	ip := s.clientIP(r)
	mac := s.macHash(req.MAC)
	switch method {
	case model.MethodCall:
		if !s.cfg.SIPEnabled {
			s.writeError(w, r, http.StatusServiceUnavailable, "call_unavailable", "Авторизация звонком отключена.")
			return
		}
		call, err := s.auth.StartCall(req.Phone, ip, mac)
		if err != nil {
			s.writeAuthError(w, r, err)
			return
		}
		s.inc("auth_start_call_total")
		expires := call.ExpiresAt - store.Now()
		if expires < 0 {
			expires = 0
		}
		sipNumber := call.DID
		callNote := model.DefaultCallNote
		if trunk, terr := s.store.GetTrunk(call.TrunkID); terr == nil {
			if v := trunk.PhoneNumber(); v != "" {
				sipNumber = v
			}
			callNote = trunk.CallNoteText()
		}
		if sipNumber == "" {
			sipNumber = s.sipNumber()
		}
		s.writeJSON(w, http.StatusOK, map[string]any{
			"request_id":      call.ID,
			"method":          model.MethodCall,
			"sip_number":      sipNumber,
			"call_note":       callNote,
			"expires_in":      expires,
			"fallback_method": s.authFallback(),
		})
	case model.MethodManual:
		reqManual, err := s.auth.StartManual(req.Phone, ip, mac, req.LinkLogin)
		if err != nil {
			s.writeAuthError(w, r, err)
			return
		}
		s.inc("auth_start_manual_total")
		expires := reqManual.ExpiresAt - store.Now()
		if expires < 0 {
			expires = 0
		}
		s.writeJSON(w, http.StatusOK, map[string]any{
			"request_id": reqManual.ID,
			"method":     model.MethodManual,
			"expires_in": expires,
		})
	default:
		s.writeError(w, r, http.StatusBadRequest, "bad_request", "Неизвестный способ авторизации.")
	}
}

func (s *Server) writeAuthError(w http.ResponseWriter, r *http.Request, err error) {
	var cooldown *auth.ReuseCooldownError
	var noPlan *auth.NoActivePlanError
	switch {
	case errors.Is(err, auth.ErrInvalidPhone):
		s.writeError(w, r, http.StatusBadRequest, "phone_invalid", "Введите корректный номер телефона.")
	case errors.Is(err, auth.ErrRateLimited):
		s.writeError(w, r, http.StatusTooManyRequests, "rate_limited",
			"Слишком много попыток. Подождите немного или обратитесь к администратору.")
	case errors.Is(err, auth.ErrNoTrunk):
		s.writeError(w, r, http.StatusServiceUnavailable, "call_unavailable", "Авторизация звонком не настроена.")
	case errors.Is(err, auth.ErrExpired):
		s.writeError(w, r, http.StatusGone, "call_expired", "Срок действия запроса истёк.")
	case errors.Is(err, auth.ErrTooManyTries):
		s.writeError(w, r, http.StatusTooManyRequests, "too_many_attempts", "Слишком много попыток.")
	case errors.Is(err, auth.ErrNotFound):
		s.writeError(w, r, http.StatusNotFound, "not_found", "Запрос не найден.")
	case errors.Is(err, auth.ErrVoucherInvalid):
		s.writeError(w, r, http.StatusForbidden, "voucher_invalid", "Неверный логин или пароль, либо ваучер недоступен.")
	case errors.Is(err, auth.ErrCouponInvalid):
		s.writeError(w, r, http.StatusBadRequest, "coupon_invalid", "Купон недействителен, уже использован или истёк.")
	case errors.As(err, &cooldown):
		s.writeError(w, r, http.StatusTooManyRequests, "reuse_cooldown",
			"Повторное подключение по тарифу будет доступно в "+
				time.Unix(cooldown.Until, 0).In(s.cfg.Location).Format("15:04")+".")
	case errors.Is(err, auth.ErrReauthDenied):
		s.writeError(w, r, http.StatusForbidden, "reauth_denied",
			"Повторная авторизация по этому тарифу запрещена. Обратитесь на ресепшен, примените купон или ваучер.")
	case errors.As(err, &noPlan):
		msg := "Тариф закончился или закончился трафик. Выберите новый тариф и оплатите его у администратора."
		if noPlan.PlanName != "" {
			msg = "Тариф «" + noPlan.PlanName + "» закончился. Продлите его купоном, ваучером или обратитесь к администратору."
		}
		s.writeError(w, r, http.StatusConflict, "no_active_plan", msg)
	case errors.Is(err, auth.ErrNoActivePlan):
		s.writeError(w, r, http.StatusConflict, "no_active_plan",
			"Тариф закончился или закончился трафик. Выберите новый тариф и оплатите его у администратора.")
	default:
		s.log.Error("public api", "err", err, "path", r.URL.Path, "request_id", requestID(r))
		s.writeError(w, r, http.StatusInternalServerError, "internal_error", "Внутренняя ошибка. Попробуйте позже.")
	}
}

func (s *Server) adDueForGrant(g model.Grant) bool {
	info, err := s.auth.SessionInfo(g.ID)
	return err == nil && info.AdDue
}

// ownsAuthRequest reports whether the caller is the device that created the
// pending auth request. The request ID is a status lookup key, not a bearer
// credential for another client.
func (s *Server) ownsAuthRequest(r *http.Request, storedIP, storedMACHash string) bool {
	rawMAC := strings.TrimSpace(r.URL.Query().Get("mac"))
	if storedMACHash != "" && rawMAC != "" && s.macHash(rawMAC) == storedMACHash {
		return true
	}
	if storedIP != "" && s.clientIP(r) == storedIP {
		return true
	}
	return storedMACHash == "" && storedIP == ""
}

func (s *Server) apiAuthStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		s.writeError(w, r, http.StatusBadRequest, "bad_request", "Укажите ID запроса.")
		return
	}
	if !s.rateAllow("auth-status:"+s.clientIP(r), 600, 600) {
		s.writeError(w, r, http.StatusTooManyRequests, "rate_limited", "Слишком много запросов.")
		return
	}
	if strings.HasPrefix(id, "ca_") {
		if req, cerr := s.store.GetCallAuth(id); cerr == nil && !s.ownsAuthRequest(r, req.IP, req.MACHash) {
			s.writeError(w, r, http.StatusNotFound, "not_found", "Запрос не найден.")
			return
		}
	} else if strings.HasPrefix(id, "ar_") {
		if req, rerr := s.store.GetAuthRequest(id); rerr == nil && !s.ownsAuthRequest(r, req.IP, req.MACHash) {
			s.writeError(w, r, http.StatusNotFound, "not_found", "Запрос не найден.")
			return
		}
	}
	var (
		status auth.Status
		err    error
	)
	switch {
	case strings.HasPrefix(id, "ca_"):
		status, err = s.auth.StatusForCall(id)
	case strings.HasPrefix(id, "ar_"):
		status, err = s.auth.StatusForSMS(id)
	default:
		status, err = s.auth.StatusForSMS(id)
		if err != nil {
			status, err = s.auth.StatusForCall(id)
		}
	}
	if err != nil {
		s.writeAuthError(w, r, err)
		return
	}
	adDue := false
	sessionToken := ""
	if status.Grant != nil {
		if g, gerr := s.store.GetGrantByUsername(status.Grant.Username); gerr == nil {
			s.rememberGrantUA(r, g)
			sessionToken = s.setGrantCookie(w, g.ID, g.ExpiresAt)
			s.setPortalIdentity(w, r, g.UserID)
			adDue = s.adDueForGrant(g)
		}
	}
	resp := map[string]any{
		"status":          status.Status,
		"method":          status.Method,
		"expires_in":      status.ExpiresIn,
		"fallback_method": status.Fallback,
	}
	if sessionToken != "" {
		resp["session_token"] = sessionToken
	}
	if adDue {
		resp["ad_due"] = true
	}
	if status.Grant != nil {
		if g, gerr := s.store.GetGrantByUsername(status.Grant.Username); gerr == nil {
			resp["redirect_url"] = s.redirectForUser(g.UserID)
		}
	}
	if status.SIPNumber != "" {
		resp["sip_number"] = status.SIPNumber
	}
	if status.CallNote != "" {
		resp["call_note"] = status.CallNote
	}
	if status.Grant != nil && !adDue {
		resp["grant"] = status.Grant
	}
	s.writeJSON(w, http.StatusOK, resp)
}

type voucherRequest struct {
	Login    string `json:"login"`
	Password string `json:"password"`
	MAC      string `json:"mac"`
}

func (s *Server) apiAuthVoucher(w http.ResponseWriter, r *http.Request) {
	if !s.rateAllow("voucher:"+s.clientIP(r), 60, 600) {
		s.writeError(w, r, http.StatusTooManyRequests, "rate_limited", "Слишком много попыток. Подождите немного.")
		return
	}
	var req voucherRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "bad_request", "Некорректный запрос.")
		return
	}
	if !s.checkPortalMACOptional(w, r, req.MAC) {
		return
	}
	grant, err := s.auth.VoucherLogin(req.Login, req.Password, s.macHash(req.MAC))
	if err != nil {
		s.writeAuthError(w, r, err)
		return
	}
	s.rememberGrantUA(r, grant)
	cred, err := s.auth.CredentialsForGrant(grant)
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "internal_error", "Не удалось выдать доступ. Попробуйте позже.")
		return
	}
	sessionToken := s.setGrantCookie(w, grant.ID, grant.ExpiresAt)
	s.setPortalIdentity(w, r, grant.UserID)
	s.inc("auth_voucher_total")
	resp := map[string]any{"status": "verified", "session_token": sessionToken}
	if s.adDueForGrant(grant) {
		resp["ad_due"] = true
	} else {
		resp["grant"] = cred
	}
	resp["redirect_url"] = s.redirectForUser(grant.UserID)
	s.writeJSON(w, http.StatusOK, resp)
}

type couponRequest struct {
	Code string `json:"code"`
	MAC  string `json:"mac"`
}

func (s *Server) apiCouponRedeem(w http.ResponseWriter, r *http.Request) {
	if !s.rateAllow("coupon:"+s.clientIP(r), 60, 600) {
		s.writeError(w, r, http.StatusTooManyRequests, "rate_limited", "Слишком много попыток. Подождите немного.")
		return
	}
	userID := ""
	if grant, ok := s.grantFromRequest(r); ok {
		userID = grant.UserID
	} else if uid, _, iok := s.portalIdentity(r); iok {
		userID = uid
	} else if sess, dok := s.deviceSession(r); dok {
		// A second browser on an authorized device can extend the plan with a
		// coupon even though it has no portal cookies.
		userID = sess.UserID
	}
	if userID == "" {
		s.writeError(w, r, http.StatusUnauthorized, "session_required", "Сначала авторизуйтесь.")
		return
	}
	var req couponRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "bad_request", "Некорректный запрос.")
		return
	}
	device := s.macHash(req.MAC)
	result, err := s.auth.RedeemCoupon(userID, req.Code, device)
	if err != nil {
		s.writeAuthError(w, r, err)
		return
	}
	s.inc("coupon_redeem_total")
	resp := map[string]any{"status": "ok", "result": result}
	if grant, gerr := s.auth.RefreshGrantForUser(userID); gerr == nil {
		s.rememberGrantUA(r, grant)
		resp["session_token"] = s.setGrantCookie(w, grant.ID, grant.ExpiresAt)
		s.setPortalIdentity(w, r, grant.UserID)
		if s.adDueForGrant(grant) {
			resp["ad_due"] = true
		} else if cred, cerr := s.auth.CredentialsForGrant(grant); cerr == nil {
			resp["grant"] = cred
		}
		resp["redirect_url"] = s.redirectForUser(userID)
	}
	s.writeJSON(w, http.StatusOK, resp)
}

type couponPhoneRequest struct {
	Phone   string `json:"phone"`
	Code    string `json:"code"`
	MAC     string `json:"mac"`
	Age18   bool   `json:"age18"`
	Consent bool   `json:"consent"`
}

// apiCouponRedeemPhone allows a guest without an active plan/grant to redeem a
// coupon by phone. This is the path shown after "тариф закончился".
func (s *Server) apiCouponRedeemPhone(w http.ResponseWriter, r *http.Request) {
	if !s.rateAllow("coupon-phone:"+s.clientIP(r), 60, 600) {
		s.writeError(w, r, http.StatusTooManyRequests, "rate_limited", "Слишком много попыток. Подождите немного.")
		return
	}
	var req couponPhoneRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "bad_request", "Некорректный запрос.")
		return
	}
	if !req.Age18 {
		s.writeError(w, r, http.StatusBadRequest, "age_required", "Подтвердите, что вам 18 лет.")
		return
	}
	if !req.Consent {
		s.writeError(w, r, http.StatusBadRequest, "consent_required", "Подтвердите согласие на сбор и хранение данных.")
		return
	}
	if !s.checkPortalMACOptional(w, r, req.MAC) {
		return
	}
	e164, err := s.auth.NormalizePhone(req.Phone)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "phone_invalid", "Введите корректный номер телефона")
		return
	}
	phoneHMAC := security.HMAC(s.cfg.MasterKey, e164)
	user, uerr := s.store.GetUserByPhoneHMAC(phoneHMAC)
	if uerr == nil && user.Status != "active" {
		s.writeError(w, r, http.StatusForbidden, "user_blocked", "Пользователь заблокирован.")
		return
	}
	if uerr != nil {
		// Validate the coupon before creating any user or storing a phone
		// number. New phone users can only be created by a plan coupon;
		// top-up coupons require an existing entitlement.
		coupon, cerr := s.auth.ValidateCoupon(req.Code)
		if cerr != nil {
			s.writeAuthError(w, r, cerr)
			return
		}
		if coupon.Type != model.CouponPlan {
			s.writeError(w, r, http.StatusConflict, "no_active_plan",
				"Тариф закончился. Активируйте купон на тариф или обратитесь к администратору.")
			return
		}
		phoneEnc, encErr := security.Encrypt(s.cfg.MasterKey, e164)
		if encErr != nil {
			s.writeError(w, r, http.StatusInternalServerError, "internal_error", "Не удалось обработать номер телефона.")
			return
		}
		user, uerr = s.store.UpsertPhoneUser(phoneHMAC, phoneEnc)
		if uerr != nil {
			s.writeError(w, r, http.StatusInternalServerError, "internal_error", "Не удалось создать пользователя.")
			return
		}
	}
	result, err := s.auth.RedeemCoupon(user.ID, req.Code, s.macHash(req.MAC))
	if err != nil {
		s.writeAuthError(w, r, err)
		return
	}
	resp := map[string]any{"status": "ok", "result": result}
	if grant, gerr := s.auth.IssueGrantForUser(user.ID); gerr == nil {
		s.rememberGrantUA(r, grant)
		resp["session_token"] = s.setGrantCookie(w, grant.ID, grant.ExpiresAt)
		s.setPortalIdentity(w, r, grant.UserID)
		if s.adDueForGrant(grant) {
			resp["ad_due"] = true
		} else if cred, cerr := s.auth.CredentialsForGrant(grant); cerr == nil {
			resp["grant"] = cred
		}
		resp["redirect_url"] = s.redirectForUser(grant.UserID)
	}
	s.inc("coupon_redeem_total")
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) apiSessionStatus(w http.ResponseWriter, r *http.Request) {
	grant, ok := s.grantFromRequest(r)
	if ok {
		grant, ok = s.ensureGrant(w, grant)
	}
	if ok {
		s.rememberGrantUA(r, grant)
	}
	if !ok {
		if uid, _, iok := s.portalIdentity(r); iok {
			if info, ierr := s.auth.SessionInfoForUser(uid); ierr == nil {
				if s.portalSessionSliding() {
					s.refreshPortalIdentity(w, r, uid)
				}
				s.writeJSON(w, http.StatusOK, map[string]any{"session": info, "identity": true})
				return
			}
		}
		if sess, dok := s.deviceSession(r); dok {
			if info, ierr := s.auth.SessionInfoForUser(sess.UserID); ierr == nil {
				info.Username = sess.Username
				s.writeJSON(w, http.StatusOK, map[string]any{
					"session": info, "identity": true, "device": true,
				})
				return
			}
		}
		s.clearGrantCookie(w)
		s.clearPortalIdentity(w)
		s.writeError(w, r, http.StatusUnauthorized, "session_required", "Требуется авторизация.")
		return
	}
	if err := s.auth.ApplyCurrentPlan(grant.UserID); err != nil && !errors.Is(err, auth.ErrNoActivePlan) {
		s.log.Warn("apply current plan", "user_id", grant.UserID, "err", err)
	}
	info, err := s.auth.SessionInfo(grant.ID)
	if err != nil {
		s.writeAuthError(w, r, err)
		return
	}
	grantResp := map[string]any{
		"username":   grant.Username,
		"expires_at": grant.ExpiresAt,
	}
	if s.portalSessionSliding() {
		s.refreshPortalIdentity(w, r, grant.UserID)
	}
	if !info.Ended && !info.AdDue {
		if cred, cerr := s.auth.CredentialsForGrant(grant); cerr == nil {
			grantResp["password"] = cred.Password
		}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"session":       info,
		"redirect_url":  s.redirectForUser(grant.UserID),
		"grant":         grantResp,
		"session_token": s.grantToken(grant.ID, grant.ExpiresAt),
	})
}

func (s *Server) apiSessionContinue(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.Header.Get("X-Portal-Fetch") != "1" {
		s.writeError(w, r, http.StatusMethodNotAllowed, "bad_request", "Используйте POST-запрос.")
		return
	}
	grant, ok := s.grantFromRequest(r)
	if ok {
		grant, ok = s.ensureGrant(w, grant)
	}
	if ok {
		s.rememberGrantUA(r, grant)
	}
	if !ok {
		if uid, _, iok := s.portalIdentity(r); iok {
			if info, ierr := s.auth.SessionInfoForUser(uid); ierr == nil {
				if !info.Ended {
					// The browser may have lost the grant cookie while the
					// portal identity and active entitlement are still valid.
					// Issue fresh HotSpot credentials instead of leaving the
					// "Перейти в интернет" button dead.
					if fresh, gerr := s.auth.RefreshGrantForUser(uid); gerr == nil {
						s.rememberGrantUA(r, fresh)
						token := s.setGrantCookie(w, fresh.ID, fresh.ExpiresAt)
						s.refreshPortalIdentity(w, r, fresh.UserID)
						resp := map[string]any{
							"status":        "ok",
							"session_token": token,
							"redirect_url":  s.redirectForUser(fresh.UserID),
						}
						if s.adDueForGrant(fresh) {
							resp["ad_due"] = true
						} else if cred, cerr := s.auth.CredentialsForGrant(fresh); cerr == nil {
							resp["grant"] = cred
						}
						s.writeJSON(w, http.StatusOK, resp)
						return
					}
				}
				s.writeJSON(w, http.StatusOK, map[string]any{"status": "ended", "ended": true, "reason": info.EndReason})
				return
			}
		}
		s.clearGrantCookie(w)
		s.clearPortalIdentity(w)
		s.writeError(w, r, http.StatusUnauthorized, "session_required", "Требуется авторизация.")
		return
	}
	if err := s.auth.ApplyCurrentPlan(grant.UserID); err != nil && !errors.Is(err, auth.ErrNoActivePlan) {
		s.log.Warn("apply current plan", "user_id", grant.UserID, "err", err)
	}
	info, err := s.auth.SessionInfo(grant.ID)
	if err != nil {
		s.writeAuthError(w, r, err)
		return
	}
	sessionToken := s.grantToken(grant.ID, grant.ExpiresAt)
	if info.Ended {
		s.writeJSON(w, http.StatusOK, map[string]any{
			"status": "ended", "ended": true, "reason": info.EndReason,
			"session_token": sessionToken,
		})
		return
	}
	if info.AdDue {
		s.writeJSON(w, http.StatusOK, map[string]any{
			"status": "ad_due", "ad_due": true, "session_token": sessionToken,
		})
		return
	}
	cred, err := s.auth.CredentialsForGrant(grant)
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "internal_error", "Не удалось выдать доступ. Попробуйте позже.")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"grant":         cred,
		"session_token": sessionToken,
		"redirect_url":  s.redirectForUser(grant.UserID),
	})
}

// apiSessionRestart issues a fresh grant for a remembered portal identity once
// a reusable plan's cooldown has elapsed.
// apiSessionDevice lets the portal recognise a returning device by the MAC
// passed by the HotSpot login page. It only reports the plan; the guest still
// confirms the login.
// sessionMACMatches reports whether the supplied MAC belongs to the active
// RADIUS session. A MAC is only an additional binding factor, never a login
// credential by itself.
func (s *Server) sessionMACMatches(sess model.RadiusSession, rawMAC string) bool {
	mac := strings.TrimSpace(rawMAC)
	if mac == "" {
		return false
	}
	if sess.MACHash != "" {
		return s.macHash(mac) == sess.MACHash
	}
	if strings.TrimSpace(sess.MAC) == "" {
		return false
	}
	return strings.EqualFold(security.NormalizeMAC(sess.MAC), security.NormalizeMAC(mac))
}

func (s *Server) apiSessionDevice(w http.ResponseWriter, r *http.Request) {
	mac := strings.TrimSpace(r.URL.Query().Get("mac"))
	if mac == "" {
		s.writeJSON(w, http.StatusOK, map[string]any{"found": false})
		return
	}
	if !s.checkPortalMACOptional(w, r, mac) {
		return
	}
	if !s.rateAllow("device-lookup:"+s.clientIP(r), 120, 600) {
		s.writeError(w, r, http.StatusTooManyRequests, "rate_limited", "Слишком много запросов.")
		return
	}
	// Resolve the device strictly by the active RADIUS session on the caller's
	// IP, then require the supplied MAC to match it. An arbitrary MAC from the
	// internet must not reveal or unlock another subscriber's session.
	sess, ok := s.deviceSession(r)
	if !ok || !s.sessionMACMatches(sess, mac) {
		s.writeJSON(w, http.StatusOK, map[string]any{"found": false})
		return
	}
	u, err := s.store.GetUser(sess.UserID)
	if err != nil {
		s.writeJSON(w, http.StatusOK, map[string]any{"found": false})
		return
	}
	ent, err := s.store.GetActiveEntitlement(u.ID)
	if err != nil {
		s.writeJSON(w, http.StatusOK, map[string]any{"found": false})
		return
	}
	if reset := s.store.GetPortalReset(u.ID); reset > 0 && reset >= ent.StartsAt {
		s.writeJSON(w, http.StatusOK, map[string]any{"found": false})
		return
	}
	info, err := s.auth.SessionInfoForUser(u.ID)
	if err != nil || info.Ended {
		s.writeJSON(w, http.StatusOK, map[string]any{"found": false})
		return
	}
	info.Username = sess.Username
	s.writeJSON(w, http.StatusOK, map[string]any{"found": true, "session": info})
}

type deviceConfirmRequest struct {
	MAC string `json:"mac"`
	IP  string `json:"ip"`
}

func (s *Server) apiSessionDeviceConfirm(w http.ResponseWriter, r *http.Request) {
	if !s.rateAllow("device-confirm:"+s.clientIP(r), 60, 600) {
		s.writeError(w, r, http.StatusTooManyRequests, "rate_limited", "Слишком много попыток. Подождите немного.")
		return
	}
	var req deviceConfirmRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "bad_request", "Некорректный запрос.")
		return
	}
	if strings.TrimSpace(req.MAC) == "" {
		s.writeError(w, r, http.StatusBadRequest, "mac_required",
			"Не удалось определить MAC-адрес. Откройте страницу через Wi-Fi HotSpot.")
		return
	}
	if !s.checkPortalMACOptional(w, r, req.MAC) {
		return
	}
	sess, ok := s.deviceSession(r)
	if !ok || !s.sessionMACMatches(sess, req.MAC) {
		s.writeError(w, r, http.StatusNotFound, "device_not_found", "Устройство не найдено. Авторизуйтесь по номеру.")
		return
	}
	u, err := s.store.GetUser(sess.UserID)
	if err != nil || u.Status != "active" {
		s.writeError(w, r, http.StatusNotFound, "device_not_found", "Устройство не найдено. Авторизуйтесь по номеру.")
		return
	}
	ent, err := s.store.GetActiveEntitlement(u.ID)
	if err != nil {
		s.writeError(w, r, http.StatusConflict, "no_active_plan", "Тариф закончился. Авторизуйтесь заново.")
		return
	}
	if reset := s.store.GetPortalReset(u.ID); reset > 0 && reset >= ent.StartsAt {
		s.writeError(w, r, http.StatusForbidden, "reauth_required", "Требуется повторная авторизация.")
		return
	}
	grant, err := s.auth.RefreshGrantForUser(u.ID)
	if err != nil {
		s.writeAuthError(w, r, err)
		return
	}
	s.rememberGrantUA(r, grant)
	token := s.setGrantCookie(w, grant.ID, grant.ExpiresAt)
	s.setPortalIdentity(w, r, grant.UserID)
	s.store.AddAuthEvent(store.AuthEvent{
		UserID: u.ID, Username: grant.Username, Kind: "device_confirm",
		IP: s.clientIP(r), MAC: security.NormalizeMAC(req.MAC),
	})
	s.inc("auth_device_total")
	resp := map[string]any{
		"status":        "ok",
		"session_token": token,
		"redirect_url":  s.redirectForUser(grant.UserID),
	}
	if s.adDueForGrant(grant) {
		resp["ad_due"] = true
	} else if cred, cerr := s.auth.CredentialsForGrant(grant); cerr == nil {
		resp["grant"] = cred
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) apiSessionRestart(w http.ResponseWriter, r *http.Request) {
	uid, _, ok := s.portalIdentity(r)
	if !ok {
		s.writeError(w, r, http.StatusUnauthorized, "session_required", "Требуется авторизация.")
		return
	}
	info, ierr := s.auth.SessionInfoForUser(uid)
	if ierr != nil {
		s.writeError(w, r, http.StatusConflict, "reauth_required", "Требуется повторная авторизация по номеру.")
		return
	}
	if !info.CanReuse {
		s.writeError(w, r, http.StatusConflict, "reauth_required", "Требуется повторная авторизация по номеру.")
		return
	}
	grant, err := s.auth.IssueGrantForUser(uid)
	if err != nil {
		s.writeAuthError(w, r, err)
		return
	}
	s.rememberGrantUA(r, grant)
	sessionToken := s.setGrantCookie(w, grant.ID, grant.ExpiresAt)
	s.setPortalIdentity(w, r, grant.UserID)
	resp := map[string]any{
		"status":        "ok",
		"session_token": sessionToken,
		"redirect_url":  s.redirectForUser(grant.UserID),
	}
	if s.adDueForGrant(grant) {
		resp["ad_due"] = true
	} else if cred, cerr := s.auth.CredentialsForGrant(grant); cerr == nil {
		resp["grant"] = cred
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) apiSessionLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.Header.Get("X-Portal-Fetch") != "1" {
		s.writeError(w, r, http.StatusMethodNotAllowed, "bad_request", "Используйте POST-запрос.")
		return
	}
	userID := ""
	if grant, ok := s.grantFromRequest(r); ok {
		userID = grant.UserID
	} else if sess, dok := s.deviceSession(r); dok {
		// The browser has no grant cookie but the device is authorized. Let
		// "Выйти" from a second browser actually close the connection.
		userID = sess.UserID
	}
	var disconnectErr error
	if userID != "" {
		if s.radius != nil {
			disconnectErr = s.radius.DisconnectUserCause(userID, "user-logout")
			if disconnectErr != nil {
				s.log.Warn("logout disconnect", "user_id", userID, "err", disconnectErr)
			}
		}
		_ = s.store.ResetUserGrantsAd(userID)
	}
	// Always forget the portal identity: otherwise a reload keeps showing the
	// old plan through hs_portal_user even though the device was logged out.
	s.clearGrantCookie(w)
	s.clearPortalIdentity(w)
	if disconnectErr != nil {
		s.writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"warning": "Сессия закрыта в панели. NAS не подтвердил отключение: " + disconnectErr.Error(),
		})
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) apiAdsConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.Header.Get("X-Portal-Fetch") != "1" {
		s.writeError(w, r, http.StatusMethodNotAllowed, "bad_request", "Используйте POST-запрос.")
		return
	}
	grant, ok := s.grantFromRequest(r)
	if !ok {
		s.writeError(w, r, http.StatusUnauthorized, "session_required", "Сначала авторизуйтесь.")
		return
	}
	grant, ok = s.ensureGrant(w, grant)
	if !ok {
		s.clearGrantCookie(w)
		s.writeError(w, r, http.StatusUnauthorized, "session_required", "Требуется авторизация.")
		return
	}
	s.rememberGrantUA(r, grant)
	if err := s.auth.ConfirmAdForGrant(grant); err != nil {
		s.writeAuthError(w, r, err)
		return
	}
	cred, err := s.auth.CredentialsForGrant(grant)
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "internal_error", "Не удалось выдать доступ. Попробуйте позже.")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"grant":         cred,
		"session_token": s.grantToken(grant.ID, grant.ExpiresAt),
		"redirect_url":  s.redirectForUser(grant.UserID),
	})
}

func (s *Server) apiPlans(w http.ResponseWriter, r *http.Request) {
	plans, err := s.store.ListPlans(true)
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "internal_error", "Не удалось загрузить тарифы.")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"plans": plans})
}

func (s *Server) apiAdClick(w http.ResponseWriter, r *http.Request) {
	ad, err := s.store.GetAd(r.PathValue("id"))
	if err != nil {
		http.Redirect(w, r, "/portal", http.StatusFound)
		return
	}
	_ = s.store.IncrementAdClick(ad.ID)
	target := strings.TrimSpace(ad.TargetURL)
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "/portal"
	}
	target = asciiURL(target)
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) apiAds(w http.ResponseWriter, r *http.Request) {
	// The HotSpot status page lives on the router's own origin and loads ads
	// from the portal, so this public read-only endpoint must allow CORS.
	w.Header().Set("Access-Control-Allow-Origin", "*")
	slot := r.PathValue("code")
	ads, err := s.store.ListAds(slot, s.adNow())
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "internal_error", "Не удалось загрузить рекламу.")
		return
	}
	ip := remoteIP(r)
	for i := range ads {
		ads[i].ImageURL = asciiURL(ads[i].ImageURL)
		ads[i].TargetURL = asciiURL(ads[i].TargetURL)
		s.recordAdView(ads[i].ID, ip)
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"slot": slot, "ads": ads})
}

// Package model contains the domain types shared by the service.
package model

import (
	"math/rand/v2"
	"strings"
)

// Settings keys.
const (
	SettingSiteName            = "site_name"
	SettingTimezone            = "timezone"
	SettingCurrency            = "currency"
	SettingAuthPrimary         = "auth_primary"
	SettingAuthFallback        = "auth_fallback"
	SettingSetupComplete       = "setup_complete"
	SettingPortalBaseURL       = "portal_base_url"
	SettingWiFiSSID            = "wifi_ssid"
	SettingWiFiPassword        = "wifi_password"
	SettingSIPNumber           = "sip_number"
	SettingSMSOTPTemplate      = "sms_template_otp"
	SettingSMSEnabled          = "sms_enabled"
	SettingRadiusSecret        = "radius_secret"
	SettingDefaultPlan         = "default_plan"
	SettingBlockRandomMAC      = "block_random_mac"
	SettingPaidPlans           = "paid_plans_enabled"
	SettingRedirectURL         = "redirect_url"
	SettingPortalSession       = "portal_session_days"
	SettingPortalSliding       = "portal_session_sliding"
	SettingAgeConfirmText      = "age_confirm_text"
	SettingDataConsentText     = "data_consent_text"
	SettingDataConsentFullText = "data_consent_full_text"

	DefaultAgeConfirmText  = "Мне исполнилось 18 лет"
	DefaultDataConsentText = "Согласен на сбор, хранение и обработку данных: номер телефона, MAC-адрес, трафик, посещаемые ресурсы и другие технические данные, необходимые для работы сервиса."

	SettingHotspotTemplateAndroid = "hotspot_template_android"
	SettingHotspotTemplateIPhone  = "hotspot_template_iphone"
	SettingHotspotTemplateApple   = "hotspot_template_apple"
	SettingHotspotTemplateWindows = "hotspot_template_windows"
	SettingHotspotTemplateDefault = "hotspot_template_default"
	SettingHotspotLoginURL        = "hotspot_login_url"
	SettingBrandName              = "brand_name"
	SettingBrandIcon              = "brand_icon"
	SettingLogRetentionDays       = "log_retention_days"
	SettingClickHouseLogRetention = "clickhouse_log_retention_days"
	SettingIdleTimeoutMinutes     = "idle_timeout_minutes"
	SettingIdleTrafficThresholdKB = "idle_traffic_threshold_kb"
	SettingHotspotIdleTimeoutMin  = "hotspot_idle_timeout_minutes"
	SettingDHCPLeaseMinutes       = "dhcp_lease_minutes"
	SettingRadiusInterimSeconds   = "radius_interim_seconds"

	SettingBackupFTPEnabled     = "backup_ftp_enabled"
	SettingBackupFTPHost        = "backup_ftp_host"
	SettingBackupFTPPort        = "backup_ftp_port"
	SettingBackupFTPUser        = "backup_ftp_user"
	SettingBackupFTPPasswordEnc = "backup_ftp_password_enc"
	SettingBackupFTPDir         = "backup_ftp_dir"
	SettingBackupFTPTime        = "backup_ftp_time"
	SettingBackupFTPKeep        = "backup_ftp_keep"
	SettingBackupFTPTLS         = "backup_ftp_tls"
	SettingBackupFTPLastAt      = "backup_ftp_last_at"
)

// Auth methods.
const (
	MethodCall    = "call"
	MethodSMS     = "sms"
	MethodVoucher = "voucher"
	MethodManual  = "manual"
)

// Request statuses.
const (
	StatusPending   = "pending"
	StatusVerified  = "verified"
	StatusExpired   = "expired"
	StatusFailed    = "failed"
	StatusUsed      = "used"
	StatusCancelled = "cancelled"
)

// Plan types.
const (
	PlanFree      = "free"
	PlanPaid      = "paid"
	PlanVoucher   = "voucher"
	PlanThrottled = "throttled"
)

// Voucher / coupon statuses.
const (
	StateActive    = "active"
	StateUsed      = "used"
	StateRevoked   = "revoked"
	StateExhausted = "exhausted"
	StateExpired   = "expired"
)

// Coupon types.
const (
	CouponTraffic = "traffic"
	CouponTime    = "time"
	CouponSpeed   = "speed"
	CouponBalance = "balance"
	CouponPlan    = "plan"
	CouponCombo   = "combo"
)

// User kinds.
const (
	UserPhone   = "phone"
	UserVoucher = "voucher"
	UserLocal   = "local"
	UserGuest   = "guest"
)

// Plan is a tariff.
type Plan struct {
	ID                string `json:"id"`
	Code              string `json:"code"`
	Name              string `json:"name"`
	Type              string `json:"type"`
	PriceMinor        int64  `json:"-"`
	Currency          string `json:"-"`
	DurationSec       int64  `json:"duration_sec"`
	TrafficBytes      int64  `json:"traffic_bytes"`
	ThrottleBytes     int64  `json:"throttle_bytes"`
	ThrottleDownKbps  int    `json:"throttle_down_kbps"`
	ThrottleUpKbps    int    `json:"throttle_up_kbps"`
	SpeedDownKbps     int    `json:"speed_down_kbps"`
	SpeedUpKbps       int    `json:"speed_up_kbps"`
	AdRequired        bool   `json:"ad_required"`
	AdIntervalMinutes int    `json:"ad_interval_minutes"`
	DenyReauth        bool   `json:"deny_reauth"`
	ReuseIntervalMin  int    `json:"reuse_interval_minutes"`
	CountActiveTime   bool   `json:"count_active_time"`
	IdleTimeoutMin    int    `json:"idle_timeout_min"`
	DailyReset        bool   `json:"daily_reset"`
	ResetMinute       int    `json:"reset_minute"`
	RedirectURL       string `json:"redirect_url"`
	Active            bool   `json:"active"`
	CreatedAt         int64  `json:"created_at"`
}

// HasThrottle reports whether the plan defines a post-limit speed.
func (p Plan) HasThrottle() bool {
	return p.ThrottleDownKbps > 0 || p.ThrottleUpKbps > 0
}

// User is a subject of access (phone, voucher or guest).
type User struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	Login        string `json:"login,omitempty"`
	PhoneHMAC    string `json:"-"`
	PhoneEnc     string `json:"-"`
	MAC          string `json:"mac,omitempty"`
	Status       string `json:"status"`
	PasswordHash string `json:"-"`
	AdExempt     bool   `json:"ad_exempt"`
	ConsentAt    int64  `json:"consent_at"`
	CreatedAt    int64  `json:"created_at"`
}

// Grant is a short-lived set of HotSpot credentials.
type Grant struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
	PasswordEnc  string `json:"-"`
	UserID       string `json:"user_id"`
	PlanID       string `json:"plan_id"`
	Kind         string `json:"kind"`
	ExpiresAt    int64  `json:"expires_at"`
	UsedAt       int64  `json:"used_at"`
	SessionID    string `json:"session_id"`
	UserAgent    string `json:"user_agent,omitempty"`
	AdConfirmed  bool   `json:"ad_confirmed"`
	CreatedAt    int64  `json:"created_at"`
}

// AuthRequest is an SMS OTP request (also used for audit of other methods).
type AuthRequest struct {
	ID          string `json:"id"`
	PhoneHMAC   string `json:"-"`
	PhoneEnc    string `json:"-"`
	Method      string `json:"method"`
	CodeHash    string `json:"-"`
	Status      string `json:"status"`
	ExpiresAt   int64  `json:"expires_at"`
	Attempts    int    `json:"attempts"`
	MaxAttempts int    `json:"max_attempts"`
	IP          string `json:"ip"`
	MACHash     string `json:"-"`
	LinkLogin   string `json:"-"`
	UserID      string `json:"user_id"`
	GrantID     string `json:"grant_id"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

// CallAuthRequest is a pending incoming-call authorization.
type CallAuthRequest struct {
	ID            string `json:"id"`
	PhoneHMAC     string `json:"-"`
	PhoneEnc      string `json:"-"`
	SiteID        string `json:"site_id"`
	TrunkID       string `json:"trunk_id"`
	DID           string `json:"did"`
	Status        string `json:"status"`
	ExpiresAt     int64  `json:"expires_at"`
	CallID        string `json:"call_id"`
	FromNumberEnc string `json:"-"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
	GrantID       string `json:"grant_id"`
	IP            string `json:"ip"`
	MACHash       string `json:"-"`
}

// Entitlement is a purchased or granted access right.
type Entitlement struct {
	ID            string `json:"id"`
	UserID        string `json:"user_id"`
	PlanID        string `json:"plan_id"`
	StartsAt      int64  `json:"starts_at"`
	EndsAt        int64  `json:"ends_at"`
	TrafficLeft   int64  `json:"traffic_left"`
	TrafficQuota  int64  `json:"traffic_quota"`
	SpeedDownKbps int    `json:"speed_down_kbps"`
	SpeedUpKbps   int    `json:"speed_up_kbps"`
	Throttled     bool   `json:"throttled"`
	PlanDuration  int64  `json:"plan_duration_sec"`
	PlanTraffic   int64  `json:"plan_traffic_bytes"`
	ManualTraffic int64  `json:"manual_traffic"`
	ManualSpeedDn int    `json:"manual_speed_down"`
	ManualSpeedUp int    `json:"manual_speed_up"`
	CouponSpeed   bool   `json:"coupon_speed"`
	Source        string `json:"source"`
	Active        bool   `json:"active"`
	LastResetAt   int64  `json:"-"`
	LastAdAt      int64  `json:"last_ad_at"`
	LastActiveAt  int64  `json:"last_active_at"`
	EndedAt       int64  `json:"ended_at"`
	RevokedAt     int64  `json:"revoked_at"`
}

// TrafficExhausted reports whether the current traffic phase is used up.
// TrafficQuota is the remaining allowance of the active phase: the main quota
// before throttling and the post-limit quota after it. A zero quota means
// unlimited traffic in that phase.
func (e Entitlement) TrafficExhausted(p Plan) bool {
	quota := e.TrafficQuota
	if quota == 0 && !e.Throttled {
		quota = p.TrafficBytes
	}
	return quota > 0 && e.TrafficLeft == 0
}

// EffectiveSpeeds returns the download and upload limits that RADIUS should
// apply for an entitlement. An administrator speed override wins over both the
// normal and post-limit plan speeds.
func (e Entitlement) EffectiveSpeeds(p Plan) (int, int) {
	down, up := e.SpeedDownKbps, e.SpeedUpKbps
	if e.Throttled {
		down, up = p.ThrottleDownKbps, p.ThrottleUpKbps
		if down <= 0 {
			down = p.SpeedDownKbps
		}
		if up <= 0 {
			up = p.SpeedUpKbps
		}
	}
	if down <= 0 {
		down = p.SpeedDownKbps
	}
	if up <= 0 {
		up = p.SpeedUpKbps
	}
	if e.ManualSpeedDn > 0 {
		down = e.ManualSpeedDn
	}
	if e.ManualSpeedUp > 0 {
		up = e.ManualSpeedUp
	}
	// Repair legacy rows where the post-limit speed was stored in the normal
	// speed columns while traffic still remained. Never override a manual
	// administrator speed.
	if !e.Throttled && e.ManualSpeedDn == 0 && e.ManualSpeedUp == 0 &&
		p.HasThrottle() && !e.TrafficExhausted(p) &&
		down == p.ThrottleDownKbps && up == p.ThrottleUpKbps {
		down, up = p.SpeedDownKbps, p.SpeedUpKbps
	}
	return down, up
}

// AdDue reports whether a forced ad must be shown before the next connection.
// A zero LastAdAt means the subscriber has not watched the first ad yet.
func (e Entitlement) AdDue(p Plan, exempt bool, now int64) bool {
	if exempt || p.AdIntervalMinutes <= 0 {
		return false
	}
	if e.LastAdAt == 0 {
		return true
	}
	return now >= e.LastAdAt+int64(p.AdIntervalMinutes)*60
}

// Wallet is a user's prepaid balance.
type Wallet struct {
	ID           string `json:"id"`
	UserID       string `json:"user_id"`
	BalanceMinor int64  `json:"balance_minor"`
	Currency     string `json:"currency"`
	UpdatedAt    int64  `json:"updated_at"`
}

// LedgerEntry is one half of a double-entry transaction.
type LedgerEntry struct {
	ID          string `json:"id"`
	TxID        string `json:"tx_id"`
	WalletID    string `json:"wallet_id,omitempty"`
	Account     string `json:"account"`
	DebitMinor  int64  `json:"debit_minor"`
	CreditMinor int64  `json:"credit_minor"`
	RefType     string `json:"ref_type"`
	RefID       string `json:"ref_id"`
	Memo        string `json:"memo"`
	CreatedAt   int64  `json:"created_at"`
}

// Order is a plan purchase.
type Order struct {
	ID          string `json:"id"`
	UserID      string `json:"user_id"`
	PlanID      string `json:"plan_id"`
	AmountMinor int64  `json:"amount_minor"`
	Currency    string `json:"currency"`
	Status      string `json:"status"`
	CreatedAt   int64  `json:"created_at"`
	PaidAt      int64  `json:"paid_at"`
}

// VoucherBatch groups manually generated vouchers.
type VoucherBatch struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	PlanID    string `json:"plan_id"`
	Count     int    `json:"count"`
	Prefix    string `json:"prefix"`
	ExpiresAt int64  `json:"expires_at"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
}

// Voucher is a login/password access credential.
type Voucher struct {
	ID           string `json:"id"`
	BatchID      string `json:"batch_id"`
	Login        string `json:"login"`
	PasswordHash string `json:"-"`
	PasswordEnc  string `json:"-"`
	PlanID       string `json:"plan_id"`
	Status       string `json:"status"`
	MaxUses      int    `json:"max_uses"`
	UsedCount    int    `json:"used_count"`
	ExpiresAt    int64  `json:"expires_at"`
	BoundMACHash string `json:"-"`
	Comment      string `json:"comment"`
	GuestName    string `json:"guest_name"`
	Room         string `json:"room"`
	Passport     string `json:"passport"`
	Phone        string `json:"phone"`
	Extra        string `json:"extra"`
	CreatedAt    int64  `json:"created_at"`
	LastUsedAt   int64  `json:"last_used_at"`
}

// CouponBatch groups generated coupons.
type CouponBatch struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	Value     int64  `json:"value"`
	PlanID    string `json:"plan_id"`
	Count     int    `json:"count"`
	ValidFrom int64  `json:"valid_from"`
	ValidTo   int64  `json:"valid_to"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
}

// Coupon tops up traffic/time/speed/balance or switches plan.
type Coupon struct {
	ID              string `json:"id"`
	BatchID         string `json:"batch_id"`
	CodeHMAC        string `json:"-"`
	CodeHash        string `json:"-"`
	Type            string `json:"type"`
	Value           int64  `json:"value"`
	PlanID          string `json:"plan_id"`
	AddTimeSec      int64  `json:"add_time_sec"`
	AddTrafficBytes int64  `json:"add_traffic_bytes"`
	SpeedDownKbps   int    `json:"speed_down_kbps"`
	SpeedUpKbps     int    `json:"speed_up_kbps"`
	MaxUses         int    `json:"max_uses"`
	UsedCount       int    `json:"used_count"`
	ValidFrom       int64  `json:"valid_from"`
	ValidTo         int64  `json:"valid_to"`
	RevokedAt       int64  `json:"revoked_at"`
	CreatedAt       int64  `json:"created_at"`
}

// CouponRedemption records a coupon use.
type CouponRedemption struct {
	ID        string `json:"id"`
	CouponID  string `json:"coupon_id"`
	UserID    string `json:"user_id"`
	DeviceID  string `json:"device_id"`
	AppliedAt int64  `json:"applied_at"`
	Result    string `json:"result"`
}

// SMSTemplate is a rendered SMS message.
type SMSMessage struct {
	ID                string `json:"id"`
	GatewayID         string `json:"gateway_id"`
	PhoneHMAC         string `json:"-"`
	PhoneEnc          string `json:"-"`
	Template          string `json:"template"`
	Text              string `json:"text"`
	Status            string `json:"status"`
	ProviderMessageID string `json:"provider_message_id"`
	CostMinor         int64  `json:"cost_minor"`
	Error             string `json:"error"`
	CreatedAt         int64  `json:"created_at"`
	UpdatedAt         int64  `json:"updated_at"`
}

// SMSGateway is a provider configuration.
type SMSGateway struct {
	ID                string `json:"id"`
	Code              string `json:"code"`
	Name              string `json:"name"`
	APIType           string `json:"api_type"`
	BaseURL           string `json:"base_url"`
	ConfigEnc         string `json:"-"`
	BodyTemplate      string `json:"body_template"`
	HeadersJSON       string `json:"-"`
	Sender            string `json:"sender"`
	Priority          int    `json:"priority"`
	Enabled           bool   `json:"enabled"`
	BudgetMinor       int64  `json:"-"`
	CostMinor         int64  `json:"-"`
	WebhookSecretEnc  string `json:"-"`
	StatusMappingJSON string `json:"-"`
	TestNumber        string `json:"test_number"`
	LastTestAt        int64  `json:"last_test_at"`
	LastError         string `json:"last_error"`
	CreatedAt         int64  `json:"created_at"`
}

// SIPTrunk is an operator trunk used for incoming calls.
type SIPTrunk struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Host             string `json:"host"`
	Port             int    `json:"port"`
	Transport        string `json:"transport"`
	RegistrationMode string `json:"registration_mode"`
	Username         string `json:"username"`
	PasswordEnc      string `json:"-"`
	DID              string `json:"did"`
	Phone            string `json:"phone"`
	CallNote         string `json:"call_note"`
	OutboundProxy    string `json:"outbound_proxy"`
	ExternalIP       string `json:"external_ip"`
	ExpirySec        int    `json:"expiry_sec"`
	HangupMode       string `json:"hangup_mode"`
	AllowedCIDR      string `json:"allowed_cidr"`
	Enabled          bool   `json:"enabled"`
	CreatedAt        int64  `json:"created_at"`
}

// DefaultCallNote is shown on the portal when a trunk has no custom text.
const DefaultCallNote = "Звонок будет сброшен автоматически. Стоимость звонка уточняйте у вашего оператора."

// PhoneNumber returns the public number a guest should dial. DID stays the
// operator-side number used for matching; Phone is the number shown on the
// portal when the operator publishes a different one.
func (t SIPTrunk) PhoneNumber() string {
	if v := strings.TrimSpace(t.Phone); v != "" {
		return v
	}
	return strings.TrimSpace(t.DID)
}

// CallNoteText returns the per-trunk hint for the call panel.
func (t SIPTrunk) CallNoteText() string {
	if v := strings.TrimSpace(t.CallNote); v != "" {
		return v
	}
	return DefaultCallNote
}

// PickSIPTrunk chooses a random active trunk that has a public number. It
// prefers Phone and falls back to DID so existing installations keep working.
func PickSIPTrunk(trunks []SIPTrunk) (SIPTrunk, bool) {
	candidates := make([]SIPTrunk, 0, len(trunks))
	for _, t := range trunks {
		if t.Enabled && t.PhoneNumber() != "" {
			candidates = append(candidates, t)
		}
	}
	if len(candidates) == 0 {
		for _, t := range trunks {
			if t.Enabled && strings.TrimSpace(t.DID) != "" {
				candidates = append(candidates, t)
			}
		}
	}
	if len(candidates) == 0 {
		return SIPTrunk{}, false
	}
	return candidates[rand.IntN(len(candidates))], true
}

// RadiusSession is an accounting session.
// NAS is one MikroTik router (branch) that sends RADIUS requests and hosts a
// HotSpot. NAS_CIDR is the allowed RADIUS source address, ClientCIDR is the
// guest subnet behind that router, and GatewayIP is the HotSpot login gateway.
type NAS struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	NASCIDR    string `json:"nas_cidr"`
	ClientCIDR string `json:"client_cidr"`
	GatewayIP  string `json:"gateway_ip"`
	LoginURL   string `json:"login_url"`
	SecretEnc  string `json:"-"`
	Enabled    bool   `json:"enabled"`
	CreatedAt  int64  `json:"created_at"`
}

type RadiusSession struct {
	ID             string `json:"id"`
	AcctSessionID  string `json:"acct_session_id"`
	Username       string `json:"username"`
	UserID         string `json:"user_id"`
	GrantID        string `json:"grant_id"`
	MACHash        string `json:"-"`
	MAC            string `json:"mac"`
	IP             string `json:"ip"`
	NASIP          string `json:"nas_ip"`
	StartedAt      int64  `json:"started_at"`
	UpdatedAt      int64  `json:"updated_at"`
	InputOctets    int64  `json:"input_octets"`
	OutputOctets   int64  `json:"output_octets"`
	SessionTime    int64  `json:"session_time"`
	TerminateCause string `json:"terminate_cause"`
	Active         bool   `json:"active"`
	LastInput      int64  `json:"-"`
	LastOutput     int64  `json:"-"`
	LastTrafficAt  int64  `json:"last_traffic_at"`
}

// UsageDaily is a per-day usage rollup.
type UsageDaily struct {
	UserID       string `json:"user_id"`
	Date         string `json:"date"`
	Seconds      int64  `json:"seconds"`
	BytesIn      int64  `json:"bytes_in"`
	BytesOut     int64  `json:"bytes_out"`
	BonusBytes   int64  `json:"bonus_bytes"`
	BonusSeconds int64  `json:"bonus_seconds"`
}

// Ad is a portal advertising creative.
type Ad struct {
	ID        string `json:"id"`
	SlotCode  string `json:"slot_code"`
	Title     string `json:"title"`
	Text      string `json:"text"`
	ImageURL  string `json:"image_url"`
	TargetURL string `json:"target_url"`
	Weight    int    `json:"weight"`
	Enabled   bool   `json:"enabled"`
	StartsAt  int64  `json:"starts_at"`
	EndsAt    int64  `json:"ends_at"`
	StartTime string `json:"start_time"`
	EndTime   string `json:"end_time"`
	DaysMask  int    `json:"days_mask"`
	Views     int64  `json:"views"`
	Clicks    int64  `json:"clicks"`
}

// HasDay reports whether the creative is allowed on a weekday bit
// (1=Mon, 2=Tue, ... 64=Sun). Zero mask means every day.
func (a Ad) HasDay(bit int) bool {
	if a.DaysMask == 0 {
		return true
	}
	return a.DaysMask&bit != 0
}

// DaysLabel returns a short human-readable day list.
func (a Ad) DaysLabel() string {
	if a.DaysMask == 0 {
		return "каждый день"
	}
	names := []string{"Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс"}
	var out []string
	for i, name := range names {
		if a.DaysMask&(1<<i) != 0 {
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return "каждый день"
	}
	return strings.Join(out, ", ")
}

// AdSlot is a named advertising position.
type AdSlot struct {
	Code    string `json:"code"`
	Title   string `json:"title"`
	Enabled bool   `json:"enabled"`
}

// AuditEntry records an administrative action.
type AuditEntry struct {
	ID     string `json:"id"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Entity string `json:"entity"`
	Before string `json:"before"`
	After  string `json:"after"`
	IP     string `json:"ip"`
	TS     int64  `json:"ts"`
}

// RevenueReport aggregates usage figures. Monetary fields are legacy and are
// not exposed in the API.
type RevenueReport struct {
	VouchersSold int   `json:"vouchers_sold"`
	CouponsUsed  int   `json:"coupons_used"`
	SMSCostMinor int64 `json:"-"`
}

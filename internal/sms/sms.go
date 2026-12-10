// Package sms implements pluggable SMS gateways, a durable outbox and a
// generic HTTP adapter that works with providers that are not hard-coded.
package sms

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"hotspot/internal/config"
	"hotspot/internal/model"
	"hotspot/internal/security"
	"hotspot/internal/store"
)

// Message is an outbound SMS.
type Message struct {
	PhoneE164 string
	Text      string
	Template  string
}

// ErrNoGateway means no enabled SMS gateway is configured.
var ErrNoGateway = errors.New("no sms gateway configured")

// Result is a provider response.
type Result struct {
	ProviderMessageID string
	Status            string
	CostMinor         int64
}

// Sender is implemented by concrete adapters.
type Sender interface {
	Send(ctx context.Context, gw model.SMSGateway, msg Message) (Result, error)
}

// Service owns gateway selection, outbox processing and webhooks.
type Service struct {
	store  *store.Store
	cfg    *config.Config
	log    *slog.Logger
	client *http.Client
	key    []byte
	dev    bool
}

// New creates an SMS service.
func New(st *store.Store, cfg *config.Config, log *slog.Logger) *Service {
	return &Service{
		store:  st,
		cfg:    cfg,
		log:    log,
		client: &http.Client{Timeout: 15 * time.Second},
		key:    cfg.MasterKey,
		dev:    cfg.Env == "dev",
	}
}

// HasGateway reports whether at least one enabled SMS gateway exists.
func (s *Service) HasGateway() bool {
	gateways, err := s.store.ListGateways(true)
	return err == nil && len(gateways) > 0
}

// EnqueueOTP creates a queued OTP SMS and returns its message id.
func (s *Service) EnqueueOTP(ctx context.Context, phoneE164, phoneHMAC, phoneEnc, code string, ttlMinutes int) (string, error) {
	tpl := s.store.GetSetting(model.SettingSMSOTPTemplate)
	if tpl == "" {
		tpl = "Код: {{code}}. Действует {{ttl}} мин. {{site}}"
	}
	site := s.store.GetSetting(model.SettingSiteName)
	text := replaceAll(tpl, map[string]string{
		"{{code}}": code,
		"{{ttl}}":  strconv.Itoa(ttlMinutes),
		"{{site}}": site,
	})
	gateways, _ := s.store.ListGateways(true)
	status := "queued"
	errText := ""
	if len(gateways) == 0 {
		status = "failed"
		errText = "no sms gateway configured"
	}
	id, err := s.store.CreateSMSMessage(model.SMSMessage{
		PhoneHMAC: phoneHMAC,
		PhoneEnc:  phoneEnc,
		Template:  "otp",
		Text:      text,
		Status:    status,
		Error:     errText,
	})
	if err != nil {
		return "", err
	}
	if len(gateways) == 0 {
		return id, ErrNoGateway
	}
	if s.dev {
		s.log.Info("sms queued (dev)", "message_id", id, "phone", maskE164(phoneE164), "code", code)
	}
	return id, nil
}

// EnqueueText creates a queued free-form SMS.
func (s *Service) EnqueueText(phoneHMAC, phoneEnc, template, text string) (string, error) {
	return s.store.CreateSMSMessage(model.SMSMessage{
		PhoneHMAC: phoneHMAC,
		PhoneEnc:  phoneEnc,
		Template:  template,
		Text:      text,
		Status:    "queued",
	})
}

// Test sends a test SMS through a specific gateway.
func (s *Service) Test(ctx context.Context, gatewayID, phone string) (Result, error) {
	gw, err := s.store.GetGateway(gatewayID)
	if err != nil {
		return Result{}, err
	}
	msg := Message{PhoneE164: phone, Text: "HotSpot: тестовое сообщение", Template: "test"}
	res, err := s.sendVia(ctx, gw, msg)
	if err != nil {
		_ = s.store.SetGatewayTest(gw.ID, err.Error())
		return res, err
	}
	_ = s.store.SetGatewayTest(gw.ID, "")
	return res, nil
}

// Run processes the outbox until the context is cancelled.
func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.processOnce(ctx)
		}
	}
}

func (s *Service) processOnce(ctx context.Context) {
	rows, err := s.store.DueOutbox(store.Now(), 20)
	if err != nil {
		s.log.Error("sms outbox query", "err", err)
		return
	}
	for _, row := range rows {
		s.deliver(ctx, row)
	}
}

func (s *Service) deliver(ctx context.Context, row store.OutboxRow) {
	msg, err := s.store.GetSMSMessage(row.MessageID)
	if err != nil {
		_ = s.store.FinishOutbox(row.ID)
		return
	}
	gateways, err := s.store.ListGateways(true)
	if err != nil || len(gateways) == 0 {
		_ = s.store.RetryOutbox(row.ID, row.Attempts+1, store.Now()+60, "no sms gateway configured", 3)
		_ = s.store.SetSMSStatus(msg.ID, "failed", "", "no sms gateway configured")
		return
	}
	phone, err := security.Decrypt(s.key, msg.PhoneEnc)
	if err != nil {
		_ = s.store.SetSMSStatus(msg.ID, "failed", "", "cannot decrypt phone")
		_ = s.store.FinishOutbox(row.ID)
		return
	}
	var lastErr error
	for _, gw := range gateways {
		res, err := s.sendVia(ctx, gw, Message{PhoneE164: phone, Text: msg.Text, Template: msg.Template})
		if err != nil {
			lastErr = err
			_ = s.store.SetGatewayTest(gw.ID, err.Error())
			continue
		}
		status := res.Status
		if status == "" {
			status = "sent"
		}
		_ = s.store.SetSMSStatus(msg.ID, status, res.ProviderMessageID, "")
		_ = s.store.FinishOutbox(row.ID)
		return
	}
	if lastErr == nil {
		lastErr = errors.New("all gateways rejected the message")
	}
	backoff := int64(30 * (row.Attempts + 1))
	_ = s.store.RetryOutbox(row.ID, row.Attempts+1, store.Now()+backoff, lastErr.Error(), 3)
	if row.Attempts+1 >= 3 {
		_ = s.store.SetSMSStatus(msg.ID, "failed", "", lastErr.Error())
	}
	s.log.Warn("sms delivery failed", "message_id", msg.ID, "attempts", row.Attempts+1, "err", lastErr)
}

func (s *Service) sendVia(ctx context.Context, gw model.SMSGateway, msg Message) (Result, error) {
	switch gw.APIType {
	case "mock":
		return Result{ProviderMessageID: "mock_" + security.RandomHex(8), Status: "sent"}, nil
	case "smsru":
		return s.sendSMSRU(ctx, gw, msg)
	case "generic", "":
		return s.sendGeneric(ctx, gw, msg)
	default:
		return s.sendGeneric(ctx, gw, msg)
	}
}

type genericConfig struct {
	APIKey        string            `json:"api_key"`
	AuthType      string            `json:"auth_type"`
	Username      string            `json:"username"`
	Password      string            `json:"password"`
	Headers       map[string]string `json:"headers"`
	Body          string            `json:"body"`
	MessageIDPath string            `json:"message_id_path"`
	StatusPath    string            `json:"status_path"`
	SuccessPath   string            `json:"success_path"`
	CostMinor     int64             `json:"cost_minor"`
}

func (s *Service) gatewayConfig(gw model.SMSGateway) (genericConfig, error) {
	var cfg genericConfig
	if gw.ConfigEnc == "" {
		return cfg, nil
	}
	raw, err := security.Decrypt(s.key, gw.ConfigEnc)
	if err != nil {
		return cfg, fmt.Errorf("cannot decrypt gateway config: %w", err)
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, fmt.Errorf("invalid gateway config: %w", err)
	}
	return cfg, nil
}

func (s *Service) sendGeneric(ctx context.Context, gw model.SMSGateway, msg Message) (Result, error) {
	cfg, err := s.gatewayConfig(gw)
	if err != nil {
		return Result{}, err
	}
	body := cfg.Body
	if body == "" {
		body = gw.BodyTemplate
	}
	if body == "" {
		body = `{"to":"{{phone_e164}}","message":"{{text}}","from":"{{sender}}"}`
	}
	body = replaceAll(body, map[string]string{
		"{{phone_e164}}":     msg.PhoneE164,
		"{{phone_national}}": strings.TrimPrefix(msg.PhoneE164, "+"),
		"{{text}}":           msg.Text,
		"{{sender}}":         gw.Sender,
		"{{template}}":       msg.Template,
	})
	target := gw.BaseURL
	if target == "" {
		return Result{}, errors.New("gateway base_url is empty")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		return Result{}, err
	}
	contentType := "application/json"
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		contentType = "application/x-www-form-urlencoded"
	}
	req.Header.Set("Content-Type", contentType)
	for k, v := range cfg.Headers {
		req.Header.Set(k, replaceAll(v, map[string]string{
			"{{api_key}}": cfg.APIKey,
			"{{sender}}":  gw.Sender,
		}))
	}
	switch strings.ToLower(cfg.AuthType) {
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	case "basic":
		req.SetBasicAuth(cfg.Username, cfg.Password)
	case "query":
		q := req.URL.Query()
		q.Set("api_key", cfg.APIKey)
		req.URL.RawQuery = q.Encode()
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Result{}, fmt.Errorf("gateway http %d: %s", resp.StatusCode, sanitize(string(data)))
	}
	var parsed any
	_ = json.Unmarshal(data, &parsed)
	result := Result{Status: "sent", CostMinor: gw.CostMinor}
	if cfg.MessageIDPath != "" {
		result.ProviderMessageID = jsonString(parsed, cfg.MessageIDPath)
	}
	if cfg.StatusPath != "" {
		if st := jsonString(parsed, cfg.StatusPath); st != "" {
			result.Status = st
		}
	}
	return result, nil
}

func (s *Service) sendSMSRU(ctx context.Context, gw model.SMSGateway, msg Message) (Result, error) {
	cfg, err := s.gatewayConfig(gw)
	if err != nil {
		return Result{}, err
	}
	base := gw.BaseURL
	if base == "" {
		base = "https://sms.ru/sms/send"
	}
	form := url.Values{}
	form.Set("api_id", cfg.APIKey)
	form.Set("to", strings.TrimPrefix(msg.PhoneE164, "+"))
	form.Set("msg", msg.Text)
	form.Set("json", "1")
	if gw.Sender != "" {
		form.Set("sender", gw.Sender)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base, strings.NewReader(form.Encode()))
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.client.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Result{}, fmt.Errorf("sms.ru http %d", resp.StatusCode)
	}
	var parsed struct {
		Status     string `json:"status"`
		StatusText string `json:"status_text"`
		SMS        map[string]struct {
			Status     string `json:"status"`
			SMSID      string `json:"sms_id"`
			StatusText string `json:"status_text"`
		} `json:"sms"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return Result{}, fmt.Errorf("sms.ru response: %w", err)
	}
	if parsed.Status != "OK" {
		return Result{}, fmt.Errorf("sms.ru: %s %s", parsed.Status, parsed.StatusText)
	}
	result := Result{Status: "sent", CostMinor: gw.CostMinor}
	for _, item := range parsed.SMS {
		if item.SMSID != "" {
			result.ProviderMessageID = item.SMSID
		}
		if item.Status == "ERROR" {
			return Result{}, fmt.Errorf("sms.ru: %s", item.StatusText)
		}
	}
	return result, nil
}

// HandleWebhook updates delivery status from a provider callback.
func (s *Service) HandleWebhook(code string, body []byte, signature string) error {
	gw, err := s.store.GetGatewayByCode(code)
	if err != nil {
		return err
	}
	if gw.WebhookSecretEnc != "" {
		secret, err := security.Decrypt(s.key, gw.WebhookSecretEnc)
		if err != nil {
			return errors.New("webhook secret is unavailable")
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		expected := hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(expected), []byte(strings.TrimSpace(signature))) {
			return errors.New("invalid webhook signature")
		}
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return err
	}
	providerID := firstString(payload, "message_id", "sms_id", "id", "MessageId")
	status := firstString(payload, "status", "state", "delivery_status")
	if providerID == "" || status == "" {
		return errors.New("webhook is missing message_id or status")
	}
	status = normalizeStatus(status)
	_, err = s.store.SetSMSStatusByProvider(providerID, status, "")
	return err
}

func normalizeStatus(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "delivered", "delivery", "ok", "success":
		return "delivered"
	case "sent", "accepted", "queued":
		return "sent"
	case "failed", "error", "rejected", "undelivered":
		return "failed"
	case "expired":
		return "expired"
	default:
		return strings.ToLower(strings.TrimSpace(v))
	}
}

func replaceAll(s string, vars map[string]string) string {
	for k, v := range vars {
		s = strings.ReplaceAll(s, k, v)
	}
	return s
}

func maskE164(v string) string {
	if len(v) < 6 {
		return "***"
	}
	return v[:2] + "***" + v[len(v)-4:]
}

func startOfDay(loc *time.Location) int64 {
	if loc == nil {
		loc = time.UTC
	}
	now := time.Now().In(loc)
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc).Unix()
}

func sanitize(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 300 {
		v = v[:300]
	}
	return v
}

// jsonString extracts a dotted path from a decoded JSON document.
func jsonString(root any, path string) string {
	cur := root
	for _, part := range strings.Split(path, ".") {
		part = strings.TrimPrefix(part, "$")
		if part == "" {
			continue
		}
		switch node := cur.(type) {
		case map[string]any:
			cur = node[part]
		case []any:
			idx, err := strconv.Atoi(part)
			if err != nil || idx < 0 || idx >= len(node) {
				return ""
			}
			cur = node[idx]
		default:
			return ""
		}
	}
	switch v := cur.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	default:
		return ""
	}
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch x := v.(type) {
			case string:
				return x
			case float64:
				return strconv.FormatFloat(x, 'f', -1, 64)
			}
		}
	}
	return ""
}

var _ = bytes.NewBuffer

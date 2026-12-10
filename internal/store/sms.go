package store

import (
	"database/sql"

	"hotspot/internal/model"
	"hotspot/internal/security"
)

const gatewayColumns = `id, code, name, api_type, base_url, config_enc, body_template, headers_json,
	sender, priority, enabled, budget_minor, cost_minor, webhook_secret_enc, status_mapping_json,
	test_number, last_test_at, last_error, created_at`

func scanGateway(row scanner) (model.SMSGateway, error) {
	var g model.SMSGateway
	var enabled int
	err := row.Scan(&g.ID, &g.Code, &g.Name, &g.APIType, &g.BaseURL, &g.ConfigEnc,
		&g.BodyTemplate, &g.HeadersJSON, &g.Sender, &g.Priority, &enabled, &g.BudgetMinor,
		&g.CostMinor, &g.WebhookSecretEnc, &g.StatusMappingJSON, &g.TestNumber,
		&g.LastTestAt, &g.LastError, &g.CreatedAt)
	g.Enabled = intBool(enabled)
	return g, err
}

// CreateGateway inserts an SMS gateway.
func (s *Store) CreateGateway(g model.SMSGateway) (string, error) {
	if g.ID == "" {
		g.ID = security.RandomHex(12)
	}
	if g.CreatedAt == 0 {
		g.CreatedAt = Now()
	}
	if g.Priority == 0 {
		g.Priority = 100
	}
	_, err := s.db.Exec(`INSERT INTO sms_gateways(`+gatewayColumns+`)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		g.ID, g.Code, g.Name, g.APIType, g.BaseURL, g.ConfigEnc, g.BodyTemplate,
		g.HeadersJSON, g.Sender, g.Priority, boolInt(g.Enabled), g.BudgetMinor, g.CostMinor,
		g.WebhookSecretEnc, g.StatusMappingJSON, g.TestNumber, g.LastTestAt, g.LastError, g.CreatedAt)
	return g.ID, err
}

// UpdateGateway updates mutable gateway fields.
func (s *Store) UpdateGateway(g model.SMSGateway) error {
	_, err := s.db.Exec(`UPDATE sms_gateways SET name=?, api_type=?, base_url=?, config_enc=?,
		body_template=?, headers_json=?, sender=?, priority=?, enabled=?, budget_minor=?,
		cost_minor=?, webhook_secret_enc=?, status_mapping_json=?, test_number=? WHERE id=?`,
		g.Name, g.APIType, g.BaseURL, g.ConfigEnc, g.BodyTemplate, g.HeadersJSON, g.Sender,
		g.Priority, boolInt(g.Enabled), g.BudgetMinor, g.CostMinor, g.WebhookSecretEnc,
		g.StatusMappingJSON, g.TestNumber, g.ID)
	return err
}

// GetGateway returns a gateway by id.
func (s *Store) GetGateway(id string) (model.SMSGateway, error) {
	return scanGateway(s.db.QueryRow(`SELECT `+gatewayColumns+` FROM sms_gateways WHERE id = ?`, id))
}

// GetGatewayByCode returns a gateway by code.
func (s *Store) GetGatewayByCode(code string) (model.SMSGateway, error) {
	return scanGateway(s.db.QueryRow(`SELECT `+gatewayColumns+` FROM sms_gateways WHERE code = ?`, code))
}

// ListGateways returns gateways by priority.
func (s *Store) ListGateways(enabledOnly bool) ([]model.SMSGateway, error) {
	q := `SELECT ` + gatewayColumns + ` FROM sms_gateways`
	if enabledOnly {
		q += ` WHERE enabled = 1`
	}
	q += ` ORDER BY priority, name`
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.SMSGateway
	for rows.Next() {
		g, err := scanGateway(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// DeleteGateway removes a gateway.
func (s *Store) DeleteGateway(id string) error {
	_, err := s.db.Exec(`DELETE FROM sms_gateways WHERE id = ?`, id)
	return err
}

// SetGatewayTest records the result of a test send.
func (s *Store) SetGatewayTest(id, lastError string) error {
	_, err := s.db.Exec(`UPDATE sms_gateways SET last_test_at = ?, last_error = ? WHERE id = ?`, Now(), lastError, id)
	return err
}

// CreateSMSMessage inserts a message and enqueues it.
func (s *Store) CreateSMSMessage(m model.SMSMessage) (string, error) {
	if m.ID == "" {
		m.ID = newID("sm")
	}
	now := Now()
	m.CreatedAt = now
	m.UpdatedAt = now
	if m.Status == "" {
		m.Status = "queued"
	}
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO sms_messages(id, gateway_id, phone_hmac, phone_enc, template, text,
		status, provider_message_id, cost_minor, error, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		m.ID, m.GatewayID, m.PhoneHMAC, m.PhoneEnc, m.Template, m.Text, m.Status,
		m.ProviderMessageID, m.CostMinor, m.Error, m.CreatedAt, m.UpdatedAt); err != nil {
		return "", err
	}
	if _, err := tx.Exec(`INSERT INTO sms_outbox(id, message_id, attempts, next_at, state, last_error, created_at)
		VALUES(?,?,0,?,?,?,?)`, newID("ob"), m.ID, now, "queued", "", now); err != nil {
		return "", err
	}
	return m.ID, tx.Commit()
}

// GetSMSMessage returns a message.
func (s *Store) GetSMSMessage(id string) (model.SMSMessage, error) {
	var m model.SMSMessage
	err := s.db.QueryRow(`SELECT id, gateway_id, phone_hmac, phone_enc, template, text, status,
		provider_message_id, cost_minor, error, created_at, updated_at FROM sms_messages WHERE id = ?`, id).
		Scan(&m.ID, &m.GatewayID, &m.PhoneHMAC, &m.PhoneEnc, &m.Template, &m.Text, &m.Status,
			&m.ProviderMessageID, &m.CostMinor, &m.Error, &m.CreatedAt, &m.UpdatedAt)
	return m, err
}

// SetSMSStatus updates delivery status by message id.
func (s *Store) SetSMSStatus(id, status, providerID, errText string) error {
	_, err := s.db.Exec(`UPDATE sms_messages SET status = ?, provider_message_id = CASE WHEN ? <> '' THEN ? ELSE provider_message_id END,
		error = ?, updated_at = ? WHERE id = ?`, status, providerID, providerID, errText, Now(), id)
	return err
}

// SetSMSStatusByProvider updates delivery status via a provider id.
func (s *Store) SetSMSStatusByProvider(providerID, status, errText string) (bool, error) {
	res, err := s.db.Exec(`UPDATE sms_messages SET status = ?, error = ?, updated_at = ?
		WHERE provider_message_id = ?`, status, errText, Now(), providerID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// OutboxRow is a due outbox item.
type OutboxRow struct {
	ID        string
	MessageID string
	Attempts  int
}

// DueOutbox returns queued messages ready for delivery.
func (s *Store) DueOutbox(now int64, limit int) ([]OutboxRow, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT id, message_id, attempts FROM sms_outbox
		WHERE state = 'queued' AND next_at <= ? ORDER BY next_at LIMIT ?`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboxRow
	for rows.Next() {
		var r OutboxRow
		if err := rows.Scan(&r.ID, &r.MessageID, &r.Attempts); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FinishOutbox removes a successfully delivered outbox item.
func (s *Store) FinishOutbox(id string) error {
	_, err := s.db.Exec(`DELETE FROM sms_outbox WHERE id = ?`, id)
	return err
}

// RetryOutbox schedules a retry or marks it dead after maxAttempts.
func (s *Store) RetryOutbox(id string, attempts int, nextAt int64, errText string, maxAttempts int) error {
	if attempts >= maxAttempts {
		_, err := s.db.Exec(`UPDATE sms_outbox SET attempts = ?, state = 'dead', last_error = ? WHERE id = ?`,
			attempts, errText, id)
		return err
	}
	_, err := s.db.Exec(`UPDATE sms_outbox SET attempts = ?, next_at = ?, last_error = ? WHERE id = ?`,
		attempts, nextAt, errText, id)
	return err
}

// DailySMSCost returns today's spend for a gateway.
func (s *Store) DailySMSCost(gatewayID string, since int64) int64 {
	var cost int64
	_ = s.db.QueryRow(`SELECT COALESCE(SUM(cost_minor),0) FROM sms_messages
		WHERE gateway_id = ? AND created_at >= ?`, gatewayID, since).Scan(&cost)
	return cost
}

// CountSMSToPhone counts today's real SMS messages for a phone hash. Failed
// attempts without a configured gateway are not counted against the daily
// limit, otherwise a missing gateway would lock the guest out.
func (s *Store) CountSMSToPhone(phoneHMAC string, since int64) int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM sms_messages
		WHERE phone_hmac = ? AND created_at >= ? AND status IN ('queued','sent','delivered')`,
		phoneHMAC, since).Scan(&n)
	return n
}

// CountManualRequestsSince counts manual approval requests for a phone.
func (s *Store) CountManualRequestsSince(phoneHMAC string, since int64) int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM auth_requests
		WHERE phone_hmac = ? AND method = ? AND created_at >= ?`,
		phoneHMAC, model.MethodManual, since).Scan(&n)
	return n
}

// SMSLogRow is an admin-facing SMS record with outbox retry details.
type SMSLogRow struct {
	model.SMSMessage
	Attempts  int
	LastError string
}

// ListSMSLog returns recent SMS messages with outbox attempts.
func (s *Store) ListSMSLog(limit int) ([]SMSLogRow, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT m.id, m.gateway_id, m.phone_hmac, m.phone_enc, m.template,
		m.text, m.status, m.provider_message_id, m.cost_minor, m.error, m.created_at, m.updated_at,
		COALESCE(o.attempts, 0), COALESCE(o.last_error, '')
		FROM sms_messages m LEFT JOIN sms_outbox o ON o.message_id = m.id
		ORDER BY m.created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SMSLogRow
	for rows.Next() {
		var r SMSLogRow
		if err := rows.Scan(&r.ID, &r.GatewayID, &r.PhoneHMAC, &r.PhoneEnc, &r.Template,
			&r.Text, &r.Status, &r.ProviderMessageID, &r.CostMinor, &r.Error,
			&r.CreatedAt, &r.UpdatedAt, &r.Attempts, &r.LastError); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListSMSMessages returns recent messages.
func (s *Store) ListSMSMessages(limit int) ([]model.SMSMessage, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id, gateway_id, phone_hmac, phone_enc, template, text, status,
		provider_message_id, cost_minor, error, created_at, updated_at FROM sms_messages
		ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.SMSMessage
	for rows.Next() {
		var m model.SMSMessage
		if err := rows.Scan(&m.ID, &m.GatewayID, &m.PhoneHMAC, &m.PhoneEnc, &m.Template,
			&m.Text, &m.Status, &m.ProviderMessageID, &m.CostMinor, &m.Error,
			&m.CreatedAt, &m.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

var _ = sql.ErrNoRows

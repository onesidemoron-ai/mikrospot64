package store

import (
	"strings"

	"hotspot/internal/model"
	"hotspot/internal/security"
)

const radiusSecretPrefix = "enc:v1:"

// GetRadiusSecret returns the RADIUS shared secret. New values are stored
// encrypted with the master key; legacy plaintext values are still accepted.
func (s *Store) GetRadiusSecret() string {
	raw := strings.TrimSpace(s.GetSetting(model.SettingRadiusSecret))
	if raw == "" {
		return ""
	}
	if !strings.HasPrefix(raw, radiusSecretPrefix) {
		return raw
	}
	plain, err := security.Decrypt(s.key, strings.TrimPrefix(raw, radiusSecretPrefix))
	if err != nil {
		return ""
	}
	return plain
}

// SetRadiusSecret stores the RADIUS shared secret encrypted with the master
// key. An empty value clears the setting.
func (s *Store) SetRadiusSecret(secret string) error {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return s.SetSetting(model.SettingRadiusSecret, "")
	}
	enc, err := security.Encrypt(s.key, secret)
	if err != nil {
		return err
	}
	return s.SetSetting(model.SettingRadiusSecret, radiusSecretPrefix+enc)
}

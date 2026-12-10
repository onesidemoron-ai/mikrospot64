package store

import (
	"net"
	"strings"

	"hotspot/internal/model"
	"hotspot/internal/security"
)

const nasColumns = `id, name, nas_cidr, client_cidr, gateway_ip, login_url, secret_enc, enabled, created_at`

func scanNAS(row scanner) (model.NAS, error) {
	var n model.NAS
	var enabled int
	err := row.Scan(&n.ID, &n.Name, &n.NASCIDR, &n.ClientCIDR, &n.GatewayIP,
		&n.LoginURL, &n.SecretEnc, &enabled, &n.CreatedAt)
	n.Enabled = intBool(enabled)
	return n, err
}

// ListNAS returns configured NAS routers. With onlyEnabled it skips disabled
// entries, which is what the RADIUS listener uses for its allowlist.
func (s *Store) ListNAS(onlyEnabled bool) ([]model.NAS, error) {
	q := `SELECT ` + nasColumns + ` FROM nas`
	if onlyEnabled {
		q += ` WHERE enabled = 1`
	}
	q += ` ORDER BY name COLLATE NOCASE, created_at`
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.NAS{}
	for rows.Next() {
		n, err := scanNAS(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// GetNAS returns one NAS by id.
func (s *Store) GetNAS(id string) (model.NAS, error) {
	return scanNAS(s.db.QueryRow(`SELECT `+nasColumns+` FROM nas WHERE id = ?`, id))
}

// CreateNAS inserts a NAS. The RADIUS secret is encrypted with the store key.
func (s *Store) CreateNAS(n model.NAS, secret string) error {
	if strings.TrimSpace(n.ID) == "" {
		n.ID = newID("nas")
	}
	if n.CreatedAt == 0 {
		n.CreatedAt = Now()
	}
	enc := ""
	if strings.TrimSpace(secret) != "" {
		var err error
		enc, err = security.Encrypt(s.key, secret)
		if err != nil {
			return err
		}
	}
	_, err := s.db.Exec(`INSERT INTO nas(`+nasColumns+`) VALUES(?,?,?,?,?,?,?,?,?)`,
		n.ID, n.Name, n.NASCIDR, n.ClientCIDR, n.GatewayIP, n.LoginURL, enc, boolInt(n.Enabled), n.CreatedAt)
	return err
}

// UpdateNAS updates a NAS. An empty secret keeps the stored one; clearSecret
// removes it and falls back to the global RADIUS secret.
func (s *Store) UpdateNAS(n model.NAS, secret string, clearSecret bool) error {
	enc := n.SecretEnc
	switch {
	case clearSecret:
		enc = ""
	case strings.TrimSpace(secret) != "":
		var err error
		enc, err = security.Encrypt(s.key, secret)
		if err != nil {
			return err
		}
	}
	_, err := s.db.Exec(`UPDATE nas SET name = ?, nas_cidr = ?, client_cidr = ?, gateway_ip = ?,
		login_url = ?, secret_enc = ?, enabled = ? WHERE id = ?`,
		n.Name, n.NASCIDR, n.ClientCIDR, n.GatewayIP, n.LoginURL, enc, boolInt(n.Enabled), n.ID)
	return err
}

// DeleteNAS removes a NAS entry.
func (s *Store) DeleteNAS(id string) error {
	_, err := s.db.Exec(`DELETE FROM nas WHERE id = ?`, id)
	return err
}

// NASSecret decrypts the per-NAS RADIUS secret. An empty result means the
// caller should use the global RadiusSecret.
func (s *Store) NASSecret(n model.NAS) (string, error) {
	if strings.TrimSpace(n.SecretEnc) == "" {
		return "", nil
	}
	return security.Decrypt(s.key, n.SecretEnc)
}

// FindNASBySourceIP returns the enabled NAS whose nas_cidr contains ip.
func (s *Store) FindNASBySourceIP(ip string) (model.NAS, bool) {
	list, err := s.ListNAS(true)
	if err != nil {
		return model.NAS{}, false
	}
	var best model.NAS
	bestBits := -1
	for _, n := range list {
		if bits, ok := cidrMatch(n.NASCIDR, ip); ok && bits > bestBits {
			best, bestBits = n, bits
		}
	}
	return best, bestBits >= 0
}

// FindNASByClientIP returns the enabled NAS whose client_cidr contains ip.
func (s *Store) FindNASByClientIP(ip string) (model.NAS, bool) {
	list, err := s.ListNAS(true)
	if err != nil {
		return model.NAS{}, false
	}
	var best model.NAS
	bestBits := -1
	for _, n := range list {
		if bits, ok := cidrMatch(n.ClientCIDR, ip); ok && bits > bestBits {
			best, bestBits = n, bits
		}
	}
	return best, bestBits >= 0
}

// NASNameByIP returns the display name of the NAS whose nas_cidr contains ip.
// Disabled entries are included because historical sessions must still show
// the branch name.
func (s *Store) NASNameByIP(ip string) string {
	list, err := s.ListNAS(false)
	if err != nil {
		return ""
	}
	bestName := ""
	bestBits := -1
	for _, n := range list {
		if bits, ok := cidrMatch(n.NASCIDR, ip); ok && bits > bestBits {
			bestName, bestBits = n.Name, bits
		}
	}
	return bestName
}

// cidrMatch reports whether ip is inside cidr. A bare IP is treated as /32 or
// /128. The returned prefix length is used to prefer the most specific match.
func cidrMatch(cidr, ip string) (int, bool) {
	cidr = strings.TrimSpace(cidr)
	if cidr == "" {
		return 0, false
	}
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return 0, false
	}
	if !strings.Contains(cidr, "/") {
		one := net.ParseIP(cidr)
		if one == nil {
			return 0, false
		}
		if one.Equal(parsed) {
			if one.To4() != nil {
				return 32, true
			}
			return 128, true
		}
		return 0, false
	}
	_, network, err := net.ParseCIDR(cidr)
	if err != nil || !network.Contains(parsed) {
		return 0, false
	}
	ones, _ := network.Mask.Size()
	return ones, true
}

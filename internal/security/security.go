// Package security implements password hashing, PII encryption and signed
// tokens. It deliberately uses only the standard library plus
// x/crypto/argon2.
package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/argon2"
)

var (
	ErrInvalidHash = errors.New("invalid hash")
	ErrDecrypt     = errors.New("cannot decrypt value")
	ErrToken       = errors.New("invalid token")
)

const (
	argonMemory  = 32 * 1024 // 32 MiB
	argonTime    = 2
	argonThreads = 1
	argonKeyLen  = 32
	saltLen      = 16
)

// RandomHex returns n random bytes encoded as hex.
func RandomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// RandomCode returns a numeric code with the given number of digits.
func RandomCode(digits int) string {
	if digits <= 0 {
		digits = 6
	}
	var b strings.Builder
	for i := 0; i < digits; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			panic("crypto/rand failed: " + err.Error())
		}
		b.WriteByte(byte('0' + n.Int64()))
	}
	return b.String()
}

// RandomString returns n random characters from alphabet.
func RandomString(n int, alphabet string) string {
	if n <= 0 || alphabet == "" {
		return ""
	}
	out := make([]byte, n)
	limit := big.NewInt(int64(len(alphabet)))
	for i := range out {
		idx, err := rand.Int(rand.Reader, limit)
		if err != nil {
			panic("crypto/rand failed: " + err.Error())
		}
		out[i] = alphabet[idx.Int64()]
	}
	return string(out)
}

// RandomPassword returns a password that avoids visually ambiguous characters.
func RandomPassword(n int) string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	if n <= 0 {
		n = 12
	}
	b := make([]byte, n)
	for i := range b {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			panic("crypto/rand failed: " + err.Error())
		}
		b[i] = alphabet[idx.Int64()]
	}
	return string(b)
}

// argonSem bounds concurrent Argon2 computations so unauthenticated
// password-verification floods cannot allocate unbounded memory.
var argonSem = make(chan struct{}, 4)

func argonKey(secret string, salt []byte, iterations, memory uint32, threads uint8, keyLen uint32) []byte {
	argonSem <- struct{}{}
	defer func() { <-argonSem }()
	return argon2.IDKey([]byte(secret), salt, iterations, memory, threads, keyLen)
}

// HashSecret hashes a password/OTP with Argon2id and a random salt.
func HashSecret(secret string) string {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	hash := argonKey(secret, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash))
}

// VerifySecret checks a secret against an encoded Argon2id hash.
func VerifySecret(encoded, secret string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	var memory uint32
	var iterations uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &threads); err != nil {
		return false
	}
	if memory > 256*1024 || iterations > 16 || threads == 0 || threads > 32 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	got := argonKey(secret, salt, iterations, memory, threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// HMAC returns a hex HMAC-SHA256 used to look up PII without storing it.
func HMAC(key []byte, value string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

// Encrypt seals plaintext with AES-256-GCM and returns base64(nonce|ciphertext).
func Encrypt(key []byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(out), nil
}

// Decrypt opens a value produced by Encrypt.
func Decrypt(key []byte, encoded string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", ErrDecrypt
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", ErrDecrypt
	}
	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", ErrDecrypt
	}
	return string(plain), nil
}

// Sign creates a URL-safe signed token: base64url(payload).base64url(hmac).
func Sign(key []byte, payload []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Verify checks a signed token and returns its payload.
func Verify(key []byte, token string) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, ErrToken
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrToken
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return nil, ErrToken
	}
	return payload, nil
}

// MD5Hex is used by SIP digest authentication (mandated by RFC 3261).
func MD5Hex(value string) string {
	sum := md5.Sum([]byte(value))
	return hex.EncodeToString(sum[:])
}

// NormalizeMAC canonicalizes a MAC address to AA:BB:CC:DD:EE:FF.
func NormalizeMAC(v string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(v)) {
		if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'F') {
			b.WriteRune(r)
		}
	}
	raw := b.String()
	if len(raw) != 12 {
		return strings.ToUpper(strings.TrimSpace(v))
	}
	return raw[0:2] + ":" + raw[2:4] + ":" + raw[4:6] + ":" + raw[6:8] + ":" + raw[8:10] + ":" + raw[10:12]
}

// MACInfo validates a MAC address and reports whether it is a randomized
// (locally administered) address. A valid unicast address has the multicast bit
// clear; randomized addresses have the locally-administered bit set.
func MACInfo(v string) (valid, random bool) {
	raw := strings.ToUpper(strings.TrimSpace(v))
	var digits strings.Builder
	for _, r := range raw {
		if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'F') {
			digits.WriteRune(r)
		}
	}
	hexMAC := digits.String()
	if len(hexMAC) != 12 {
		return false, false
	}
	b, err := hex.DecodeString(hexMAC[:2])
	if err != nil || len(b) != 1 {
		return false, false
	}
	first := b[0]
	if first == 0x00 || first == 0xff || first&0x01 != 0 {
		return false, false
	}
	return true, first&0x02 != 0
}

// IsRandomMAC reports whether a MAC is valid and locally administered.
func IsRandomMAC(v string) bool {
	valid, random := MACInfo(v)
	return valid && random
}

// SIPDigest computes an RFC 2617 digest response.
func SIPDigest(username, realm, password, method, uri, nonce, qop, cnonce, nc string) string {
	ha1 := MD5Hex(username + ":" + realm + ":" + password)
	ha2 := MD5Hex(method + ":" + uri)
	if qop == "" {
		return MD5Hex(ha1 + ":" + nonce + ":" + ha2)
	}
	return MD5Hex(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2)
}

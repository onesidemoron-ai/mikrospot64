package security

import (
	"strings"
	"testing"
	"time"
)

func testKey() []byte { return []byte("0123456789abcdef0123456789abcdef") }

func TestHashAndVerifySecret(t *testing.T) {
	hash := HashSecret("correct horse battery staple")
	if !VerifySecret(hash, "correct horse battery staple") {
		t.Fatal("valid secret rejected")
	}
	if VerifySecret(hash, "wrong") {
		t.Fatal("invalid secret accepted")
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	enc, err := Encrypt(testKey(), "+79001234567")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(enc, "79001234567") {
		t.Fatal("ciphertext contains plaintext")
	}
	got, err := Decrypt(testKey(), enc)
	if err != nil || got != "+79001234567" {
		t.Fatalf("decrypt = %q, %v", got, err)
	}
	if _, err := Decrypt([]byte("fedcba9876543210fedcba9876543210"), enc); err == nil {
		t.Fatal("decrypt with wrong key succeeded")
	}
}

func TestSignAndVerify(t *testing.T) {
	token := Sign(testKey(), []byte("grant|123"))
	raw, err := Verify(testKey(), token)
	if err != nil || string(raw) != "grant|123" {
		t.Fatalf("verify = %q, %v", raw, err)
	}
	if _, err := Verify(testKey(), token+"x"); err == nil {
		t.Fatal("tampered token accepted")
	}
}

func TestNormalizeMAC(t *testing.T) {
	cases := map[string]string{
		"AA:BB:CC:DD:EE:FF": "AA:BB:CC:DD:EE:FF",
		"aa-bb-cc-dd-ee-ff": "AA:BB:CC:DD:EE:FF",
		"aabb.ccdd.eeff":    "AA:BB:CC:DD:EE:FF",
	}
	for in, want := range cases {
		if got := NormalizeMAC(in); got != want {
			t.Fatalf("NormalizeMAC(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMACInfo(t *testing.T) {
	valid, random := MACInfo("F4:F2:FA:8B:A9:0C")
	if !valid || random {
		t.Fatalf("real MAC: valid=%v random=%v", valid, random)
	}
	valid, random = MACInfo("1E:F4:F2:FA:8B:A9")
	if !valid || !random {
		t.Fatalf("random MAC: valid=%v random=%v", valid, random)
	}
	if valid, _ := MACInfo("zz:zz"); valid {
		t.Fatal("invalid MAC accepted")
	}
	if valid, _ := MACInfo("01:00:5e:00:00:01"); valid {
		t.Fatal("multicast MAC accepted")
	}
}

func TestTOTP(t *testing.T) {
	secret := NewTOTPSecret()
	now := time.Unix(1_700_000_000, 0)
	code, err := TOTPCode(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyTOTP(secret, code, now) {
		t.Fatal("TOTP rejected")
	}
	if VerifyTOTP(secret, "000000", now.Add(3*time.Minute)) {
		t.Fatal("TOTP accepted far outside the window")
	}
	if !strings.Contains(TOTPURI("HotSpot", "admin", secret), "otpauth://totp/") {
		t.Fatal("bad TOTP URI")
	}
}

func TestRandomHelpers(t *testing.T) {
	if len(RandomHex(8)) != 16 {
		t.Fatal("RandomHex length")
	}
	if code := RandomCode(6); len(code) != 6 {
		t.Fatalf("RandomCode = %q", code)
	}
	if pw := RandomPassword(16); len(pw) != 16 {
		t.Fatalf("RandomPassword = %q", pw)
	}
}

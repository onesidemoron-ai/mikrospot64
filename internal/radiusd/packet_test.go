package radiusd

import (
	"crypto/md5"
	"encoding/binary"
	"testing"
)

func TestPacketEncodeParseRoundTrip(t *testing.T) {
	p := &Packet{Code: CodeAccessRequest, ID: 7}
	p.Authenticator = [16]byte{1, 2, 3}
	p.AddString(AttrUserName, "guest-1")
	p.AddUint32(AttrNASPort, 42)
	p.AddIP(AttrNASIPAddress, "192.0.2.10")
	p.AddString(AttrCallingStationID, "aa:bb:cc:dd:ee:ff")

	raw := p.Encode()
	if len(raw) < 20 || int(binary.BigEndian.Uint16(raw[2:4])) != len(raw) {
		t.Fatalf("bad packet length: %d (header %d)", len(raw), binary.BigEndian.Uint16(raw[2:4]))
	}
	got, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Code != CodeAccessRequest || got.ID != 7 {
		t.Fatalf("header: %+v", got)
	}
	if got.GetString(AttrUserName) != "guest-1" {
		t.Fatalf("username = %q", got.GetString(AttrUserName))
	}
	if got.GetUint32(AttrNASPort) != 42 {
		t.Fatalf("nas port = %d", got.GetUint32(AttrNASPort))
	}
	if got.GetString(AttrCallingStationID) != "aa:bb:cc:dd:ee:ff" {
		t.Fatal("calling station id lost")
	}
	if v, ok := got.Get(AttrNASIPAddress); !ok || len(v) != 4 || v[0] != 192 || v[1] != 0 || v[2] != 2 || v[3] != 10 {
		t.Fatalf("nas ip = %v", v)
	}
}

func TestPacketRejectsTruncated(t *testing.T) {
	for _, raw := range [][]byte{
		nil,
		{1, 2, 3},
		{1, 1, 0, 60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // declared length > data
	} {
		if _, err := Parse(raw); err == nil {
			t.Fatalf("Parse(%v) succeeded", raw)
		}
	}
}

func TestDecryptUserPassword(t *testing.T) {
	secret := "testing123"
	var reqAuth [16]byte
	for i := range reqAuth {
		reqAuth[i] = byte(i + 1)
	}
	password := "s3cret-pass"
	padded := make([]byte, 16)
	copy(padded, password)
	block := md5.Sum(append(append([]byte{}, secret...), reqAuth[:]...))
	for i := 0; i < 16; i++ {
		padded[i] ^= block[i]
	}
	got, err := DecryptUserPassword(padded, secret, reqAuth)
	if err != nil || got != password {
		t.Fatalf("decrypt = %q, %v", got, err)
	}
	if _, err := DecryptUserPassword([]byte{1, 2, 3}, secret, reqAuth); err == nil {
		t.Fatal("short ciphertext accepted")
	}
}

func TestResponseAuthenticatorDependsOnSecret(t *testing.T) {
	var req [16]byte
	attrs := []byte{1, 5, 'a', 'b', 'c'}
	a := ResponseAuthenticator(CodeAccessAccept, 9, 25, req, attrs, "one")
	b := ResponseAuthenticator(CodeAccessAccept, 9, 25, req, attrs, "two")
	if a == b {
		t.Fatal("response authenticator ignores secret")
	}
}

func TestVerifyRequestAuthenticator(t *testing.T) {
	secret := "shared-secret"
	p := &Packet{Code: CodeAccountingRequest, ID: 11}
	p.AddString(AttrUserName, "guest-1")
	p.AddUint32(AttrAcctStatusType, AcctInterim)
	p.AddUint32(AttrAcctInputOctets, 1024)
	raw := p.Encode()
	zero := [16]byte{}
	auth := ResponseAuthenticator(p.Code, p.ID, len(raw), zero, raw[20:], secret)
	copy(raw[4:20], auth[:])
	if !VerifyRequestAuthenticator(raw, secret) {
		t.Fatal("valid accounting authenticator rejected")
	}
	if VerifyRequestAuthenticator(raw, "wrong-secret") {
		t.Fatal("accounting authenticator accepted with wrong secret")
	}
	tampered := append([]byte{}, raw...)
	tampered[len(tampered)-1] ^= 0xff
	if VerifyRequestAuthenticator(tampered, secret) {
		t.Fatal("tampered accounting packet accepted")
	}
}

func TestMalformedMessageAuthenticatorRejected(t *testing.T) {
	if VerifyMessageAuthenticator(nil, "secret") {
		t.Fatal("empty packet accepted")
	}
	// Attribute 80 with a non-18-byte value must be rejected, not treated as
	// an absent legacy attribute (which would bypass accounting auth).
	p := &Packet{Code: CodeAccountingRequest, ID: 5}
	p.AddString(AttrUserName, "guest")
	p.Attrs = append(p.Attrs, Attr{Type: AttrMessageAuthenticator, Value: []byte{1, 2}})
	raw := p.Encode()
	if VerifyMessageAuthenticator(raw, "secret") {
		t.Fatal("malformed Message-Authenticator accepted")
	}
	// Trailing bytes after the declared RADIUS length must not be treated as
	// attributes by findAttr (otherwise a fake type-80 attribute could skip
	// Request Authenticator verification).
	clean := &Packet{Code: CodeAccountingRequest, ID: 7}
	clean.AddString(AttrUserName, "guest")
	cleanRaw := clean.Encode()
	withTrailing := append(append([]byte{}, cleanRaw...), AttrMessageAuthenticator, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	if got := findAttr(withTrailing, AttrMessageAuthenticator); got >= 0 {
		t.Fatalf("findAttr found trailing attribute at %d", got)
	}
	// Absence remains valid for legacy packets.
	legacy := &Packet{Code: CodeAccessRequest, ID: 6}
	legacy.AddString(AttrUserName, "guest")
	if !VerifyMessageAuthenticator(legacy.Encode(), "secret") {
		t.Fatal("legacy packet without Message-Authenticator rejected")
	}
}

func TestNormalizeNASIP(t *testing.T) {
	if got := normalizeNASIP("195.2.84.185"); got != "195.2.84.185" {
		t.Fatalf("text NAS IP = %q", got)
	}
	raw := string([]byte{172, 30, 0, 1})
	if got := normalizeNASIP(raw); got != "172.30.0.1" {
		t.Fatalf("binary NAS IP = %q", got)
	}
}

func TestSignCoARequest(t *testing.T) {
	p := &Packet{Code: CodeDisconnectRequest, ID: 42}
	p.AddString(AttrUserName, "g_test")
	p.AddString(AttrAcctSessionID, "session-1")
	raw := SignCoARequest(p, "shared-secret")
	if !VerifyCoARequest(raw, "shared-secret") {
		t.Fatal("valid CoA request rejected")
	}
	if VerifyCoARequest(raw, "wrong-secret") {
		t.Fatal("CoA request accepted with wrong secret")
	}
	tampered := append([]byte{}, raw...)
	tampered[len(tampered)-1] ^= 0xff
	if VerifyCoARequest(tampered, "shared-secret") {
		t.Fatal("tampered CoA request accepted")
	}
}

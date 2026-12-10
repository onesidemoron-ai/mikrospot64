package sipa

import (
	"net"
	"strings"
	"testing"
)

const testInvite = "INVITE sip:+74950000000@example.ru SIP/2.0\r\n" +
	"Via: SIP/2.0/UDP 203.0.113.5:5060;branch=z9hG4bK1\r\n" +
	"From: \"Caller\" <sip:+79001234567@203.0.113.5>;tag=abc\r\n" +
	"To: <sip:+74950000000@example.ru>\r\n" +
	"Call-ID: test-call@example\r\n" +
	"CSeq: 1 INVITE\r\n" +
	"Contact: <sip:+79001234567@203.0.113.5:5060>\r\n" +
	"P-Asserted-Identity: <sip:+79001234567@example.ru>\r\n" +
	"Content-Length: 0\r\n\r\n"

func TestParseInvite(t *testing.T) {
	msg, err := ParseMessage([]byte(testInvite))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(msg.StartLine, "INVITE ") || msg.Method != "INVITE" {
		t.Fatalf("start line = %q", msg.StartLine)
	}
	if got := msg.FromNumber(); got != "+79001234567" {
		t.Fatalf("FromNumber = %q", got)
	}
	if got := msg.ToNumber(); got != "+74950000000" {
		t.Fatalf("ToNumber = %q", got)
	}
	if msg.CallID() != "test-call@example" {
		t.Fatalf("Call-ID = %q", msg.CallID())
	}
	if msg.CSeq() != "1 INVITE" {
		t.Fatalf("CSeq = %q", msg.CSeq())
	}
	host, _, _ := net.SplitHostPort("203.0.113.5:5060")
	if host != "203.0.113.5" {
		t.Fatal("sanity")
	}
}

func TestURIUserAndAnonymous(t *testing.T) {
	cases := map[string]string{
		"<sip:+79001234567@example.ru>;tag=x": "+79001234567",
		"\"Name\" <tel:+74950000000>":         "+74950000000",
		"sip:user@host":                       "user",
		"<sip:anonymous@anonymous.invalid>":   "anonymous",
	}
	for in, want := range cases {
		if got := URIUser(in); got != want {
			t.Fatalf("URIUser(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBuildResponse(t *testing.T) {
	msg, err := ParseMessage([]byte(testInvite))
	if err != nil {
		t.Fatal(err)
	}
	raw := BuildResponse(msg, 486, "Busy Here", "server-tag", nil, "", "")
	resp, err := ParseMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(resp.StartLine, "SIP/2.0 486 ") {
		t.Fatalf("response start line = %q", resp.StartLine)
	}
	if !strings.Contains(resp.Header("To"), "server-tag") {
		t.Fatalf("To header = %q", resp.Header("To"))
	}
	if resp.CallID() != msg.CallID() {
		t.Fatal("Call-ID not copied")
	}
}

func TestDigestAuthorization(t *testing.T) {
	challenge := ParseAuthChallenge(`Digest realm="example.ru", nonce="abcdef", qop="auth"`)
	if challenge["realm"] != "example.ru" || challenge["nonce"] != "abcdef" {
		t.Fatalf("challenge = %v", challenge)
	}
	header := DigestAuthorization("user", "pass", "REGISTER", "sip:example.ru", challenge)
	if !strings.Contains(header, `username="user"`) || !strings.Contains(header, "response=") {
		t.Fatalf("authorization = %q", header)
	}
}

func TestParseMessageRejectsEmpty(t *testing.T) {
	if _, err := ParseMessage(nil); err == nil {
		t.Fatal("empty message accepted")
	}
}

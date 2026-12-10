package sipa

import "testing"

func TestParseViaNAT(t *testing.T) {
	cases := []struct {
		via  string
		ip   string
		port int
	}{
		{
			via:  "SIP/2.0/UDP 172.16.40.3:5060;branch=z9hG4bK123;received=93.157.169.199;rport=54321",
			ip:   "93.157.169.199",
			port: 54321,
		},
		{
			via: "SIP/2.0/UDP 172.16.40.3:5060;branch=z9hG4bK123",
		},
		{
			via:  "SIP/2.0/UDP host:5060;rport=1234;received=1.2.3.4",
			ip:   "1.2.3.4",
			port: 1234,
		},
	}
	for _, tc := range cases {
		ip, port := parseViaNAT(tc.via)
		if ip != tc.ip || port != tc.port {
			t.Fatalf("parseViaNAT(%q) = %q, %d; want %q, %d", tc.via, ip, port, tc.ip, tc.port)
		}
	}
}

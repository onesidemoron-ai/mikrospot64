package web

import (
	"net/url"
	"strings"
	"testing"
)

func TestFormatSI(t *testing.T) {
	cases := map[int64]string{
		0:             "0",
		999:           "999",
		1000:          "1.00 K",
		1234:          "1.23 K",
		1234567:       "1.23 M",
		466860808264:  "466.9 G",
		2500000000000: "2.50 T",
	}
	for in, want := range cases {
		if got := formatSI(in); got != want {
			t.Fatalf("formatSI(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestTerminateCauseText(t *testing.T) {
	cases := map[string]string{
		"":                 "",
		"admin-disconnect": "администратором",
		"admin-reset":      "администратором (сброс авторизации)",
		"admin-block":      "администратором (блокировка)",
		"admin-revoke":     "администратором (отзыв доступа)",
		"admin-delete":     "администратором (удаление пользователя)",
		"idle-timeout":     "по таймауту (простой)",
		"plan-timeout":     "по таймауту (тариф)",
		"session-timeout":  "по таймауту (общий)",
		"quota":            "по лимиту трафика",
		"user-logout":      "пользователем",
		"replaced":         "новой сессией",
		"stale":            "по таймауту (нет данных)",
		"4":                "по таймауту (простой)",
		"5":                "по таймауту (общий)",
		"6":                "администратором NAS",
		"unknown":          "код unknown",
	}
	for in, want := range cases {
		if got := terminateCauseText(in); got != want {
			t.Fatalf("terminateCauseText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFilterURL(t *testing.T) {
	base := url.Values{"from": {"2026-11-17T09:00"}, "page": {"2"}, "src": {"old"}}
	got := filterURL(base, "dst", "1.2.3.4")
	if strings.Contains(got, "page=") || !strings.Contains(got, "src=old") || !strings.Contains(got, "dst=1.2.3.4") {
		t.Fatalf("filterURL = %q", got)
	}
}

func TestProtoName(t *testing.T) {
	cases := map[int]string{
		0:   "HOPOPT (IPv6)",
		1:   "ICMP",
		6:   "TCP",
		17:  "UDP",
		21:  "внутренний",
		58:  "ICMPv6",
		240: "резерв (240)",
		99:  "протокол 99",
	}
	for in, want := range cases {
		if got := protoName(in); got != want {
			t.Fatalf("protoName(%d) = %q, want %q", in, got, want)
		}
	}
}

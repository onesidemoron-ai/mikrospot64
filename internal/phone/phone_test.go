package phone

import (
	"errors"
	"testing"
)

func TestNormalizeRussianFormats(t *testing.T) {
	allowed := []string{"RU"}
	cases := map[string]string{
		"8 900 123-45-67":    "+79001234567",
		"79001234567":        "+79001234567",
		"+7 (900) 123-45-67": "+79001234567",
		"9001234567":         "+79001234567",
		" +7-900-123-45-67 ": "+79001234567",
	}
	for in, want := range cases {
		got, err := Normalize(in, "RU", allowed)
		if err != nil {
			t.Fatalf("Normalize(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeRejectsInvalid(t *testing.T) {
	for _, in := range []string{"", "123", "abc", "+7"} {
		if _, err := Normalize(in, "RU", []string{"RU"}); err == nil {
			t.Fatalf("Normalize(%q) unexpectedly succeeded", in)
		}
	}
}

func TestNormalizeCountryFilter(t *testing.T) {
	if _, err := Normalize("+375291234567", "RU", []string{"RU"}); !errors.Is(err, ErrCountry) {
		t.Fatalf("expected ErrCountry, got %v", err)
	}
	got, err := Normalize("+375291234567", "RU", []string{"BY"})
	if err != nil || got != "+375291234567" {
		t.Fatalf("BY number: %q, %v", got, err)
	}
}

func TestFormatAndMask(t *testing.T) {
	if got := FormatRU("+79001234567"); got != "+7 (900) 123-45-67" {
		t.Fatalf("FormatRU = %q", got)
	}
	if got := Mask("+79001234567"); got != "+7***4567" {
		t.Fatalf("Mask = %q", got)
	}
	if got := Digits("+7 (900) 123-45-67"); got != "79001234567" {
		t.Fatalf("Digits = %q", got)
	}
}

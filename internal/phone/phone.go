// Package phone normalizes and validates phone numbers without a country
// hard-coded in the adapters. Russian numbers are the default in the
// standalone edition, but the normalization is generic.
package phone

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	ErrEmpty   = errors.New("phone is empty")
	ErrInvalid = errors.New("phone is invalid")
	ErrCountry = errors.New("phone country is not allowed")
	ErrTooLong = errors.New("phone is too long")
	nonDigits  = regexp.MustCompile(`[^0-9]`)
)

// Calling codes for the common default countries. The map is intentionally
// small: adapters never depend on a country, this is only a convenience for
// parsing national formats.
var callingCodes = map[string]string{
	"RU": "7", "KZ": "7", "BY": "375", "UA": "380", "UZ": "998",
	"KG": "996", "AM": "374", "GE": "995", "AZ": "994", "MD": "373",
	"US": "1", "CA": "1", "GB": "44", "DE": "49", "FR": "33",
	"IT": "39", "ES": "34", "TR": "90", "AE": "971", "IL": "972",
	"IN": "91", "CN": "86", "JP": "81", "KR": "82", "BR": "55",
}

// Normalize converts a user supplied number to E.164.
//
// Supported Russian inputs: 8XXXXXXXXXX, 7XXXXXXXXXX, +7XXXXXXXXXX and a bare
// 10-digit national number. The function also accepts international numbers in
// E.164 form. A leading "+" is optional for international input only when the
// number starts with a known country code.
func Normalize(raw, defaultCountry string, allowed []string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ErrEmpty
	}
	// Drop formatting characters but keep a leading plus for semantics.
	hadPlus := strings.HasPrefix(raw, "+")
	digits := nonDigits.ReplaceAllString(raw, "")
	if digits == "" {
		return "", ErrInvalid
	}

	country := strings.ToUpper(strings.TrimSpace(defaultCountry))
	if country == "" {
		country = "RU"
	}
	cc, ok := callingCodes[country]
	if !ok {
		cc = "7"
	}

	var e164 string
	switch {
	case hadPlus:
		if len(digits) < 8 || len(digits) > 15 {
			return "", ErrInvalid
		}
		e164 = "+" + digits
	case country == "RU" || country == "KZ":
		switch {
		case len(digits) == 10:
			e164 = "+7" + digits
		case len(digits) == 11 && (strings.HasPrefix(digits, "8") || strings.HasPrefix(digits, "7")):
			e164 = "+7" + digits[1:]
		default:
			return "", ErrInvalid
		}
	case len(digits) == 10:
		// National number in countries with a one-digit calling code.
		if len(cc) == 1 {
			e164 = "+" + cc + digits
		} else {
			e164 = "+" + cc + digits
		}
	default:
		if len(digits) < 8 || len(digits) > 15 {
			return "", ErrInvalid
		}
		if strings.HasPrefix(digits, cc) {
			e164 = "+" + digits
		} else {
			e164 = "+" + cc + digits
		}
	}

	if len(e164) > 16 { // '+' plus at most 15 digits
		return "", ErrTooLong
	}
	if err := validateCountries(e164, allowed); err != nil {
		return "", err
	}
	return e164, nil
}

func validateCountries(e164 string, allowed []string) error {
	if len(allowed) == 0 {
		return nil
	}
	digits := strings.TrimPrefix(e164, "+")
	for _, item := range allowed {
		code := strings.ToUpper(strings.TrimSpace(item))
		if code == "" {
			continue
		}
		if cc, ok := callingCodes[code]; ok && strings.HasPrefix(digits, cc) {
			return nil
		}
		if strings.HasPrefix(digits, strings.TrimPrefix(code, "+")) {
			return nil
		}
	}
	return ErrCountry
}

// Digits returns the number without "+" and separators.
func Digits(e164 string) string {
	return nonDigits.ReplaceAllString(e164, "")
}

// FormatRU renders a Russian number for display.
func FormatRU(e164 string) string {
	d := Digits(e164)
	if len(d) == 11 && strings.HasPrefix(d, "7") {
		return fmt.Sprintf("+7 (%s) %s-%s-%s", d[1:4], d[4:7], d[7:9], d[9:11])
	}
	return e164
}

// Mask hides most of a number for logs and UI.
func Mask(e164 string) string {
	d := Digits(e164)
	if len(d) < 6 {
		return "***"
	}
	return "+" + d[:1] + "***" + d[len(d)-4:]
}

// CountryCode returns the calling code for a country.
func CountryCode(country string) (string, bool) {
	cc, ok := callingCodes[strings.ToUpper(strings.TrimSpace(country))]
	return cc, ok
}

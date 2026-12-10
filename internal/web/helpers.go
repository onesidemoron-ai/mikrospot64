package web

import (
	"net/url"
	"strconv"
)

// urlQuery escapes a value for use in a redirect query string.
func urlQuery(v string) string { return url.QueryEscape(v) }

// strconvItoa is a tiny wrapper used by the setup wizard.
func strconvItoa(v int64) string { return strconv.FormatInt(v, 10) }

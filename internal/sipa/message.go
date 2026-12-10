// Package sipa implements the incoming-call authorization listener and a
// minimal SIP registrar client. Only incoming calls are accepted; outbound
// calls are disabled by design.
package sipa

import (
	"errors"
	"fmt"
	"strings"
)

// Message is a parsed SIP request or response.
type Message struct {
	StartLine string
	Method    string
	URI       string
	Version   string
	Headers   map[string][]string
	Body      []byte
}

// ParseMessage parses a SIP message.
func ParseMessage(raw []byte) (*Message, error) {
	text := string(raw)
	idx := strings.Index(text, "\r\n\r\n")
	if idx < 0 {
		idx = strings.Index(text, "\n\n")
	}
	head := text
	body := ""
	if idx >= 0 {
		head = text[:idx]
		body = text[idx:]
		body = strings.TrimPrefix(body, "\r\n\r\n")
		body = strings.TrimPrefix(body, "\n\n")
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return nil, errors.New("sip: empty message")
	}
	m := &Message{StartLine: strings.TrimSpace(lines[0]), Headers: map[string][]string{}}
	parts := strings.Fields(m.StartLine)
	if len(parts) >= 3 && strings.HasPrefix(parts[2], "SIP/") {
		m.Method, m.URI, m.Version = parts[0], parts[1], parts[2]
	}
	var last string
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if last != "" {
				vals := m.Headers[last]
				if len(vals) > 0 {
					vals[len(vals)-1] += " " + strings.TrimSpace(line)
					m.Headers[last] = vals
				}
			}
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		m.Headers[key] = append(m.Headers[key], strings.TrimSpace(v))
		last = key
	}
	m.Body = []byte(body)
	return m, nil
}

// Header returns the first value of a header.
func (m *Message) Header(name string) string {
	vals := m.Headers[strings.ToLower(name)]
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

// HeaderValues returns all values of a header.
func (m *Message) HeaderValues(name string) []string {
	return m.Headers[strings.ToLower(name)]
}

// CallID returns the Call-ID header.
func (m *Message) CallID() string { return m.Header("Call-ID") }

// CSeq returns the CSeq header.
func (m *Message) CSeq() string { return m.Header("CSeq") }

// FromNumber extracts the caller number from trusted headers.
func (m *Message) FromNumber() string {
	for _, h := range []string{"P-Asserted-Identity", "Remote-Party-ID", "From"} {
		if v := m.Header(h); v != "" {
			if number := URIUser(v); number != "" && !isAnonymous(number) {
				return number
			}
		}
	}
	return ""
}

// ToNumber extracts the called number.
func (m *Message) ToNumber() string {
	return URIUser(m.Header("To"))
}

// URIUser extracts the user part of a SIP/TEL URI or name-addr header.
func URIUser(header string) string {
	s := strings.TrimSpace(header)
	if i := strings.Index(s, "<"); i >= 0 {
		if j := strings.Index(s[i:], ">"); j >= 0 {
			s = s[i+1 : i+j]
		}
	} else if i := strings.Index(s, ";"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "sip:")
	s = strings.TrimPrefix(s, "sips:")
	s = strings.TrimPrefix(s, "tel:")
	if i := strings.Index(s, "@"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, ";"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

func isAnonymous(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "anonymous", "unknown", "restricted", "private":
		return true
	}
	return false
}

// HeaderTag returns a header parameter, e.g. tag from From.
func HeaderTag(header, param string) string {
	for _, part := range strings.Split(header, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), param) {
			return strings.Trim(strings.TrimSpace(kv[1]), `"`)
		}
	}
	return ""
}

// BuildResponse builds a SIP response to a request.
func BuildResponse(req *Message, code int, reason, toTag string, extra []string, body string, contentType string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "SIP/2.0 %d %s\r\n", code, reason)
	for _, via := range req.HeaderValues("Via") {
		fmt.Fprintf(&b, "Via: %s\r\n", via)
	}
	for _, h := range []string{"From", "To", "Call-ID", "CSeq"} {
		v := req.Header(h)
		if v == "" {
			continue
		}
		if h == "To" && toTag != "" && HeaderTag(v, "tag") == "" {
			v += ";tag=" + toTag
		}
		fmt.Fprintf(&b, "%s: %s\r\n", h, v)
	}
	for _, h := range extra {
		fmt.Fprintf(&b, "%s\r\n", h)
	}
	b.WriteString("Server: hotspot-auth\r\n")
	if body != "" {
		if contentType == "" {
			contentType = "application/sdp"
		}
		fmt.Fprintf(&b, "Content-Type: %s\r\n", contentType)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n", len(body))
	b.WriteString(body)
	return []byte(b.String())
}

// BuildRequest builds a simple in-dialog SIP request (used for BYE).
func BuildRequest(method, uri, from, to, callID, cseq, via, contact string, body string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s SIP/2.0\r\n", method, uri)
	fmt.Fprintf(&b, "Via: %s\r\n", via)
	fmt.Fprintf(&b, "Max-Forwards: 70\r\n")
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", to)
	fmt.Fprintf(&b, "Call-ID: %s\r\n", callID)
	fmt.Fprintf(&b, "CSeq: %s %s\r\n", cseq, method)
	if contact != "" {
		fmt.Fprintf(&b, "Contact: %s\r\n", contact)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n", len(body))
	b.WriteString(body)
	return []byte(b.String())
}

// ParseAuthChallenge parses a WWW-Authenticate/Proxy-Authenticate header.
func ParseAuthChallenge(header string) map[string]string {
	out := map[string]string{}
	header = strings.TrimSpace(header)
	if i := strings.Index(header, " "); i > 0 && strings.EqualFold(header[:i], "Digest") {
		header = header[i+1:]
	}
	var current strings.Builder
	inQuote := false
	flush := func() {
		part := strings.TrimSpace(current.String())
		current.Reset()
		if part == "" {
			return
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return
		}
		out[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	for _, r := range header {
		switch r {
		case '"':
			inQuote = !inQuote
			current.WriteRune(r)
		case ',':
			if inQuote {
				current.WriteRune(r)
			} else {
				flush()
			}
		default:
			current.WriteRune(r)
		}
	}
	flush()
	return out
}

// DigestAuthorization builds a Digest Authorization header value.
func DigestAuthorization(username, password, method, uri string, challenge map[string]string) string {
	realm := challenge["realm"]
	nonce := challenge["nonce"]
	qop := challenge["qop"]
	if i := strings.Index(qop, ","); i >= 0 {
		qop = strings.TrimSpace(qop[:i])
	}
	algorithm := challenge["algorithm"]
	if algorithm == "" {
		algorithm = "MD5"
	}
	cnonce := randomString(8)
	nc := "00000001"
	response := digestResponse(username, realm, password, method, uri, nonce, qop, cnonce, nc)
	parts := []string{
		fmt.Sprintf(`username="%s"`, username),
		fmt.Sprintf(`realm="%s"`, realm),
		fmt.Sprintf(`nonce="%s"`, nonce),
		fmt.Sprintf(`uri="%s"`, uri),
		fmt.Sprintf(`response="%s"`, response),
		fmt.Sprintf(`algorithm=%s`, algorithm),
	}
	if qop != "" {
		parts = append(parts, "qop="+qop, "nc="+nc, fmt.Sprintf(`cnonce="%s"`, cnonce))
	}
	return "Digest " + strings.Join(parts, ", ")
}

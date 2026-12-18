// Package radiusd implements a small RADIUS authentication/accounting server
// and a CoA/Disconnect client sufficient for MikroTik HotSpot.
package radiusd

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net"
)

// RADIUS packet codes.
const (
	CodeAccessRequest      = 1
	CodeAccessAccept       = 2
	CodeAccessReject       = 3
	CodeAccountingRequest  = 4
	CodeAccountingResponse = 5
	CodeDisconnectRequest  = 40
	CodeDisconnectACK      = 41
	CodeCoARequest         = 43
	CodeCoAACK             = 44
	CodeCoANAK             = 45
)

// Attribute types.
const (
	AttrUserName             = 1
	AttrUserPassword         = 2
	AttrNASIPAddress         = 4
	AttrNASPort              = 5
	AttrFramedIPAddress      = 8
	AttrReplyMessage         = 18
	AttrClass                = 25
	AttrSessionTimeout       = 27
	AttrIdleTimeout          = 28
	AttrCallingStationID     = 31
	AttrAcctStatusType       = 40
	AttrAcctInputOctets      = 42
	AttrAcctOutputOctets     = 43
	AttrAcctSessionID        = 44
	AttrAcctSessionTime      = 46
	AttrAcctTerminateCause   = 49
	AttrMessageAuthenticator = 80
	AttrAcctInterimInterval  = 85
	AttrErrorCause           = 101
	AttrVendorSpecific       = 26
)

// Accounting status values.
const (
	AcctStart   = 1
	AcctStop    = 2
	AcctInterim = 3
	AcctOn      = 7
	AcctOff     = 8
)

const (
	vendorWISPr     = 14122
	vendorMikrotik  = 14988
	wisprMaxDown    = 7
	wisprMaxUp      = 8
	mikrotikRateLim = 8
)

// Attr is a RADIUS TLV.
type Attr struct {
	Type  uint8
	Value []byte
}

// Packet is a parsed RADIUS message.
type Packet struct {
	Code          uint8
	ID            uint8
	Authenticator [16]byte
	Attrs         []Attr
}

// Parse decodes a RADIUS packet.
func Parse(data []byte) (*Packet, error) {
	if len(data) < 20 {
		return nil, errors.New("radius: packet too short")
	}
	length := int(binary.BigEndian.Uint16(data[2:4]))
	if length < 20 || length > len(data) {
		return nil, errors.New("radius: invalid length")
	}
	p := &Packet{Code: data[0], ID: data[1]}
	copy(p.Authenticator[:], data[4:20])
	pos := 20
	for pos < length {
		if pos+2 > length {
			return nil, errors.New("radius: truncated attribute")
		}
		t := data[pos]
		l := int(data[pos+1])
		if l < 2 || pos+l > length {
			return nil, errors.New("radius: invalid attribute length")
		}
		value := make([]byte, l-2)
		copy(value, data[pos+2:pos+l])
		p.Attrs = append(p.Attrs, Attr{Type: t, Value: value})
		pos += l
	}
	return p, nil
}

// Encode serializes a packet.
func (p *Packet) Encode() []byte {
	length := 20
	for _, a := range p.Attrs {
		length += 2 + len(a.Value)
	}
	out := make([]byte, length)
	out[0] = p.Code
	out[1] = p.ID
	binary.BigEndian.PutUint16(out[2:4], uint16(length))
	copy(out[4:20], p.Authenticator[:])
	pos := 20
	for _, a := range p.Attrs {
		out[pos] = a.Type
		out[pos+1] = byte(2 + len(a.Value))
		copy(out[pos+2:], a.Value)
		pos += 2 + len(a.Value)
	}
	return out
}

// Get returns the first attribute of a type.
func (p *Packet) Get(t uint8) ([]byte, bool) {
	for _, a := range p.Attrs {
		if a.Type == t {
			return a.Value, true
		}
	}
	return nil, false
}

// GetString returns the first string attribute.
func (p *Packet) GetString(t uint8) string {
	if v, ok := p.Get(t); ok {
		return string(v)
	}
	return ""
}

// GetUint32 returns the first uint32 attribute.
func (p *Packet) GetUint32(t uint8) uint32 {
	if v, ok := p.Get(t); ok && len(v) == 4 {
		return binary.BigEndian.Uint32(v)
	}
	return 0
}

// AddString appends a string attribute.
func (p *Packet) AddString(t uint8, value string) {
	p.Attrs = append(p.Attrs, Attr{Type: t, Value: []byte(value)})
}

// AddUint32 appends a uint32 attribute.
func (p *Packet) AddUint32(t uint8, value uint32) {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, value)
	p.Attrs = append(p.Attrs, Attr{Type: t, Value: b})
}

// AddIP appends an IPv4 attribute.
func (p *Packet) AddIP(t uint8, ip string) {
	parsed := net.ParseIP(ip).To4()
	if parsed == nil {
		return
	}
	p.Attrs = append(p.Attrs, Attr{Type: t, Value: parsed})
}

// AddVendor appends a vendor-specific attribute with one sub-attribute.
func (p *Packet) AddVendor(vendor uint32, subType uint8, value []byte) {
	b := make([]byte, 6+len(value))
	binary.BigEndian.PutUint32(b[0:4], vendor)
	b[4] = subType
	b[5] = byte(2 + len(value))
	copy(b[6:], value)
	p.Attrs = append(p.Attrs, Attr{Type: AttrVendorSpecific, Value: b})
}

// ResponseAuthenticator computes the response/request authenticator.
func ResponseAuthenticator(code, id uint8, length int, requestAuth [16]byte, attrs []byte, secret string) [16]byte {
	buf := make([]byte, 0, 4+16+len(attrs)+len(secret))
	buf = append(buf, code, id, byte(length>>8), byte(length))
	buf = append(buf, requestAuth[:]...)
	buf = append(buf, attrs...)
	buf = append(buf, []byte(secret)...)
	return md5.Sum(buf)
}

// DecryptUserPassword decrypts a PAP User-Password attribute.
func DecryptUserPassword(ciphertext []byte, secret string, requestAuth [16]byte) (string, error) {
	if len(ciphertext) == 0 || len(ciphertext)%16 != 0 {
		return "", errors.New("radius: invalid user-password length")
	}
	out := make([]byte, 0, len(ciphertext))
	prev := requestAuth[:]
	for i := 0; i < len(ciphertext); i += 16 {
		h := md5.New()
		h.Write([]byte(secret))
		h.Write(prev)
		b := h.Sum(nil)
		for j := 0; j < 16; j++ {
			out = append(out, ciphertext[i+j]^b[j])
		}
		prev = ciphertext[i : i+16]
	}
	for len(out) > 0 && out[len(out)-1] == 0 {
		out = out[:len(out)-1]
	}
	return string(out), nil
}

// VerifyRequestAuthenticator checks the Request Authenticator of an
// Accounting-Request (RFC 2866). A Message-Authenticator attribute is treated
// as zero while hashing, matching the sender's computation.
func VerifyRequestAuthenticator(raw []byte, secret string) bool {
	if len(raw) < 20 {
		return false
	}
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	if length < 20 || length > len(raw) {
		return false
	}
	attrs := make([]byte, length-20)
	copy(attrs, raw[20:length])
	pos := 0
	for pos+2 <= len(attrs) {
		t := attrs[pos]
		l := int(attrs[pos+1])
		if l < 2 || pos+l > len(attrs) {
			return false
		}
		if t == AttrMessageAuthenticator && l == 18 {
			for i := pos + 2; i < pos+18; i++ {
				attrs[i] = 0
			}
		}
		pos += l
	}
	zero := [16]byte{}
	want := ResponseAuthenticator(raw[0], raw[1], length, zero, attrs, secret)
	return subtle.ConstantTimeCompare(want[:], raw[4:20]) == 1
}

// VerifyMessageAuthenticator checks attribute 80 if present.
func VerifyMessageAuthenticator(raw []byte, secret string) bool {
	// Absent Message-Authenticator is allowed for legacy NAS, but a malformed
	// attribute 80 must be rejected: otherwise it could be used to bypass the
	// Request Authenticator check in handleAccounting.
	if len(raw) < 20 {
		return false
	}
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	if length < 20 || length > len(raw) {
		return false
	}
	pos := 20
	for pos+2 <= length {
		t := raw[pos]
		l := int(raw[pos+1])
		if l < 2 || pos+l > length {
			return false
		}
		if t == AttrMessageAuthenticator {
			if l != 18 {
				return false
			}
			cp := make([]byte, length)
			copy(cp, raw[:length])
			for i := pos + 2; i < pos+18; i++ {
				cp[i] = 0
			}
			mac := hmac.New(md5.New, []byte(secret))
			mac.Write(cp)
			return hmac.Equal(mac.Sum(nil), raw[pos+2:pos+18])
		}
		pos += l
	}
	return true // absent is allowed for legacy NAS
}

// SignResponse fills the authenticator for a response packet.
func SignResponse(p *Packet, requestAuth [16]byte, secret string) {
	p.Authenticator = [16]byte{}
	raw := p.Encode()
	p.Authenticator = ResponseAuthenticator(p.Code, p.ID, len(raw), requestAuth, raw[20:], secret)
}

// SignCoARequest builds a signed CoA/Disconnect request.
func SignCoARequest(p *Packet, secret string) []byte {
	// RFC 5176: Request Authenticator is calculated like an Accounting-Request.
	// RouterOS accepts CoA/Disconnect without Message-Authenticator; keeping the
	// packet minimal avoids "unsupported extension" NAKs on some versions.
	p.Authenticator = [16]byte{}
	raw := p.Encode()
	length := len(raw)
	zero := [16]byte{}
	p.Authenticator = ResponseAuthenticator(p.Code, p.ID, length, zero, raw[20:], secret)
	copy(raw[4:20], p.Authenticator[:])
	return raw
}

// VerifyCoARequest validates a Disconnect/CoA Request signature. It accepts
// both variants: with or without a Message-Authenticator attribute.
func VerifyCoARequest(raw []byte, secret string) bool {
	if len(raw) < 20 {
		return false
	}
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	if length < 20 || length > len(raw) {
		return false
	}
	cp := make([]byte, length)
	copy(cp, raw[:length])
	zero := [16]byte{}
	wantAuth := ResponseAuthenticator(cp[0], cp[1], length, zero, cp[20:], secret)
	if !hmac.Equal(wantAuth[:], cp[4:20]) {
		return false
	}
	maPos := findAttr(cp, AttrMessageAuthenticator)
	if maPos < 0 {
		return true
	}
	if maPos+18 > len(cp) || cp[maPos+1] != 18 {
		return false
	}
	copy(cp[4:20], zero[:])
	for i := maPos + 2; i < maPos+18; i++ {
		cp[i] = 0
	}
	mac := hmac.New(md5.New, []byte(secret))
	mac.Write(cp)
	return hmac.Equal(mac.Sum(nil), raw[maPos+2:maPos+18])
}

func findAttr(raw []byte, t uint8) int {
	if len(raw) < 20 {
		return -1
	}
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	if length < 20 || length > len(raw) {
		return -1
	}
	pos := 20
	for pos+2 <= length {
		at := raw[pos]
		l := int(raw[pos+1])
		if l < 2 || pos+l > length {
			return -1
		}
		if at == t {
			return pos
		}
		pos += l
	}
	return -1
}

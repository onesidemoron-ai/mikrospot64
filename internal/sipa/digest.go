package sipa

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hotspot/internal/config"
	"hotspot/internal/model"
	"hotspot/internal/security"
	"hotspot/internal/store"
)

func digestResponse(username, realm, password, method, uri, nonce, qop, cnonce, nc string) string {
	return security.SIPDigest(username, realm, password, method, uri, nonce, qop, cnonce, nc)
}

func randomString(n int) string { return security.RandomHex(n) }

// RegStatus is the current registration state of a trunk.
type RegStatus struct {
	Registered  bool   `json:"registered"`
	LastError   string `json:"last_error"`
	LastAt      int64  `json:"last_at"`
	NextRefresh int64  `json:"next_refresh"`
	Code        int    `json:"code"`
}

// Registrar keeps one SIP trunk registered.
type Registrar struct {
	store   *store.Store
	cfg     *config.Config
	log     *slog.Logger
	trunk   model.SIPTrunk
	status  RegStatus
	mu      sync.RWMutex
	opMu    sync.Mutex
	cseq    uint64
	callID  string
	fromTag string
	branch  string
	// exchange uses the SIP listener socket so that REGISTER is sent from the
	// same port the NAS forwards (5060) and the response is received there.
	exchange func(context.Context, []byte, string) (*Message, error)
	// public address learned from the Via received/rport parameters.
	publicIP   string
	publicPort int
}

// NewRegistrar creates a registrar for a trunk.
func NewRegistrar(st *store.Store, cfg *config.Config, log *slog.Logger, trunk model.SIPTrunk, password string) *Registrar {
	host := trunk.Host
	r := &Registrar{
		store: st,
		cfg:   cfg,
		log:   log,
		trunk: trunk,
		status: RegStatus{
			LastError: "not registered yet",
		},
		callID:  "reg-" + trunk.ID + "-" + randomString(8) + "@" + host,
		fromTag: randomString(6),
	}
	r.cseq = uint64(time.Now().UnixNano() % 100000)
	return r
}

// Status returns the current registration status.
func (r *Registrar) Status() RegStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.status
}

// Run keeps the registration alive.
func (r *Registrar) Run(ctx context.Context) {
	if r.trunk.RegistrationMode == "ip" || r.trunk.Username == "" {
		r.setStatus(RegStatus{Registered: true, LastAt: store.Now(), LastError: ""})
		return
	}
	for {
		status, err := r.registerOnce(ctx, int(r.trunk.ExpirySec))
		if err != nil {
			r.setStatus(RegStatus{Registered: false, LastError: err.Error(), LastAt: store.Now()})
			r.log.Warn("sip register failed", "trunk", r.trunk.Name, "err", err)
			if !sleepCtx(ctx, 15*time.Second) {
				return
			}
			continue
		}
		refresh := time.Duration(r.trunk.ExpirySec) * time.Second * 8 / 10
		if refresh < 30*time.Second {
			refresh = 30 * time.Second
		}
		// UDP registrations are refreshed often enough to keep the NAT
		// mapping alive; no separate CRLF keepalive is sent.
		if strings.EqualFold(r.trunk.Transport, "udp") && refresh > 30*time.Second {
			refresh = 30 * time.Second
		}
		r.setStatus(RegStatus{
			Registered:  true,
			LastAt:      store.Now(),
			NextRefresh: store.Now() + int64(refresh.Seconds()),
			Code:        status,
		})
		r.log.Info("sip registered", "trunk", r.trunk.Name, "expires", r.trunk.ExpirySec)
		if !sleepCtx(ctx, refresh) {
			// Best effort deregistration.
			_, _ = r.registerOnce(context.Background(), 0)
			return
		}
	}
}

func (r *Registrar) setStatus(s RegStatus) {
	r.mu.Lock()
	r.status = s
	r.mu.Unlock()
}

func (r *Registrar) natAddress() (string, int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.publicIP, r.publicPort
}

func (r *Registrar) setNATAddress(ip string, port int) {
	if ip == "" || port <= 0 {
		return
	}
	r.mu.Lock()
	r.publicIP, r.publicPort = ip, port
	r.mu.Unlock()
}

func (r *Registrar) registerOnce(ctx context.Context, expires int) (int, error) {
	r.opMu.Lock()
	defer r.opMu.Unlock()
	host := r.trunk.OutboundProxy
	if host == "" {
		host = r.trunk.Host
	}
	target := host
	if !strings.Contains(target, ":") {
		target = net.JoinHostPort(target, strconv.Itoa(r.trunk.Port))
	}
	baseIP := r.trunk.ExternalIP
	if baseIP == "" {
		baseIP = detectLocalIP(target)
	}
	if baseIP == "" {
		return 0, fmt.Errorf("cannot detect local IP; set external_ip")
	}
	contactPort := 5060
	listen := r.cfg.SIPListen
	if strings.EqualFold(r.trunk.Transport, "tls") && r.cfg.SIPTLSListen != "" {
		listen = r.cfg.SIPTLSListen
	}
	if _, p, err := net.SplitHostPort(listen); err == nil {
		if v, err := strconv.Atoi(p); err == nil {
			contactPort = v
		}
	}
	uri := "sip:" + r.trunk.Host

	challenge := map[string]string(nil)
	authHeader := ""
	code := 0
	for attempt := 0; attempt < 2; attempt++ {
		viaIP, viaPort := baseIP, contactPort
		contactIP, contactPortUse := baseIP, contactPort
		if (attempt > 0 || expires == 0) && strings.EqualFold(r.trunk.Transport, "udp") {
			if pip, pport := r.natAddress(); pip != "" {
				viaIP, viaPort = pip, pport
				contactIP, contactPortUse = pip, pport
			}
		}
		contact := fmt.Sprintf("<sip:%s@%s:%d;transport=%s>", r.trunk.Username, contactIP, contactPortUse, strings.ToLower(r.trunk.Transport))
		from := fmt.Sprintf("<sip:%s@%s>;tag=%s", r.trunk.Username, r.trunk.Host, r.fromTag)
		to := fmt.Sprintf("<sip:%s@%s>", r.trunk.Username, r.trunk.Host)
		cseq := atomic.AddUint64(&r.cseq, 1)
		branch := "z9hG4bK" + randomString(8)
		r.log.Debug("sip register attempt", "trunk", r.trunk.Name, "target", target,
			"attempt", attempt+1, "expires", expires, "call_id", r.callID,
			"via", fmt.Sprintf("%s:%d", viaIP, viaPort))
		var b strings.Builder
		fmt.Fprintf(&b, "REGISTER %s SIP/2.0\r\n", uri)
		fmt.Fprintf(&b, "Via: SIP/2.0/%s %s:%d;branch=%s;rport\r\n", strings.ToUpper(r.trunk.Transport), viaIP, viaPort, branch)
		b.WriteString("Max-Forwards: 70\r\n")
		fmt.Fprintf(&b, "From: %s\r\n", from)
		fmt.Fprintf(&b, "To: %s\r\n", to)
		fmt.Fprintf(&b, "Call-ID: %s\r\n", r.callID)
		fmt.Fprintf(&b, "CSeq: %d REGISTER\r\n", cseq)
		fmt.Fprintf(&b, "Contact: %s\r\n", contact)
		fmt.Fprintf(&b, "Expires: %d\r\n", expires)
		b.WriteString("User-Agent: hotspot-auth\r\n")
		if authHeader != "" {
			b.WriteString(authHeader + "\r\n")
		}
		b.WriteString("Content-Length: 0\r\n\r\n")
		var resp *Message
		var err error
		if strings.EqualFold(r.trunk.Transport, "udp") && r.exchange != nil {
			resp, err = r.exchange(ctx, []byte(b.String()), target)
		} else {
			resp, err = r.sendReceive(ctx, []byte(b.String()), target)
		}
		if err != nil {
			return 0, err
		}
		if pip, pport := parseViaNAT(resp.Header("Via")); pip != "" {
			r.setNATAddress(pip, pport)
			r.log.Info("sip nat address learned", "trunk", r.trunk.Name,
				"public", fmt.Sprintf("%s:%d", pip, pport))
		}
		code = statusCode(resp)
		if code == 401 || code == 407 {
			hdr := "WWW-Authenticate"
			prefix := "Authorization"
			if code == 407 {
				hdr = "Proxy-Authenticate"
				prefix = "Proxy-Authorization"
			}
			challenge = ParseAuthChallenge(resp.Header(hdr))
			r.log.Debug("sip auth challenge", "trunk", r.trunk.Name, "code", code,
				"realm", challenge["realm"], "qop", challenge["qop"])
			if challenge["realm"] == "" || challenge["nonce"] == "" {
				return code, fmt.Errorf("sip %d without digest challenge", code)
			}
			authHeader = prefix + ": " + DigestAuthorization(r.trunk.Username, r.password(), "REGISTER", uri, challenge)
			continue
		}
		if code >= 200 && code < 300 {
			r.log.Debug("sip register ok", "trunk", r.trunk.Name, "code", code,
				"via", fmt.Sprintf("%s:%d", viaIP, viaPort), "contact", contactIP+":"+strconv.Itoa(contactPortUse))
			return code, nil
		}
		r.log.Warn("sip register rejected", "trunk", r.trunk.Name, "code", code,
			"request", string(b.String()), "response", string(resp.StartLine),
			"headers", resp.Headers)
		return code, fmt.Errorf("sip register: %d %s", code, firstLine(resp))
	}
	if challenge != nil {
		return code, fmt.Errorf("sip authentication failed")
	}
	return code, fmt.Errorf("sip register: unexpected response %d", code)
}

func (r *Registrar) password() string {
	plain, err := security.Decrypt(r.cfg.MasterKey, r.trunk.PasswordEnc)
	if err != nil {
		return ""
	}
	return plain
}

func (r *Registrar) sendReceive(ctx context.Context, raw []byte, target string) (*Message, error) {
	transport := strings.ToLower(r.trunk.Transport)
	deadline := time.Now().Add(6 * time.Second)
	if transport == "tcp" || transport == "tls" {
		d := net.Dialer{Timeout: 5 * time.Second}
		var conn net.Conn
		var err error
		if transport == "tls" {
			conn, err = tls.DialWithDialer(&d, "tcp", target, &tls.Config{ServerName: r.trunk.Host, MinVersion: tls.VersionTLS12})
		} else {
			conn, err = d.DialContext(ctx, "tcp", target)
		}
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(deadline)
		if _, err := conn.Write(raw); err != nil {
			return nil, err
		}
		return readSIPResponse(conn, deadline)
	}
	conn, err := net.DialTimeout("udp", target, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(raw); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		msg, err := ParseMessage(buf[:n])
		if err != nil {
			return nil, err
		}
		if statusCode(msg) >= 200 {
			return msg, nil
		}
	}
}

func readSIPResponse(conn net.Conn, deadline time.Time) (*Message, error) {
	var data []byte
	buf := make([]byte, 4096)
	for {
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if n > 0 {
			data = append(data, buf[:n]...)
		}
		if err != nil {
			if err == io.EOF && len(data) > 0 {
				return ParseMessage(data)
			}
			if len(data) == 0 {
				return nil, err
			}
		}
		if idx := strings.Index(string(data), "\r\n\r\n"); idx >= 0 {
			msg, err := ParseMessage(data)
			if err != nil {
				return nil, err
			}
			cl, _ := strconv.Atoi(msg.Header("Content-Length"))
			if len(msg.Body) >= cl {
				return msg, nil
			}
		}
		if len(data) > 1<<20 {
			return nil, fmt.Errorf("sip response too large")
		}
	}
}

func statusCode(m *Message) int {
	parts := strings.Fields(m.StartLine)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "SIP/") {
		return 0
	}
	code, _ := strconv.Atoi(parts[1])
	return code
}

func firstLine(m *Message) string { return m.StartLine }

func detectLocalIP(target string) string {
	conn, err := net.Dial("udp", target)
	if err != nil {
		return ""
	}
	defer conn.Close()
	if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return addr.IP.String()
	}
	return ""
}

// parseViaNAT extracts the public address added by the provider in the Via
// header (received= and rport=).
func parseViaNAT(via string) (string, int) {
	ip := ""
	port := 0
	for _, part := range strings.Split(via, ";") {
		p := strings.TrimSpace(part)
		lower := strings.ToLower(p)
		switch {
		case strings.HasPrefix(lower, "received="):
			ip = strings.TrimSpace(p[len("received="):])
		case strings.HasPrefix(lower, "rport="):
			if v, err := strconv.Atoi(strings.TrimSpace(p[len("rport="):])); err == nil {
				port = v
			}
		}
	}
	return ip, port
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

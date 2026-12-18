package sipa

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"hotspot/internal/auth"
	"hotspot/internal/config"
	"hotspot/internal/model"
	"hotspot/internal/phone"
	"hotspot/internal/security"
	"hotspot/internal/store"
)

// Server listens for incoming SIP INVITE requests and matches them against
// pending call authorization requests.
type Server struct {
	store  *store.Store
	cfg    *config.Config
	auth   *auth.Service
	log    *slog.Logger
	udp    *net.UDPConn
	tcp    net.Listener
	ctx    context.Context
	cancel context.CancelFunc

	mu         sync.RWMutex
	trunks     []model.SIPTrunk
	registrars map[string]*Registrar
	regCancels map[string]context.CancelFunc
	dedup      map[string]dedupEntry

	regMu      sync.Mutex
	regPending map[string]chan *Message
	sem        chan struct{}
	connSem    chan struct{}
	closeOnce  sync.Once
}

type dedupEntry struct {
	response []byte
	expires  time.Time
}

// New creates a SIP server.
func New(st *store.Store, cfg *config.Config, authSvc *auth.Service, log *slog.Logger) *Server {
	return &Server{
		store:      st,
		cfg:        cfg,
		auth:       authSvc,
		log:        log,
		registrars: map[string]*Registrar{},
		regCancels: map[string]context.CancelFunc{},
		dedup:      map[string]dedupEntry{},
		regPending: map[string]chan *Message{},
		sem:        make(chan struct{}, 512),
		connSem:    make(chan struct{}, 128),
	}
}

// Start binds the SIP listener and starts registration clients.
func (s *Server) Start(ctx context.Context) error {
	if !s.cfg.SIPEnabled {
		s.log.Info("sip disabled")
		return nil
	}
	trunks, err := s.store.ListTrunks(true)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.trunks = trunks
	s.mu.Unlock()
	for _, trunk := range trunks {
		if trunk.RegistrationMode == "digest" && trunk.Username != "" {
			reg := NewRegistrar(s.store, s.cfg, s.log, trunk, "")
			reg.exchange = s.exchangeRegistration
			regCtx, cancel := context.WithCancel(ctx)
			s.mu.Lock()
			s.registrars[trunk.ID] = reg
			s.regCancels[trunk.ID] = cancel
			s.mu.Unlock()
			go reg.Run(regCtx)
		}
	}
	addr, err := net.ResolveUDPAddr("udp", s.cfg.SIPListen)
	if err != nil {
		return err
	}
	udp, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("sip udp listen: %w", err)
	}
	s.udp = udp
	s.ctx, s.cancel = context.WithCancel(context.Background())
	if tcp, err := net.Listen("tcp", s.cfg.SIPListen); err == nil {
		s.tcp = tcp
		go s.serveTCP(s.ctx)
	} else {
		s.log.Warn("sip tcp listen failed", "err", err)
	}
	go s.serveUDP(s.ctx)
	s.log.Info("sip listening", "addr", s.cfg.SIPListen, "trunks", len(trunks))
	return nil
}

// Close deregisters all trunks and stops listeners.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		regs := make([]*Registrar, 0, len(s.registrars))
		cancels := make([]context.CancelFunc, 0, len(s.regCancels))
		for id, reg := range s.registrars {
			regs = append(regs, reg)
			if cancel := s.regCancels[id]; cancel != nil {
				cancels = append(cancels, cancel)
			}
		}
		s.mu.Unlock()
		for _, cancel := range cancels {
			cancel()
		}
		for _, reg := range regs {
			ctx, done := context.WithTimeout(context.Background(), 5*time.Second)
			_, _ = reg.registerOnce(ctx, 0)
			done()
			s.log.Info("sip deregistered", "trunk", reg.trunk.Name)
		}
		if s.cancel != nil {
			s.cancel()
		}
		if s.udp != nil {
			s.udp.Close()
		}
		if s.tcp != nil {
			s.tcp.Close()
		}
	})
}

func (s *Server) serveUDP(ctx context.Context) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := s.udp.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			continue
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])
		if strings.HasPrefix(string(raw), "SIP/2.0 ") {
			if msg, perr := ParseMessage(raw); perr == nil {
				if ch := s.pendingRegistration(msg.CallID()); ch != nil {
					select {
					case ch <- msg:
					default:
					}
				}
			}
			continue
		}
		go s.handleBounded(raw, addr.IP.String(), func(resp []byte) {
			_, _ = s.udp.WriteToUDP(resp, addr)
		})
	}
}

func (s *Server) handleBounded(raw []byte, remoteIP string, respond func([]byte)) {
	select {
	case s.sem <- struct{}{}:
		go func() {
			defer func() { <-s.sem }()
			s.handle(raw, remoteIP, respond)
		}()
	default:
		// Drop under flood instead of spawning unbounded goroutines.
	}
}

func (s *Server) serveTCP(ctx context.Context) {
	for {
		conn, err := s.tcp.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				continue
			}
		}
		select {
		case s.connSem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		go func() {
			defer func() { <-s.connSem }()
			s.handleTCPConn(ctx, conn)
		}()
	}
}

func (s *Server) handleTCPConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	remote, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	br := bufio.NewReader(conn)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
		msg, raw, err := readStreamMessage(br)
		if err != nil {
			return
		}
		s.handleBounded(raw, remote, func(resp []byte) {
			_, _ = conn.Write(resp)
		})
		_ = msg
		select {
		case <-ctx.Done():
			return
		default:
		}
	}
}

func readStreamMessage(br *bufio.Reader) (*Message, []byte, error) {
	var head strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, nil, err
		}
		head.WriteString(line)
		if line == "\r\n" || line == "\n" {
			break
		}
		if head.Len() > 1<<20 {
			return nil, nil, errors.New("sip message header too large")
		}
	}
	raw := []byte(head.String())
	msg, err := ParseMessage(raw)
	if err != nil {
		return nil, nil, err
	}
	cl, _ := strconv.Atoi(msg.Header("Content-Length"))
	if cl > 0 && cl < 1<<20 {
		body := make([]byte, cl)
		if _, err := io.ReadFull(br, body); err != nil {
			return nil, nil, err
		}
		raw = append(raw, body...)
		msg.Body = body
	}
	return msg, raw, nil
}

func (s *Server) handle(raw []byte, remoteIP string, respond func([]byte)) {
	msg, err := ParseMessage(raw)
	if err != nil || msg.Method == "" {
		return
	}
	key := msg.CallID() + "|" + msg.CSeq() + "|" + msg.Method
	if cached, ok := s.cached(key); ok {
		respond(cached)
		return
	}
	switch msg.Method {
	case "INVITE":
		s.handleInvite(msg, remoteIP, respond, key)
	case "OPTIONS":
		tag := security.RandomHex(6)
		respond(BuildResponse(msg, 200, "OK", tag, []string{"Allow: INVITE, ACK, CANCEL, BYE, OPTIONS"}, "", ""))
		s.cache(key, BuildResponse(msg, 200, "OK", tag, []string{"Allow: INVITE, ACK, CANCEL, BYE, OPTIONS"}, "", ""))
	case "CANCEL":
		tag := security.RandomHex(6)
		resp := BuildResponse(msg, 200, "OK", tag, nil, "", "")
		respond(resp)
		s.cache(key, resp)
	case "ACK", "BYE":
		// No response to ACK/BYE.
	default:
		respond(BuildResponse(msg, 405, "Method Not Allowed", security.RandomHex(6), nil, "", ""))
	}
}

func (s *Server) handleInvite(msg *Message, remoteIP string, respond func([]byte), key string) {
	trunk, ok := s.selectTrunk(msg, remoteIP)
	if !ok {
		resp := BuildResponse(msg, 403, "Forbidden", security.RandomHex(6), nil, "", "")
		respond(resp)
		s.cache(key, resp)
		return
	}
	if !allowedSource(trunk, remoteIP) {
		s.log.Warn("sip invite from disallowed source", "trunk", trunk.Name, "ip", remoteIP)
		resp := BuildResponse(msg, 403, "Forbidden", security.RandomHex(6), nil, "", "")
		respond(resp)
		s.cache(key, resp)
		return
	}
	to := phone.Digits(msg.ToNumber())
	numbers := make([]string, 0, 3)
	for _, n := range []string{phone.Digits(trunk.Phone), phone.Digits(trunk.DID), phone.Digits(trunk.Username)} {
		if n == "" {
			continue
		}
		seen := false
		for _, have := range numbers {
			if have == n {
				seen = true
				break
			}
		}
		if !seen {
			numbers = append(numbers, n)
		}
	}
	matched := ""
	if to != "" {
		for _, n := range numbers {
			if n == to {
				matched = n
				break
			}
		}
		if matched == "" && len(numbers) > 0 {
			s.log.Info("sip invite for another number", "trunk", trunk.Name, "to", to,
				"phone", phone.Digits(trunk.Phone), "did", phone.Digits(trunk.DID),
				"username", phone.Digits(trunk.Username))
			resp := BuildResponse(msg, 404, "Not Found", security.RandomHex(6), nil, "", "")
			respond(resp)
			s.cache(key, resp)
			return
		}
	}
	s.log.Info("sip invite", "trunk", trunk.Name, "ip", remoteIP,
		"from", msg.FromNumber(), "to", msg.ToNumber(), "call_id", msg.CallID(), "number", matched)
	caller := msg.FromNumber()
	e164, err := phone.Normalize(caller, s.cfg.SMSDefaultCountry, s.cfg.SMSAllowedCountries)
	if err != nil {
		s.log.Info("sip invite without usable caller id", "trunk", trunk.Name, "ip", remoteIP)
		resp := BuildResponse(msg, 486, "Busy Here", security.RandomHex(6), nil, "", "")
		respond(resp)
		s.cache(key, resp)
		return
	}
	lookup := make([]string, 0, len(numbers)+1)
	if matched != "" {
		lookup = append(lookup, matched)
	}
	for _, n := range numbers {
		if n != matched {
			lookup = append(lookup, n)
		}
	}
	lookup = append(lookup, "")
	var pending model.CallAuthRequest
	found := false
	for _, n := range lookup {
		if p, perr := s.auth.FindPendingCall(e164, n); perr == nil {
			pending, found = p, true
			break
		}
	}
	if !found {
		s.log.Info("sip call does not match a pending request", "phone", phone.Mask(e164), "number", matched)
		s.store.AddAudit("sip", "call_auth.no_match", "", "", "", remoteIP)
		resp := BuildResponse(msg, 486, "Busy Here", security.RandomHex(6), nil, "", "")
		respond(resp)
		s.cache(key, resp)
		return
	}
	s.log.Info("sip call matched", "phone", phone.Mask(e164), "pending", pending.ID,
		"call_id", msg.CallID(), "trunk", trunk.Name)
	if _, err := s.auth.CompleteCall(pending, msg.CallID(), e164); err != nil {
		plans, _ := s.store.ListPlans(true)
		s.log.Warn("sip call authorization failed", "err", err,
			"pending", pending.ID, "phone", phone.Mask(e164), "number", matched,
			"trunk", trunk.Name, "ip", remoteIP, "active_plans", len(plans))
		resp := BuildResponse(msg, 486, "Busy Here", security.RandomHex(6), nil, "", "")
		respond(resp)
		s.cache(key, resp)
		return
	}
	s.store.AddAudit("sip", "call_auth.verified", pending.ID, "", "", remoteIP)
	s.log.Info("sip call verified", "phone", phone.Mask(e164), "trunk", trunk.Name)
	toTag := security.RandomHex(6)
	switch trunk.HangupMode {
	case "silent":
		ringing := BuildResponse(msg, 180, "Ringing", toTag, nil, "", "")
		respond(ringing)
		resp := BuildResponse(msg, 486, "Busy Here", toTag, nil, "", "")
		respond(resp)
		s.cache(key, resp)
	case "answer_then_bye":
		sdp := "v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=-\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\nm=audio 9 RTP/AVP 0\r\na=inactive\r\n"
		contactNumber := matched
		if contactNumber == "" {
			contactNumber = phone.Digits(trunk.PhoneNumber())
		}
		contact := fmt.Sprintf("<sip:%s@%s:5060>", contactNumber, s.cfg.SIPExternalIP)
		resp := BuildResponse(msg, 200, "OK", toTag, []string{"Contact: " + contact}, sdp, "application/sdp")
		respond(resp)
		s.cache(key, resp)
		s.sendBYE(msg, remoteIP, toTag)
	default:
		resp := BuildResponse(msg, 486, "Busy Here", toTag, nil, "", "")
		respond(resp)
		s.cache(key, resp)
	}
}

func (s *Server) sendBYE(invite *Message, remoteIP, toTag string) {
	caller := invite.Header("From")
	called := invite.Header("To")
	fromURI := uriFromHeader(called)
	toURI := uriFromHeader(caller)
	remoteTarget := uriFromHeader(invite.Header("Contact"))
	if remoteTarget == "" {
		remoteTarget = toURI
	}
	if fromURI == "" || toURI == "" || remoteTarget == "" {
		return
	}
	fromTag := HeaderTag(caller, "tag")
	from := fmt.Sprintf("<%s>;tag=%s", fromURI, toTag)
	to := fmt.Sprintf("<%s>;tag=%s", toURI, fromTag)
	cseqParts := strings.Fields(invite.CSeq())
	cseq := "1"
	if len(cseqParts) > 0 {
		if n, err := strconv.Atoi(cseqParts[0]); err == nil {
			cseq = strconv.Itoa(n + 1)
		}
	}
	via := fmt.Sprintf("SIP/2.0/UDP %s:5060;branch=z9hG4bK%s", s.cfg.SIPExternalIP, security.RandomHex(6))
	raw := BuildRequest("BYE", remoteTarget, from, to, invite.CallID(), cseq, via, "", "")
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(remoteIP, "5060"))
	if err == nil {
		if conn, err := net.DialUDP("udp", nil, addr); err == nil {
			_, _ = conn.Write(raw)
			conn.Close()
		}
	}
}

func (s *Server) selectTrunk(msg *Message, remoteIP string) (model.SIPTrunk, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	to := phone.Digits(msg.ToNumber())
	if to == "" {
		return model.SIPTrunk{}, false
	}
	for _, trunk := range s.trunks {
		for _, n := range []string{trunk.Phone, trunk.DID, trunk.Username} {
			if strings.TrimSpace(n) != "" && phone.Digits(n) == to && allowedSource(trunk, remoteIP) {
				return trunk, true
			}
		}
	}
	return model.SIPTrunk{}, false
}

func allowedSource(trunk model.SIPTrunk, remoteIP string) bool {
	// Fail closed: an unconfigured allowlist must not accept calls from the
	// whole internet, otherwise Caller-ID can be spoofed by anyone.
	raw := strings.TrimSpace(trunk.AllowedCIDR)
	if raw == "" {
		return false
	}
	ip := net.ParseIP(remoteIP)
	if ip == nil {
		return false
	}
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			if _, network, err := net.ParseCIDR(item); err == nil && network.Contains(ip) {
				return true
			}
			continue
		}
		if parsed := net.ParseIP(item); parsed != nil && parsed.Equal(ip) {
			return true
		}
	}
	return false
}

func uriFromHeader(header string) string {
	if i := strings.Index(header, "<"); i >= 0 {
		if j := strings.Index(header[i:], ">"); j >= 0 {
			return header[i+1 : i+j]
		}
	}
	if i := strings.Index(header, ";"); i >= 0 {
		return strings.TrimSpace(header[:i])
	}
	return strings.TrimSpace(header)
}

func (s *Server) cached(key string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.dedup[key]
	if !ok || time.Now().After(entry.expires) {
		delete(s.dedup, key)
		return nil, false
	}
	return entry.response, true
}

func (s *Server) cache(key string, response []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.dedup) > 5000 {
		now := time.Now()
		for k, v := range s.dedup {
			if now.After(v.expires) {
				delete(s.dedup, k)
			}
		}
	}
	s.dedup[key] = dedupEntry{response: response, expires: time.Now().Add(32 * time.Second)}
}

func (s *Server) pendingRegistration(callID string) chan *Message {
	if callID == "" {
		return nil
	}
	s.regMu.Lock()
	defer s.regMu.Unlock()
	return s.regPending[callID]
}

// exchangeRegistration sends a REGISTER from the SIP listener socket and
// waits for the matching response. Using port 5060 as the source port matters
// behind NAT: the provider replies to the port that is advertised and/or
// forwarded.
func (s *Server) exchangeRegistration(ctx context.Context, raw []byte, target string) (*Message, error) {
	req, err := ParseMessage(raw)
	if err != nil {
		return nil, err
	}
	callID := req.CallID()
	if callID == "" {
		return nil, errors.New("sip register: empty Call-ID")
	}
	ch := make(chan *Message, 2)
	s.regMu.Lock()
	s.regPending[callID] = ch
	s.regMu.Unlock()
	defer func() {
		s.regMu.Lock()
		delete(s.regPending, callID)
		s.regMu.Unlock()
	}()
	addr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return nil, err
	}
	if s.udp == nil {
		return nil, errors.New("sip udp listener is not running")
	}
	if _, err := s.udp.WriteToUDP(raw, addr); err != nil {
		return nil, err
	}
	timer := time.NewTimer(6 * time.Second)
	defer timer.Stop()
	for {
		select {
		case msg := <-ch:
			if statusCode(msg) >= 200 {
				return msg, nil
			}
		case <-timer.C:
			return nil, fmt.Errorf("sip response timeout from %s", target)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Statuses returns per-trunk registration states.
func (s *Server) Statuses() map[string]RegStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]RegStatus{}
	active := make(map[string]bool, len(s.trunks))
	for _, trunk := range s.trunks {
		active[trunk.ID] = true
	}
	for id, reg := range s.registrars {
		if active[id] {
			out[id] = reg.Status()
		}
	}
	for _, trunk := range s.trunks {
		if _, ok := out[trunk.ID]; !ok {
			if trunk.RegistrationMode == "ip" {
				out[trunk.ID] = RegStatus{Registered: true, LastAt: store.Now()}
			} else {
				out[trunk.ID] = RegStatus{
					Registered: false,
					LastAt:     store.Now(),
					LastError:  "регистратор не запущен: укажите логин и режим digest",
				}
			}
		}
	}
	return out
}

// TestRegistration forces a registration attempt for a trunk.
func (s *Server) TestRegistration(ctx context.Context, trunkID string) (RegStatus, error) {
	s.mu.RLock()
	reg := s.registrars[trunkID]
	s.mu.RUnlock()
	if reg == nil {
		s.mu.RLock()
		var mode string
		for _, trunk := range s.trunks {
			if trunk.ID == trunkID {
				mode = trunk.RegistrationMode
				break
			}
		}
		s.mu.RUnlock()
		if mode == "ip" {
			return RegStatus{Registered: true, LastAt: store.Now()}, nil
		}
		return RegStatus{Registered: false, LastAt: store.Now(),
			LastError: "регистратор не запущен: укажите логин и режим digest"}, errors.New("registrar is not running")
	}
	code, err := reg.registerOnce(ctx, int(reg.trunk.ExpirySec))
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "timeout") {
			msg += "; проверьте доступность UDP 5060 у оператора или используйте TCP/TLS"
		}
		status := RegStatus{Registered: false, LastError: msg, LastAt: store.Now(), Code: code}
		reg.setStatus(status)
		return status, errors.New(msg)
	}
	refresh := time.Duration(reg.trunk.ExpirySec) * time.Second * 8 / 10
	if refresh < 30*time.Second {
		refresh = 30 * time.Second
	}
	status := RegStatus{
		Registered:  true,
		LastAt:      store.Now(),
		NextRefresh: store.Now() + int64(refresh.Seconds()),
		Code:        code,
	}
	reg.setStatus(status)
	return status, nil
}

// Reload refreshes the trunk list after admin changes, stops registrars for
// disabled or changed trunks and starts registrars for new ones.
func (s *Server) Reload() error {
	trunks, err := s.store.ListTrunks(true)
	if err != nil {
		return err
	}
	s.mu.Lock()
	oldRegs := s.registrars
	oldCancels := s.regCancels
	s.trunks = trunks
	s.registrars = map[string]*Registrar{}
	s.regCancels = map[string]context.CancelFunc{}
	serverCtx := s.ctx
	s.mu.Unlock()
	if serverCtx == nil {
		serverCtx = context.Background()
	}

	desired := map[string]model.SIPTrunk{}
	for _, t := range trunks {
		if t.Enabled && t.RegistrationMode == "digest" && t.Username != "" {
			desired[t.ID] = t
		}
	}
	for id, reg := range oldRegs {
		next, keep := desired[id]
		if keep && sameRegistrar(reg.trunk, next) {
			s.mu.Lock()
			s.registrars[id] = reg
			s.regCancels[id] = oldCancels[id]
			s.mu.Unlock()
			delete(desired, id)
			continue
		}
		if cancel := oldCancels[id]; cancel != nil {
			cancel()
		}
		// Remove the binding at the provider immediately; otherwise it
		// remains visible there until the previous Expires elapses.
		ctx, done := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = reg.registerOnce(ctx, 0)
		done()
		s.log.Info("sip registrar stopped", "trunk", reg.trunk.Name)
	}
	for id, t := range desired {
		reg := NewRegistrar(s.store, s.cfg, s.log, t, "")
		reg.exchange = s.exchangeRegistration
		regCtx, cancel := context.WithCancel(serverCtx)
		s.mu.Lock()
		s.registrars[id] = reg
		s.regCancels[id] = cancel
		s.mu.Unlock()
		go reg.Run(regCtx)
	}
	return nil
}

func sameRegistrar(a, b model.SIPTrunk) bool {
	return a.Host == b.Host && a.Port == b.Port && a.Transport == b.Transport &&
		a.RegistrationMode == b.RegistrationMode && a.Username == b.Username &&
		a.OutboundProxy == b.OutboundProxy && a.ExternalIP == b.ExternalIP &&
		a.ExpirySec == b.ExpirySec && a.PasswordEnc == b.PasswordEnc && a.Enabled == b.Enabled
}

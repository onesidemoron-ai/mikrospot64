// Package netflow implements an optional NetFlow v5/v9 and IPFIX lite
// collector. It keeps one-minute aggregates in the main database for the
// dashboard and writes full flow records to a separate SQLite file for
// subscriber identification logs. Records can be exported to ClickHouse.
package netflow

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"hotspot/internal/config"
	"hotspot/internal/phone"
	"hotspot/internal/security"
	"hotspot/internal/store"
)

// Collector receives flow datagrams and rolls them up.
type Collector struct {
	cfg   *config.Config
	store *store.Store
	log   *slog.Logger

	conn *net.UDPConn

	mu        sync.Mutex
	flows     []Record
	users     map[string]userCache
	templates map[string]map[uint16][]field

	exporter *exporter

	allowed []*net.IPNet
}

type userCache struct {
	userID   string
	username string
	mac      string
	expires  time.Time
}

type field struct {
	typ uint16
	len uint16
}

// flow is one parsed flow record.
type flow struct {
	received int64
	first    int64
	last     int64
	exporter string
	src      string
	dst      string
	srcPort  int
	dstPort  int
	proto    int
	octets   int64
	packets  int64
	inputIf  int
	outputIf int
	nextHop  string
	tcpFlags int
}

// New creates a collector.
func New(st *store.Store, cfg *config.Config, log *slog.Logger) *Collector {
	c := &Collector{
		cfg:       cfg,
		store:     st,
		log:       log,
		users:     map[string]userCache{},
		templates: map[string]map[uint16][]field{},
	}
	for _, item := range cfg.NetflowAllowedSources {
		if _, network, err := net.ParseCIDR(item); err == nil {
			c.allowed = append(c.allowed, network)
		}
	}
	return c
}

// Start binds the collector. NetFlow is never written to disk: records are
// kept in a bounded memory queue and sent to ClickHouse.
func (c *Collector) Start(ctx context.Context) error {
	if !c.cfg.NetflowEnabled {
		c.log.Info("netflow disabled")
		return nil
	}
	if c.cfg.NetflowExportURL == "" {
		c.log.Warn("netflow disabled: NETFLOW_EXPORT_URL is empty; NetFlow is ClickHouse-only")
		return nil
	}
	exp, err := newExporter(c.cfg.NetflowExportURL, c.cfg.NetflowExportTable,
		c.cfg.NetflowExportUser, c.cfg.NetflowExportPassword,
		c.cfg.NetflowExportBatch, c.cfg.NetflowExportInterval, 50000, c.log)
	if err != nil {
		return fmt.Errorf("netflow exporter: %w", err)
	}
	c.exporter = exp
	exp.phone = c.phoneForUser
	go exp.run(ctx)

	addr, err := net.ResolveUDPAddr("udp", c.cfg.NetflowListen)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("netflow listen: %w", err)
	}
	c.conn = conn
	go c.serve(ctx)
	go c.flushLoop(ctx)
	c.log.Info("netflow listening", "addr", c.cfg.NetflowListen,
		"export", c.cfg.NetflowExportURL, "storage", "memory")
	return nil
}

// Close stops the collector.
func (c *Collector) Close() {
	if c.conn != nil {
		c.conn.Close()
	}
}

func (c *Collector) serve(ctx context.Context) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := c.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			continue
		}
		if !c.allowedIP(addr.IP) {
			continue
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])
		c.process(raw, addr.IP.String())
	}
}

func (c *Collector) allowedIP(ip net.IP) bool {
	if len(c.allowed) == 0 {
		return true
	}
	for _, network := range c.allowed {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func (c *Collector) process(raw []byte, exporter string) {
	if len(raw) < 2 {
		return
	}
	version := binary.BigEndian.Uint16(raw[:2])
	switch version {
	case 5:
		c.processV5(raw, exporter)
	case 9:
		c.processV9(raw, exporter)
	case 10:
		c.processIPFIX(raw, exporter)
	}
}

func (c *Collector) processV5(raw []byte, exporter string) {
	if len(raw) < 24 {
		return
	}
	count := int(binary.BigEndian.Uint16(raw[2:4]))
	exportSecs := int64(binary.BigEndian.Uint32(raw[8:12]))
	pos := 24
	for i := 0; i < count; i++ {
		if pos+48 > len(raw) {
			return
		}
		first := int64(binary.BigEndian.Uint32(raw[pos+24 : pos+28]))
		last := int64(binary.BigEndian.Uint32(raw[pos+28 : pos+32]))
		if first == 0 {
			first = exportSecs
		}
		if last == 0 {
			last = exportSecs
		}
		c.add(flow{
			received: time.Now().Unix(),
			exporter: exporter,
			first:    first,
			last:     last,
			src:      net.IP(raw[pos : pos+4]).String(),
			dst:      net.IP(raw[pos+4 : pos+8]).String(),
			nextHop:  net.IP(raw[pos+8 : pos+12]).String(),
			inputIf:  int(binary.BigEndian.Uint16(raw[pos+12 : pos+14])),
			outputIf: int(binary.BigEndian.Uint16(raw[pos+14 : pos+16])),
			packets:  int64(binary.BigEndian.Uint32(raw[pos+16 : pos+20])),
			octets:   int64(binary.BigEndian.Uint32(raw[pos+20 : pos+24])),
			srcPort:  int(binary.BigEndian.Uint16(raw[pos+32 : pos+34])),
			dstPort:  int(binary.BigEndian.Uint16(raw[pos+34 : pos+36])),
			tcpFlags: int(raw[pos+37]),
			proto:    int(raw[pos+38]),
		})
		pos += 48
	}
}

func (c *Collector) processV9(raw []byte, exporter string) {
	if len(raw) < 20 {
		return
	}
	exportSecs := int64(binary.BigEndian.Uint32(raw[8:12]))
	sourceID := binary.BigEndian.Uint32(raw[16:20])
	key := fmt.Sprintf("9:%s:%d", exporter, sourceID)
	pos := 20
	for pos+4 <= len(raw) {
		setID := binary.BigEndian.Uint16(raw[pos : pos+2])
		length := int(binary.BigEndian.Uint16(raw[pos+2 : pos+4]))
		if length < 4 || pos+length > len(raw) {
			return
		}
		body := raw[pos+4 : pos+length]
		if setID == 0 {
			c.parseTemplate(key, body, false)
		} else if setID >= 256 {
			c.parseData(key, setID, body, exportSecs, false, exporter)
		}
		pos += length
	}
}

func (c *Collector) processIPFIX(raw []byte, exporter string) {
	if len(raw) < 16 {
		return
	}
	exportSecs := int64(binary.BigEndian.Uint32(raw[4:8]))
	obsID := binary.BigEndian.Uint32(raw[12:16])
	key := fmt.Sprintf("10:%s:%d", exporter, obsID)
	total := int(binary.BigEndian.Uint16(raw[2:4]))
	if total > len(raw) {
		total = len(raw)
	}
	pos := 16
	for pos+4 <= total {
		setID := binary.BigEndian.Uint16(raw[pos : pos+2])
		length := int(binary.BigEndian.Uint16(raw[pos+2 : pos+4]))
		if length < 4 || pos+length > total {
			return
		}
		body := raw[pos+4 : pos+length]
		switch {
		case setID == 2:
			c.parseTemplate(key, body, true)
		case setID >= 256:
			c.parseData(key, setID, body, exportSecs, true, exporter)
		}
		pos += length
	}
}

func (c *Collector) parseTemplate(key string, body []byte, ipfix bool) {
	pos := 0
	for pos+4 <= len(body) {
		templateID := binary.BigEndian.Uint16(body[pos : pos+2])
		count := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		fields := make([]field, 0, count)
		for i := 0; i < count && pos+4 <= len(body); i++ {
			typ := binary.BigEndian.Uint16(body[pos : pos+2])
			length := binary.BigEndian.Uint16(body[pos+2 : pos+4])
			pos += 4
			if ipfix {
				if pos+4 <= len(body) {
					enterprise := binary.BigEndian.Uint32(body[pos : pos+4])
					pos += 4
					if enterprise != 0 {
						length = 0xFFFF // ignore enterprise fields
					}
				}
			}
			fields = append(fields, field{typ: typ, len: length})
		}
		c.mu.Lock()
		if c.templates[key] == nil {
			c.templates[key] = map[uint16][]field{}
		}
		c.templates[key][templateID] = fields
		c.mu.Unlock()
	}
}

func (c *Collector) parseData(key string, templateID uint16, body []byte, exportSecs int64, ipfix bool, exporter string) {
	c.mu.Lock()
	fields := c.templates[key][templateID]
	c.mu.Unlock()
	if len(fields) == 0 {
		return
	}
	recordLen := 0
	for _, f := range fields {
		if f.len == 0xFFFF {
			return
		}
		recordLen += int(f.len)
	}
	if recordLen == 0 {
		return
	}
	pos := 0
	for pos+recordLen <= len(body) {
		var rec flow
		rec.received = time.Now().Unix()
		rec.exporter = exporter
		if exportSecs > 0 {
			rec.first, rec.last = exportSecs, exportSecs
		}
		off := pos
		for _, f := range fields {
			v := body[off : off+int(f.len)]
			switch f.typ {
			case 8, 27: // IPV4_SRC_ADDR, IPV6_SRC_ADDR
				rec.src = net.IP(v).String()
			case 12, 28: // IPV4_DST_ADDR, IPV6_DST_ADDR
				rec.dst = net.IP(v).String()
			case 7: // L4_SRC_PORT
				rec.srcPort = int(readUint(v))
			case 11: // L4_DST_PORT
				rec.dstPort = int(readUint(v))
			case 1: // IN_BYTES
				rec.octets = readUint(v)
			case 2: // IN_PKTS
				rec.packets = readUint(v)
			case 4: // PROTOCOL
				rec.proto = int(readUint(v))
			case 10: // INPUT_SNMP
				rec.inputIf = int(readUint(v))
			case 14: // OUTPUT_SNMP
				rec.outputIf = int(readUint(v))
			case 15: // IPV4_NEXT_HOP
				rec.nextHop = net.IP(v).String()
			case 6: // TCP_FLAGS
				rec.tcpFlags = int(readUint(v))
			}
			off += int(f.len)
		}
		if rec.src != "" && rec.dst != "" {
			c.add(rec)
		}
		pos += recordLen
	}
	_ = ipfix
}

func (c *Collector) add(f flow) {
	if f.octets <= 0 && f.packets <= 0 {
		return
	}
	// Guard against misparsed template fields: a single flow cannot carry a
	// petabyte or a trillion packets.
	if f.octets < 0 || f.octets > 1<<50 || f.packets < 0 || f.packets > 1<<40 {
		return
	}
	now := time.Now().Unix()
	if f.received == 0 {
		f.received = now
	}
	if f.last == 0 {
		f.last = now
	}
	if f.first == 0 {
		f.first = f.last
	}
	userID, username, mac := c.sessionForIP(f.src, f.last)
	c.mu.Lock()
	c.flows = append(c.flows, Record{
		ReceivedAt: f.received,
		FirstSeen:  f.first,
		LastSeen:   f.last,
		Exporter:   f.exporter,
		SrcAddr:    f.src,
		DstAddr:    f.dst,
		SrcPort:    f.srcPort,
		DstPort:    f.dstPort,
		Protocol:   f.proto,
		Packets:    f.packets,
		Octets:     f.octets,
		InputIf:    f.inputIf,
		OutputIf:   f.outputIf,
		NextHop:    f.nextHop,
		TCPFlags:   f.tcpFlags,
		UserID:     userID,
		Username:   username,
		MAC:        mac,
	})
	full := len(c.flows) >= 5000
	c.mu.Unlock()
	if full {
		c.flush()
	}
}

func (c *Collector) sessionForIP(ip string, ts int64) (string, string, string) {
	if ts <= 0 {
		ts = time.Now().Unix()
	}
	key := ip + "|" + fmt.Sprintf("%d", ts/60)
	now := time.Now()
	c.mu.Lock()
	if cached, ok := c.users[key]; ok && now.Before(cached.expires) {
		c.mu.Unlock()
		return cached.userID, cached.username, cached.mac
	}
	c.mu.Unlock()
	var userID, username, mac string
	if c.store != nil {
		sess, err := c.store.FindSessionByIPAt(ip, ts)
		if err != nil {
			sess, err = c.store.LatestSessionByIP(ip)
		}
		if err == nil {
			userID, username, mac = sess.UserID, sess.Username, sess.MAC
		}
	}
	c.mu.Lock()
	c.users[key] = userCache{userID: userID, username: username, mac: mac, expires: now.Add(30 * time.Second)}
	c.mu.Unlock()
	return userID, username, mac
}

func (c *Collector) flushLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			c.flush()
			return
		case <-ticker.C:
			c.flush()
		}
	}
}

func (c *Collector) flush() {
	c.mu.Lock()
	flows := c.flows
	c.flows = nil
	c.mu.Unlock()
	if c.exporter == nil || len(flows) == 0 {
		return
	}
	c.exporter.enqueue(flows)
}

// phoneForUser resolves and decrypts a user's phone for the ClickHouse export.
func (c *Collector) phoneForUser(userID string) string {
	if c.store == nil || userID == "" {
		return ""
	}
	u, err := c.store.GetUser(userID)
	if err != nil {
		return ""
	}
	plain, err := security.Decrypt(c.cfg.MasterKey, u.PhoneEnc)
	if err != nil || plain == "" {
		return ""
	}
	return phone.FormatRU(plain)
}

func readUint(v []byte) int64 {
	switch len(v) {
	case 1:
		return int64(v[0])
	case 2:
		return int64(binary.BigEndian.Uint16(v))
	case 4:
		return int64(binary.BigEndian.Uint32(v))
	case 8:
		return int64(binary.BigEndian.Uint64(v))
	default:
		return 0
	}
}

// NormalizeSource is a helper for admin diagnostics.
func NormalizeSource(v string) string {
	if strings.Contains(v, "/") {
		return v
	}
	return strings.TrimSpace(v) + "/32"
}

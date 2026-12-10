package netflow

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestParseDataUsesFlowSetTemplate(t *testing.T) {
	c := &Collector{
		users:     map[string]userCache{},
		templates: map[string]map[uint16][]field{},
	}
	key := "9:172.16.40.1:0"
	c.templates[key] = map[uint16][]field{
		256: {{typ: 8, len: 4}, {typ: 12, len: 4}, {typ: 1, len: 4}, {typ: 2, len: 4}},
		257: {{typ: 8, len: 4}, {typ: 12, len: 4}, {typ: 4, len: 1}},
	}
	body := make([]byte, 16)
	copy(body[0:4], net.ParseIP("10.0.0.2").To4())
	copy(body[4:8], net.ParseIP("8.8.8.8").To4())
	binary.BigEndian.PutUint32(body[8:12], 1500)
	binary.BigEndian.PutUint32(body[12:16], 3)

	c.parseData(key, 256, body, 1000, false, "172.16.40.1")
	if len(c.flows) != 1 {
		t.Fatalf("records = %d", len(c.flows))
	}
	rec := c.flows[0]
	if rec.SrcAddr != "10.0.0.2" || rec.DstAddr != "8.8.8.8" || rec.Octets != 1500 || rec.Packets != 3 {
		t.Fatalf("record = %+v", rec)
	}
	if rec.ReceivedAt == 0 || rec.FirstSeen != 1000 {
		t.Fatalf("timestamps = %+v", rec)
	}
}

func TestParseDataSkipsUnknownTemplate(t *testing.T) {
	c := &Collector{
		users:     map[string]userCache{},
		templates: map[string]map[uint16][]field{},
	}
	c.parseData("9:x:0", 300, make([]byte, 16), 1000, false, "x")
	if len(c.flows) != 0 {
		t.Fatalf("unexpected records: %d", len(c.flows))
	}
}

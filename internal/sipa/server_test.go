package sipa

import (
	"testing"

	"hotspot/internal/model"
)

func TestSelectTrunkByUsername(t *testing.T) {
	s := &Server{trunks: []model.SIPTrunk{
		{Name: "First", Username: "1111111", AllowedCIDR: "203.0.113.0/24"},
		{Name: "Novofon", Username: "0156948", Phone: "+7(499)113-35-58", AllowedCIDR: "203.0.113.0/24"},
	}}
	msg := &Message{Headers: map[string][]string{
		"to": {"<sip:0156948@novofon.ru>"},
	}}
	trunk, ok := s.selectTrunk(msg, "203.0.113.5")
	if !ok || trunk.Name != "Novofon" {
		t.Fatalf("selectTrunk = %+v, %v", trunk, ok)
	}
	if _, ok := s.selectTrunk(msg, "198.51.100.5"); ok {
		t.Fatal("selectTrunk accepted a source outside allowed_cidr")
	}
	noTo := &Message{Headers: map[string][]string{"from": {"<sip:+79001234567@example.ru>"}}}
	if _, ok := s.selectTrunk(noTo, "203.0.113.5"); ok {
		t.Fatal("selectTrunk accepted a request without a called number")
	}
	emptyCIDR := &Server{trunks: []model.SIPTrunk{{Name: "Open", Username: "0156948"}}}
	if _, ok := emptyCIDR.selectTrunk(msg, "203.0.113.5"); ok {
		t.Fatal("selectTrunk accepted a trunk with an empty allowed_cidr")
	}
}

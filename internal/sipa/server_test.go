package sipa

import (
	"testing"

	"hotspot/internal/model"
)

func TestSelectTrunkByUsername(t *testing.T) {
	s := &Server{trunks: []model.SIPTrunk{
		{Name: "First", Username: "1111111"},
		{Name: "Novofon", Username: "0156948", Phone: "+7(499)113-35-58"},
	}}
	msg := &Message{Headers: map[string][]string{
		"to": {"<sip:0156948@novofon.ru>"},
	}}
	trunk, ok := s.selectTrunk(msg, "203.0.113.5")
	if !ok || trunk.Name != "Novofon" {
		t.Fatalf("selectTrunk = %+v, %v", trunk, ok)
	}
}

package stats

import (
	"testing"
	"time"

	"github.com/ipv64net/secure64-cli/internal/fw"
)

func TestAdd(t *testing.T) {
	s := &Store{Last: map[string]fw.Counter{}, Total: map[string]fw.Counter{}, Days: map[string]map[string]fw.Counter{}}
	d1 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.Local)
	s.Add(map[string]fw.Counter{"bl:v64:in": {Packets: 10, Bytes: 600}}, d1)
	s.Add(map[string]fw.Counter{"bl:v64:in": {Packets: 15, Bytes: 900}}, d1.Add(time.Hour))
	s.Add(map[string]fw.Counter{"bl:v64:in": {Packets: 4, Bytes: 240}}, d1.Add(24*time.Hour)) // rebuilt: starts again
	if s.Total["bl:v64:in"] != (fw.Counter{Packets: 19, Bytes: 1140}) {
		t.Fatalf("total: %+v", s.Total)
	}
	if s.Today(d1)["bl:v64:in"].Packets != 15 || s.Today(d1.Add(24 * time.Hour))["bl:v64:in"].Packets != 4 {
		t.Fatalf("days: %+v", s.Days)
	}
	for i := 0; i < 40; i++ {
		s.Add(map[string]fw.Counter{"x": {Packets: uint64(100 + i), Bytes: 1}}, d1.Add(time.Duration(i+2)*24*time.Hour))
	}
	if len(s.Days) != keepDays {
		t.Fatalf("kept %d days", len(s.Days))
	}
	if Sum(map[string]fw.Counter{"a": {Packets: 1, Bytes: 2}, "b": {Packets: 3, Bytes: 4}, fw.KeyScan: {Packets: 9, Bytes: 9}}) != (fw.Counter{Packets: 4, Bytes: 6}) {
		t.Fatal("sum")
	}
}

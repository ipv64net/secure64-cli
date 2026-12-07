// Package stats keeps what the rules have dropped over time. The firewall counters start again whenever the rules
// are rebuilt, so every reading is added up here (/var/lib/secure64/stats.json).
package stats

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/ipv64net/secure64-cli/internal/config"
	"github.com/ipv64net/secure64-cli/internal/fw"
)

const keepDays = 30

// Store is the saved history.
type Store struct {
	Since time.Time                        `json:"since"` // first reading
	Last  map[string]fw.Counter            `json:"last"`  // counters at the last reading
	Total map[string]fw.Counter            `json:"total"` // sum since the first reading
	Days  map[string]map[string]fw.Counter `json:"days"`  // per day (local date) and rule key
}

func file() string { return filepath.Join(config.VarDir(), "stats.json") }

// Load reads the history (empty when there is none).
func Load() *Store {
	s := &Store{}
	if b, err := os.ReadFile(file()); err == nil {
		_ = json.Unmarshal(b, s)
	}
	if s.Last == nil {
		s.Last = map[string]fw.Counter{}
	}
	if s.Total == nil {
		s.Total = map[string]fw.Counter{}
	}
	if s.Days == nil {
		s.Days = map[string]map[string]fw.Counter{}
	}
	return s
}

func (s *Store) save() error {
	if err := os.MkdirAll(config.VarDir(), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := file() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file())
}

// Add takes a reading of the firewall counters at the given time and adds the growth since the last reading.
func (s *Store) Add(cur map[string]fw.Counter, now time.Time) {
	if s.Since.IsZero() {
		s.Since = now.UTC()
	}
	day := now.Format("2006-01-02")
	for k, c := range cur {
		last := s.Last[k]
		d := c
		if c.Packets >= last.Packets && c.Bytes >= last.Bytes { // otherwise the rules were rebuilt: all of it is new
			d = fw.Counter{Packets: c.Packets - last.Packets, Bytes: c.Bytes - last.Bytes}
		}
		if d.Packets == 0 && d.Bytes == 0 {
			continue
		}
		t := s.Total[k]
		t.Packets += d.Packets
		t.Bytes += d.Bytes
		s.Total[k] = t
		if s.Days[day] == nil {
			s.Days[day] = map[string]fw.Counter{}
		}
		dc := s.Days[day][k]
		dc.Packets += d.Packets
		dc.Bytes += d.Bytes
		s.Days[day][k] = dc
	}
	s.Last = cur
	if len(s.Days) > keepDays {
		var days []string
		for d := range s.Days {
			days = append(days, d)
		}
		sort.Strings(days)
		for _, d := range days[:len(days)-keepDays] {
			delete(s.Days, d)
		}
	}
}

// Sample reads the counters of the backend, adds them up and saves. Call it before the rules are rebuilt.
func Sample(be fw.Backend) (*Store, error) {
	s := Load()
	cur, err := be.Counters()
	if err != nil {
		return s, err
	}
	s.Add(cur, time.Now())
	return s, s.save()
}

// Rebuilt notes that the firewall counters start at zero again.
func Rebuilt() {
	s := Load()
	s.Last = map[string]fw.Counter{}
	_ = s.save()
}

// Today is what was dropped today.
func (s *Store) Today(now time.Time) map[string]fw.Counter {
	if d := s.Days[now.Format("2006-01-02")]; d != nil {
		return d
	}
	return map[string]fw.Counter{}
}

// Sum adds all rules of a reading.
func Sum(m map[string]fw.Counter) fw.Counter {
	var t fw.Counter
	for k, c := range m {
		if k == fw.KeyScan { // counts bans, not dropped packets
			continue
		}
		t.Packets += c.Packets
		t.Bytes += c.Bytes
	}
	return t
}

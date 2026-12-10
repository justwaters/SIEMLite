package parser

import (
	"fmt"
	"strings"
	"testing"
)

func TestLineShapeIgnoresValues(t *testing.T) {
	same := [][2]string{
		{"Failed password for root from 203.0.113.7 port 51234 ssh2", "Failed password for root from 198.51.100.20 port 22 ssh2"},
		{`{"user":"alice","ip":"10.0.0.1","n":1}`, `{"n":7,"ip":"10.9.9.9","user":"bob"}`},
		{`action=allow src=10.0.0.1 dst=10.0.0.2 msg="ok"`, `action=deny src=10.0.0.3 dst=10.0.0.4 msg="blocked by rule"`},
		{"session 4f9c2a7be1d04c55 opened", "session 00a1b2c3d4e5f607 opened"},
	}
	for _, p := range same {
		if a, b := LineShape(p[0]), LineShape(p[1]); a != b {
			t.Errorf("%q and %q should share a shape: %q vs %q", p[0], p[1], a, b)
		}
	}
	diff := [][2]string{
		{"Failed password for root from 203.0.113.7", "Accepted password for root from 203.0.113.7"},
		{`{"user":"alice"}`, `{"user":"alice","ip":"10.0.0.1"}`},
	}
	for _, p := range diff {
		if LineShape(p[0]) == LineShape(p[1]) {
			t.Errorf("%q and %q should differ", p[0], p[1])
		}
	}
}

// One kind of message floods the source; the rare kinds still make the sample.
func TestVariedSamplesKeepsRareKinds(t *testing.T) {
	var newestFirst []string
	for i := 100; i > 0; i-- {
		newestFirst = append(newestFirst, fmt.Sprintf("GET /item/%d 200 %d", i, i*10))
	}
	rare := []string{"disk /dev/sda1 at 91% full", "user alice locked out after 5 attempts", "config reloaded by admin"}
	newestFirst = append(newestFirst, rare...)                                                  // the rare ones are the oldest
	newestFirst = append(newestFirst, newestFirst[0], "", strings.Repeat("x", MaxSampleLine+1)) // a repeat, a blank and an overlong line

	got := VariedSamples(newestFirst, 20)
	if len(got) != 20 {
		t.Fatalf("got %d lines: %q", len(got), got)
	}
	for _, r := range rare {
		found := false
		for _, g := range got {
			found = found || g == r
		}
		if !found {
			t.Errorf("rare line %q missing from %q", r, got)
		}
	}
	seen := map[string]bool{}
	for _, g := range got {
		if seen[g] || g == "" || len(g) > MaxSampleLine {
			t.Errorf("unwanted line %q", g)
		}
		seen[g] = true
	}
	// Oldest first: the rare lines (oldest) come first, and the newest line last.
	if got[0] != rare[2] || got[len(got)-1] != newestFirst[0] {
		t.Errorf("not oldest first: %q", got)
	}
}

func TestVariedSamplesFewLines(t *testing.T) {
	if got := VariedSamples([]string{"b 2", "a 1"}, 20); len(got) != 2 || got[0] != "a 1" || got[1] != "b 2" {
		t.Errorf("got %q", got)
	}
	if got := VariedSamples(nil, 20); len(got) != 0 {
		t.Errorf("got %q", got)
	}
}

package ai

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A cut never leaves part of a name.
func TestClipNamesLeavesNoPartOfAName(t *testing.T) {
	names := NewNames([]string{"jonathansmith", "John Smith"})
	for _, name := range []string{"jonathansmith", "John Smith", "10.20.30.40", "a@corp.example"} {
		for _, before := range []string{"signed in: ", `{"user":"`} {
			text := before + name + " and more text after it"
			for n := len(before) + 1; n < len(before)+len(name); n++ {
				if got := ClipNames(text, n, names); got != strings.TrimSpace(before)+"…" {
					t.Errorf("cut at %d: %q", n, got)
				}
			}
			if got := ClipNames(text, len(before)+len(name), names); got != before+name+"…" {
				t.Errorf("cut just after it: %q", got)
			}
		}
	}
	if got := ClipNames("short", 10, nil); got != "short" {
		t.Errorf("got %q", got)
	}
}

// Thousands of names cost one pass over the text, not one each.
func TestThousandsOfNamesAreQuick(t *testing.T) {
	var list []string
	for i := range 20000 {
		list = append(list, fmt.Sprintf("person.%d.%s", i, strings.Repeat("x", i%40)))
	}
	text := strings.Repeat("Accepted key for person.7.xxxxxxx from somewhere; ", 2000)
	start := time.Now()
	got := len(NewNames(list).Find(text))
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %v", took)
	}
	if got != 2000 {
		t.Errorf("found %d", got)
	}
}

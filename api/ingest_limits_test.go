package api_test

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"siemlite/pkg/auth"
)

// A body with far more lines or events than a request may hold is refused before it is split,
// parsed or decoded: refusing 15 MB of tiny lines or events must not cost memory in proportion
// to how many there are (it once peaked above 1 GB). A body within the limits is accepted as
// before.
func TestIngestRefusesTooManyBeforeParsing(t *testing.T) {
	e := newEnv(t)
	_, key, err := auth.CreateKey(context.Background(), e.repo, "myapp", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	hdr := map[string]string{"Authorization": "Bearer " + key}
	c := e.client()
	allocated := func(path, body string) (int, uint64) {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		resp := e.do(c, "POST", path, body, hdr)
		runtime.ReadMemStats(&after)
		return resp.StatusCode, after.TotalAlloc - before.TotalAlloc
	}
	const budget = 160 << 20 // the body itself is read (15 MB) and copied a few times
	lines := strings.Repeat("a\n", 7_000_000)
	if code, n := allocated("/api/v1/logs", lines); code != 413 || n > budget {
		t.Errorf("logs: status %d, allocated %d MB", code, n>>20)
	}
	jsonLines := strings.Repeat("{}\n", 5_000_000)
	if code, n := allocated("/api/v1/logs", jsonLines); code != 413 || n > budget {
		t.Errorf("logs, JSON objects: status %d, allocated %d MB", code, n>>20)
	}
	array := "[" + strings.Repeat("{},", 5_000_000) + "{}]"
	if code, n := allocated("/api/v1/logs", array); code != 413 || n > budget {
		t.Errorf("logs, JSON array: status %d, allocated %d MB", code, n>>20)
	}
	if code, n := allocated("/api/v1/events", array); code != 413 || n > budget {
		t.Errorf("events: status %d, allocated %d MB", code, n>>20)
	}
	// Blank lines don't count toward the cap, so they mustn't cost memory either: a body of
	// newlines around one real line is accepted without allocating per blank line.
	blanks := strings.Repeat("\n", 15_000_000) + "Failed password for root from 203.0.113.7"
	if code, n := allocated("/api/v1/logs", blanks); code != 202 || n > budget {
		t.Errorf("logs, blank lines: status %d, allocated %d MB", code, n>>20)
	}
	// Within the limits, as before: blank lines don't count, and a trailing newline is fine.
	ok := strings.Repeat("Failed password for root from 203.0.113.7\n\n", 1000)
	if code, _ := allocated("/api/v1/logs", ok); code != 202 {
		t.Errorf("1000 lines: status %d", code)
	}
	if code, _ := allocated("/api/v1/events", "[]"); code != 400 {
		t.Errorf("no events: status %d", code)
	}
}

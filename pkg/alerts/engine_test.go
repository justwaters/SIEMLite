package alerts

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"siemlite/pkg/ingest"
	"siemlite/pkg/loggen"
	"siemlite/pkg/ocsf"
	"siemlite/pkg/parser"
	"siemlite/pkg/storage"
)

func setup(t *testing.T) (*storage.Repository, *ingest.Worker, *Engine) {
	t.Helper()
	db, err := storage.Open(context.Background(), storage.Options{Path: filepath.Join(t.TempDir(), "a.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	repo := storage.NewRepository(db)
	w := ingest.New(repo, ingest.Config{FlushInterval: 10 * time.Millisecond})
	t.Cleanup(w.Close)
	return repo, w, New(repo, nil)
}

func alertsByRule(t *testing.T, repo *storage.Repository) map[string][]storage.Alert {
	t.Helper()
	list, _, err := repo.ListAlerts(context.Background(), "", 500)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]storage.Alert{}
	for _, a := range list {
		out[a.RuleName] = append(out[a.RuleName], a)
	}
	return out
}

// The log generator's attacks trip the built-in rules, read through its
// parser as SIEMLite reads them.
func TestGeneratorAttacksRaiseAlerts(t *testing.T) {
	repo, w, eng := setup(t)
	ctx := context.Background()
	p, err := parser.Compile(parser.LogGenerator)
	if err != nil {
		t.Fatal(err)
	}
	g := loggen.New(7)
	start := time.Now().Add(-30 * time.Minute)
	for i := 0; i < 5000; i++ {
		at := start.Add(time.Duration(i) * 300 * time.Millisecond)
		res, err := p.Parse(string(g.Next(at)), parser.Defaults{Now: at})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Submit(ctx, res.Event); err != nil {
			t.Fatal(err)
		}
	}
	w.Drain(ctx)
	res, err := eng.Check(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := alertsByRule(t, repo)
	brute := got["SSH brute force"]
	if len(brute) == 0 || brute[0].Count < 10 || brute[0].Status != "open" {
		t.Errorf("brute force alerts = %+v", brute)
	}
	if len(got["Critical event"]) == 0 {
		t.Errorf("no critical event alert (result %+v, alerts %v)", res, got)
	}
	for _, a := range brute {
		if !strings.HasPrefix(a.GroupValue, "192.0.2.") && !strings.HasPrefix(a.GroupValue, "198.51.100.") && !strings.HasPrefix(a.GroupValue, "203.0.113.") {
			t.Errorf("brute force from %s, which isn't one of the generator's attackers", a.GroupValue)
		}
	}
	// Nothing new: nothing changes.
	if res2, _ := eng.Check(ctx); res2.Opened+res2.Updated != 0 {
		t.Errorf("second check changed alerts: %+v", res2)
	}
}

func event(at time.Time, msg, src string) *ocsf.Event {
	return &ocsf.Event{Time: at.UnixMilli(), CategoryUID: 3, ClassUID: 3002, ActivityID: 1, SeverityID: 3,
		Message: msg, RawData: msg, SrcEndpoint: &ocsf.Endpoint{IP: src}}
}

func TestThresholdWindowAndDedupe(t *testing.T) {
	repo, w, eng := setup(t)
	ctx := context.Background()
	// Each burst continues from where the last left off, as real logs do.
	clock := time.Now().Add(-3 * time.Hour)
	send := func(n int, gap time.Duration, src string) {
		for i := 0; i < n; i++ {
			clock = clock.Add(gap)
			ev := event(clock, "Failed password for root from "+src, src)
			if err := w.Submit(ctx, ev); err != nil {
				t.Fatal(err)
			}
		}
		w.Drain(ctx)
	}
	// 9 failures in 5 minutes: below the threshold of 10.
	send(9, 20*time.Second, "192.0.2.1")
	// 12 failures 6 minutes apart: never 10 within 5 minutes.
	send(12, 6*time.Minute, "192.0.2.2")
	clock = clock.Add(-70 * time.Minute) // back to just after the .1 burst
	eng.Check(ctx)
	if got := alertsByRule(t, repo)["SSH brute force"]; len(got) != 0 {
		t.Fatalf("alerts below threshold: %+v", got)
	}
	// One more for .1 reaches 10 within the window.
	send(1, 10*time.Second, "192.0.2.1")
	eng.Check(ctx)
	got := alertsByRule(t, repo)["SSH brute force"]
	if len(got) != 1 || got[0].GroupValue != "192.0.2.1" || got[0].Count != 10 {
		t.Fatalf("after reaching threshold: %+v", got)
	}
	// Further failures update the same alert instead of opening another.
	send(3, time.Second, "192.0.2.1")
	eng.Check(ctx)
	got = alertsByRule(t, repo)["SSH brute force"]
	if len(got) != 1 || got[0].Count != 13 {
		t.Fatalf("after more failures: %+v", got)
	}
	// Once closed, a new burst opens a new alert.
	if _, err := repo.SetAlertStatus(ctx, got[0].ID, storage.AlertClosed, "test", "closed in the test", 1); err != nil {
		t.Fatal(err)
	}
	send(10, time.Second, "192.0.2.1")
	eng.Check(ctx)
	if got := alertsByRule(t, repo)["SSH brute force"]; len(got) != 2 {
		t.Errorf("after closing and a new burst: %+v", got)
	}
}

func TestBrokenRuleDoesNotStopOthers(t *testing.T) {
	repo, w, eng := setup(t)
	ctx := context.Background()
	if _, err := repo.SaveRule(ctx, storage.Rule{Name: "bad", Enabled: true, Severity: 3, Query: `"unterminated`, Threshold: 1, WindowMinutes: 5}, 1); err != nil {
		t.Fatal(err)
	}
	ev := event(time.Now(), "critical disk failure", "10.0.0.1")
	ev.SeverityID = 5
	w.Submit(ctx, ev)
	w.Drain(ctx)
	if _, err := eng.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if got := alertsByRule(t, repo)["Critical event"]; len(got) != 1 {
		t.Errorf("critical alerts = %+v", got)
	}
}

// flaky fails one rule's lookups while failing is set.
type flaky struct {
	*storage.Repository
	rule    string
	failing bool
}

func (f *flaky) NewMatches(ctx context.Context, ru storage.Rule, afterSeq, maxSeq int64) ([]storage.RuleGroup, error) {
	if f.failing && ru.Name == f.rule {
		return nil, errors.New("database is locked")
	}
	return f.Repository.NewMatches(ctx, ru, afterSeq, maxSeq)
}

// A rule that fails once looks at the same events again on the next check,
// instead of skipping them, and the other rules carry on meanwhile.
func TestFailedRuleRetriesItsEvents(t *testing.T) {
	repo, w, _ := setup(t)
	ctx := context.Background()
	store := &flaky{Repository: repo, rule: "SSH brute force", failing: true}
	eng := New(store, nil)
	now := time.Now()
	for i := 0; i < 12; i++ {
		ev := &ocsf.Event{Time: now.Add(time.Duration(i) * time.Second).UnixMilli(), CategoryUID: 3, ClassUID: 3002, ActivityID: 1, SeverityID: 5,
			Message: "Failed password for root from 198.51.100.9", SrcEndpoint: &ocsf.Endpoint{IP: "198.51.100.9"}}
		if err := w.Submit(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	w.Drain(ctx)
	if _, err := eng.Check(ctx); err != nil {
		t.Fatal(err)
	}
	got := alertsByRule(t, repo)
	if len(got["SSH brute force"]) != 0 || len(got["Critical event"]) == 0 {
		t.Fatalf("while failing: brute force %d, critical %d", len(got["SSH brute force"]), len(got["Critical event"]))
	}
	store.failing = false
	if _, err := eng.Check(ctx); err != nil {
		t.Fatal(err)
	}
	got = alertsByRule(t, repo)
	if b := got["SSH brute force"]; len(b) != 1 || b[0].Count != 12 {
		t.Errorf("after recovering: brute force alerts %+v", b)
	}
	if c := got["Critical event"]; len(c) != 1 || c[0].Count != 12 {
		t.Errorf("critical event counted again: %+v", c)
	}
}

func failedPasswords(t *testing.T, repo *storage.Repository, ip string, times ...time.Time) {
	t.Helper()
	var recs []storage.Record
	for _, at := range times {
		recs = append(recs, storage.Record{Timestamp: at.UnixMilli(), CategoryUID: 3, ClassUID: 3002, SeverityID: 3,
			SrcIP: ip, RawData: "sshd: Failed password for root from " + ip})
	}
	if err := repo.InsertBatch(context.Background(), recs); err != nil {
		t.Fatal(err)
	}
}

// A brute force that spans midnight is split across two day files; the
// window counts both.
func TestWindowAcrossMidnight(t *testing.T) {
	repo, _, eng := setup(t)
	ctx := context.Background()
	midnight := time.Now().UTC().Truncate(24 * time.Hour)
	var times []time.Time
	for i := 0; i < 12; i++ {
		times = append(times, midnight.Add(time.Duration(i-6)*10*time.Second)) // 23:59:00 to 00:00:50
	}
	failedPasswords(t, repo, "198.51.100.1", times...)
	if _, err := eng.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if b := alertsByRule(t, repo)["SSH brute force"]; len(b) != 1 || b[0].Count != 12 {
		t.Errorf("brute force across midnight = %+v", b)
	}
}

// Events that arrive late are filed in an older day; the engine still sees
// them as new.
func TestLateEventsInOldDay(t *testing.T) {
	repo, _, eng := setup(t)
	ctx := context.Background()
	failedPasswords(t, repo, "198.51.100.2", time.Now())
	if _, err := eng.Check(ctx); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-3 * 24 * time.Hour)
	var times []time.Time
	for i := 0; i < 10; i++ {
		times = append(times, old.Add(time.Duration(i)*time.Second))
	}
	failedPasswords(t, repo, "198.51.100.3", times...)
	if _, err := eng.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if b := alertsByRule(t, repo)["SSH brute force"]; len(b) != 1 || b[0].GroupValue != "198.51.100.3" || b[0].Count != 10 {
		t.Errorf("late brute force = %+v", b)
	}
}

// A volume rule counts what one source sent in the last window: more than a
// number raises an alert (and keeps the peak), fewer than one raises it only
// once the rule and SIEMLite have been there for a whole window.
func TestVolumeRules(t *testing.T) {
	repo, w, eng := setup(t)
	ctx := context.Background()
	noisy, err := repo.CreateTokenSource(ctx, "noisy", "k1", nil, false, 1)
	if err != nil {
		t.Fatal(err)
	}
	quiet, err := repo.CreateTokenSource(ctx, "quiet", "k2", nil, false, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	eng.now = func() time.Time { return now }
	eng.started = now.Add(-time.Hour)
	send := func(src int64, n int, at time.Time) {
		for i := 0; i < n; i++ {
			if err := w.SubmitWith(ctx, event(at.Add(-time.Duration(i)*time.Second), "hello", "10.0.0.1"), ingest.SubmitOptions{SourceID: src}); err != nil {
				t.Fatal(err)
			}
		}
		w.Drain(ctx)
	}
	save := func(name, kind string, src int64, threshold, window int, updated time.Time) {
		t.Helper()
		if _, err := repo.SaveRule(ctx, storage.Rule{Name: name, Kind: kind, Enabled: true, Severity: 4, SourceID: &src,
			Threshold: threshold, WindowMinutes: window}, updated.UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	old := now.Add(-time.Hour)
	save("noisy over 20", storage.RuleVolumeOver, noisy, 20, 10, old)
	save("noisy under 5", storage.RuleVolumeUnder, noisy, 5, 10, old)
	save("quiet under 5", storage.RuleVolumeUnder, quiet, 5, 10, old)
	save("quiet over 20", storage.RuleVolumeOver, quiet, 20, 10, old)

	send(noisy, 15, now)
	send(quiet, 2, now)
	if _, err := eng.Check(ctx); err != nil {
		t.Fatal(err)
	}
	got := alertsByRule(t, repo)
	if len(got["noisy over 20"]) != 0 || len(got["noisy under 5"]) != 0 || len(got["quiet over 20"]) != 0 {
		t.Errorf("alerts with the counts inside the limits: %v", got)
	}
	if a := got["quiet under 5"]; len(a) != 1 || a[0].Count != 2 || a[0].Severity != 4 || a[0].Status != "open" {
		t.Errorf("quiet under 5 = %+v", a)
	}

	// More arrive: the "more than" rule fires, once, and keeps the peak.
	send(noisy, 10, now)
	eng.Check(ctx)
	eng.Check(ctx)
	if a := alertsByRule(t, repo)["noisy over 20"]; len(a) != 1 || a[0].Count != 25 {
		t.Errorf("noisy over 20 = %+v", a)
	}
	// The window moves on: the alert stays open, still at its peak, and the
	// source now counts as quiet.
	now = now.Add(30 * time.Minute)
	eng.Check(ctx)
	got = alertsByRule(t, repo)
	if a := got["noisy over 20"]; len(a) != 1 || a[0].Count != 25 || a[0].Status != "open" {
		t.Errorf("noisy over 20 after the window = %+v", a)
	}
	if a := got["noisy under 5"]; len(a) != 1 || a[0].Count != 0 {
		t.Errorf("noisy under 5 after the window = %+v", a)
	}
	if a := got["quiet under 5"]; len(a) != 1 || a[0].Count != 0 {
		t.Errorf("quiet under 5 keeps the lowest = %+v", a)
	}
}

// A "fewer than" rule that is new, edited or was running when SIEMLite started
// says nothing until a whole window has passed.
func TestVolumeUnderWaitsAWholeWindow(t *testing.T) {
	repo, _, eng := setup(t)
	ctx := context.Background()
	src, err := repo.CreateTokenSource(ctx, "s", "k", nil, false, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	eng.now = func() time.Time { return now }
	eng.started = now.Add(-time.Hour)
	if _, err := repo.SaveRule(ctx, storage.Rule{Name: "silent", Kind: storage.RuleVolumeUnder, Enabled: true, Severity: 3, SourceID: &src,
		Threshold: 1, WindowMinutes: 10}, now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	eng.Check(ctx)
	if got := alertsByRule(t, repo)["silent"]; len(got) != 0 {
		t.Fatalf("a rule just made alerted at once: %+v", got)
	}
	now = now.Add(11 * time.Minute)
	eng.Check(ctx)
	if got := alertsByRule(t, repo)["silent"]; len(got) != 1 {
		t.Fatalf("no alert after a whole window of silence: %+v", got)
	}
	// SIEMLite starting just now holds a new alert back the same way.
	if _, err := repo.SaveRule(ctx, storage.Rule{Name: "restarted", Kind: storage.RuleVolumeUnder, Enabled: true, Severity: 3, SourceID: &src,
		Threshold: 1, WindowMinutes: 10}, now.Add(-time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	eng.started = now
	eng.Check(ctx)
	if got := alertsByRule(t, repo)["restarted"]; len(got) != 0 {
		t.Fatalf("alerted straight after a restart: %+v", got)
	}
}

// Closing a volume alert settles the burst (or the silence) it was about. A "more than" rule
// counts only the events since the close, so the same burst still in the window doesn't open it
// again at every check (each opening notifies and strikes a block list); a "fewer than" rule
// waits a whole window after the close. A new burst, or silence that goes on, opens a new alert.
func TestClosedVolumeAlertDoesNotReopenFromSameBurst(t *testing.T) {
	repo, w, eng := setup(t)
	ctx := context.Background()
	loud, err := repo.CreateTokenSource(ctx, "loud", "k1", nil, false, 1)
	if err != nil {
		t.Fatal(err)
	}
	quiet, err := repo.CreateTokenSource(ctx, "quiet", "k2", nil, false, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	eng.now = func() time.Time { return now }
	eng.started = now.Add(-2 * time.Hour)
	told := map[string]int{}
	eng.SetNotifier(func(_ context.Context, o Opened) { told[o.Rule.Name]++ })
	for _, r := range []storage.Rule{
		{Name: "over", Kind: storage.RuleVolumeOver, SourceID: &loud, Threshold: 20, WindowMinutes: 60},
		{Name: "under", Kind: storage.RuleVolumeUnder, SourceID: &quiet, Threshold: 5, WindowMinutes: 10},
	} {
		r.Enabled, r.Severity = true, 4
		if _, err := repo.SaveRule(ctx, r, now.Add(-2*time.Hour).UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	send := func(n int, at time.Time) {
		for i := 0; i < n; i++ {
			if err := w.SubmitWith(ctx, event(at.Add(-time.Duration(i)*time.Second), "hello", "10.0.0.1"), ingest.SubmitOptions{SourceID: loud}); err != nil {
				t.Fatal(err)
			}
		}
		w.Drain(ctx)
	}
	closeAll := func(name string) {
		t.Helper()
		for _, a := range alertsByRule(t, repo)[name] {
			if a.Status != storage.AlertClosed {
				if _, err := repo.SetAlertStatus(ctx, a.ID, storage.AlertClosed, "test", "closed in the test", now.UnixMilli()); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	send(30, now)
	check(t, eng)
	got := alertsByRule(t, repo)
	if len(got["over"]) != 1 || got["over"][0].Count != 30 || len(got["under"]) != 1 {
		t.Fatalf("first check: %+v", got)
	}
	// Closed three times with no new events, a minute apart: the burst is still in the window.
	for i := 0; i < 3; i++ {
		closeAll("over")
		closeAll("under")
		now = now.Add(time.Minute)
		check(t, eng)
	}
	got = alertsByRule(t, repo)
	if len(got["over"]) != 1 || told["over"] != 1 {
		t.Errorf("more than: %d alerts, %d announced; want 1 (%+v)", len(got["over"]), told["over"], got["over"])
	}
	if len(got["under"]) != 1 || told["under"] != 1 {
		t.Errorf("fewer than: %d alerts, %d announced; want 1 (%+v)", len(got["under"]), told["under"], got["under"])
	}
	// 15 more after the close: with the old 30 that is 45 in the window, but only 15 since the close.
	send(15, now)
	check(t, eng)
	if got := alertsByRule(t, repo)["over"]; len(got) != 1 {
		t.Errorf("a closed alert reopened from events counted before the close: %+v", got)
	}
	// 6 more make 21 since the close: a new burst, and a new alert that counts only it.
	now = now.Add(time.Minute)
	send(6, now)
	check(t, eng)
	if got := alertsByRule(t, repo)["over"]; len(got) != 2 || got[0].Status != storage.AlertOpen || got[0].Count != 21 || told["over"] != 2 {
		t.Errorf("a new burst after the close: %+v (announced %d)", got, told["over"])
	}
	// The quiet source stays quiet for a whole window after its alert was closed: it is said again.
	now = now.Add(10 * time.Minute)
	check(t, eng)
	if got := alertsByRule(t, repo)["under"]; len(got) != 2 || told["under"] != 2 {
		t.Errorf("silence for a whole window after the close: %+v (announced %d)", got, told["under"])
	}
}

// The count is one source's events in the window, by event time: another
// source's events, and events outside the window (a late batch stored under
// its real date, or one dated ahead), don't count.
func TestCountSourceEvents(t *testing.T) {
	repo, w, _ := setup(t)
	ctx := context.Background()
	a, _ := repo.CreateTokenSource(ctx, "a", "ka", nil, false, 1)
	b, _ := repo.CreateTokenSource(ctx, "b", "kb", nil, false, 1)
	now := time.Now()
	send := func(src int64, at time.Time, n int) {
		for i := 0; i < n; i++ {
			if err := w.SubmitWith(ctx, event(at.Add(time.Duration(i)*time.Millisecond), "x", "10.0.0.1"), ingest.SubmitOptions{SourceID: src}); err != nil {
				t.Fatal(err)
			}
		}
	}
	send(a, now.Add(-2*time.Minute), 3)   // in the window
	send(a, now.Add(-20*time.Minute), 4)  // before it
	send(a, now.Add(-40*24*time.Hour), 5) // a late batch, in an older day
	send(b, now.Add(-2*time.Minute), 7)   // another source
	w.Drain(ctx)
	from, to := now.Add(-10*time.Minute).UnixMilli(), now.UnixMilli()
	for _, tc := range []struct {
		src  int64
		want int64
	}{{a, 3}, {b, 7}, {a + b + 100, 0}} {
		if got, err := repo.CountSourceEvents(ctx, tc.src, from, to, 0); err != nil || got != tc.want {
			t.Errorf("source %d: %d events, %v (want %d)", tc.src, got, err, tc.want)
		}
	}
	if got, _ := repo.CountSourceEvents(ctx, a, now.Add(-30*time.Minute).UnixMilli(), to, 0); got != 7 {
		t.Errorf("a wider window = %d, want 7", got)
	}
	if got, _ := repo.CountSourceEvents(ctx, a, now.Add(-41*24*time.Hour).UnixMilli(), to, 0); got != 12 {
		t.Errorf("a window reaching the late batch = %d, want 12", got)
	}
}

// A volume rule keeps no search or grouping, however it was saved.
func TestVolumeRuleDropsSearchAndGrouping(t *testing.T) {
	repo, _, _ := setup(t)
	ctx := context.Background()
	src, _ := repo.CreateTokenSource(ctx, "s", "k", nil, false, 1)
	sev := 3
	id, err := repo.SaveRule(ctx, storage.Rule{Name: "v", Kind: storage.RuleVolumeOver, Enabled: true, Severity: 3, SourceID: &src,
		Query: "failed", MinSeverity: &sev, ThreatOnly: true, GroupBy: "src_ip", Threshold: 5, WindowMinutes: 5}, 1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetRule(ctx, id)
	if err != nil || got.Query != "" || got.MinSeverity != nil || got.ThreatOnly || got.GroupBy != "" || got.SourceID == nil {
		t.Errorf("saved volume rule = %+v, %v", got, err)
	}
}

// A catch-up batch that holds an old burst and a later lone event still raises
// the burst: the window isn't anchored only at the newest event.
func TestOldBurstInCatchUpBatch(t *testing.T) {
	repo, _, eng := setup(t)
	ctx := context.Background()
	base := time.Now().Add(-5 * time.Hour)
	var burst []time.Time
	for i := 0; i < 12; i++ {
		burst = append(burst, base.Add(time.Duration(i)*20*time.Second))
	}
	failedPasswords(t, repo, "203.0.113.5", append(burst, base.Add(4*time.Hour))...)
	if _, err := eng.Check(ctx); err != nil {
		t.Fatal(err)
	}
	got := alertsByRule(t, repo)["SSH brute force"]
	if len(got) != 1 || got[0].GroupValue != "203.0.113.5" || got[0].Count != 12 {
		t.Fatalf("old burst in a batch with a later event: %+v", got)
	}
}

// failsRaise fails the first RaiseAlerts call.
type failsRaise struct {
	*storage.Repository
	failed bool
}

func (f *failsRaise) RaiseAlerts(ctx context.Context, ru storage.Rule, r []storage.AlertRaise, now int64) ([]bool, error) {
	if !f.failed {
		f.failed = true
		return nil, errors.New("database is locked")
	}
	return f.Repository.RaiseAlerts(ctx, ru, r, now)
}

// A failure while raising a rule's alerts leaves none of them counted, so the
// retry doesn't count any group twice.
func TestFailedRaiseIsNotCountedTwice(t *testing.T) {
	repo, w, _ := setup(t)
	ctx := context.Background()
	eng := New(&failsRaise{Repository: repo}, nil)
	now := time.Now()
	for i := 0; i < 12; i++ {
		ev := &ocsf.Event{Time: now.Add(time.Duration(i) * time.Second).UnixMilli(), CategoryUID: 3, ClassUID: 3002, ActivityID: 1, SeverityID: 5,
			Message: "Failed password for root from 198.51.100.9", SrcEndpoint: &ocsf.Endpoint{IP: "198.51.100.9"}}
		if err := w.Submit(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	w.Drain(ctx)
	for i := 0; i < 3; i++ {
		eng.Check(ctx)
	}
	got := alertsByRule(t, repo)
	if b := got["SSH brute force"]; len(b) != 1 || b[0].Count != 12 {
		t.Errorf("brute force alerts after a failed raise: %+v", b)
	}
	if c := got["Critical event"]; len(c) != 1 || c[0].Count != 12 {
		t.Errorf("critical event alerts after a failed raise: %+v", c)
	}
}

// Closing an alert settles the events that counted toward it: one more event
// afterwards must not combine with them to open the same alert again, though
// a whole new burst still does (TestThresholdWindowAndDedupe).
func TestClosedAlertDoesNotRefireFromOldEvents(t *testing.T) {
	repo, w, eng := setup(t)
	ctx := context.Background()
	clock := time.Now().Add(-time.Hour)
	send := func(n int) {
		for i := 0; i < n; i++ {
			clock = clock.Add(time.Second)
			if err := w.Submit(ctx, event(clock, "Failed password for root from 192.0.2.1", "192.0.2.1")); err != nil {
				t.Fatal(err)
			}
		}
		w.Drain(ctx)
	}
	send(10)
	eng.Check(ctx)
	got := alertsByRule(t, repo)["SSH brute force"]
	if len(got) != 1 {
		t.Fatalf("burst: %+v", got)
	}
	if _, err := repo.SetAlertStatus(ctx, got[0].ID, storage.AlertClosed, "test", "closed in the test", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	// One straggler after the close: the ten before it are already dealt with.
	send(1)
	eng.Check(ctx)
	if got := alertsByRule(t, repo)["SSH brute force"]; len(got) != 1 {
		t.Fatalf("a closed alert fired again from old events: %+v", got)
	}
	// A new burst of ten after the close still opens a new alert.
	send(10)
	eng.Check(ctx)
	if got := alertsByRule(t, repo)["SSH brute force"]; len(got) != 2 {
		t.Fatalf("new burst after close: %+v", got)
	}
}

// Events that arrived before the close but hadn't been checked yet were
// already part of what the person closed.
func TestClosedBeforeCheckDoesNotCountEarlierEvents(t *testing.T) {
	repo, w, eng := setup(t)
	ctx := context.Background()
	clock := time.Now().Add(-time.Hour)
	send := func(n int) {
		for i := 0; i < n; i++ {
			clock = clock.Add(time.Second)
			if err := w.Submit(ctx, event(clock, "Failed password for root from 192.0.2.1", "192.0.2.1")); err != nil {
				t.Fatal(err)
			}
		}
		w.Drain(ctx)
	}
	send(10)
	eng.Check(ctx)
	got := alertsByRule(t, repo)["SSH brute force"]
	if _, err := repo.SetAlertStatus(ctx, got[0].ID, storage.AlertClosed, "test", "closed in the test", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	send(9) // stored but not checked yet when the alert is closed
	if _, err := repo.SetAlertStatus(ctx, got[0].ID, storage.AlertClosed, "test", "closed in the test", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	eng.Check(ctx)
	if got := alertsByRule(t, repo)["SSH brute force"]; len(got) != 1 {
		t.Fatalf("unchecked events before the close: %+v", got)
	}
}

// closesMidCheck closes a rule's open alerts just before the engine raises them, once armed: an
// analyst closing an alert after the check counted its group but before it stored the result.
type closesMidCheck struct {
	*storage.Repository
	armed bool
}

func (c *closesMidCheck) RaiseAlerts(ctx context.Context, ru storage.Rule, r []storage.AlertRaise, now int64) ([]bool, error) {
	if c.armed {
		c.armed = false
		list, err := c.Repository.AlertsOfRule(ctx, ru.ID)
		if err != nil {
			return nil, err
		}
		for _, a := range list {
			if a.Status != storage.AlertClosed {
				if _, err := c.SetAlertStatus(ctx, a.ID, storage.AlertClosed, "test", "closed mid-check", now); err != nil {
					return nil, err
				}
			}
		}
	}
	return c.Repository.RaiseAlerts(ctx, ru, r, now)
}

// An alert closed while a check runs covered the events that check counted (they arrived before the
// close): no new alert opens from them, whether the group still reached the threshold or only had an
// open alert to add to. The next burst is counted afresh.
func TestAlertClosedDuringCheckDoesNotReopen(t *testing.T) {
	repo, _, _ := setup(t)
	ctx := context.Background()
	store := &closesMidCheck{Repository: repo}
	eng := New(store, nil)
	opened := 0
	eng.SetNotifier(func(_ context.Context, o Opened) {
		if o.Rule.Name == "SSH brute force" {
			opened++
		}
	})
	clock := time.Now().Add(-2 * time.Hour)
	fail := func(n int, gap time.Duration) {
		var times []time.Time
		for i := 0; i < n; i++ {
			clock = clock.Add(gap)
			times = append(times, clock)
		}
		failedPasswords(t, repo, "192.0.2.7", times...)
	}
	brute := func() []storage.Alert { return alertsByRule(t, repo)["SSH brute force"] }
	fail(10, time.Second)
	check(t, eng)
	if got := brute(); len(got) != 1 || got[0].Count != 10 {
		t.Fatalf("burst: %+v", got)
	}
	// An 11th failure; the alert is closed between the count (11, at the threshold) and the raise.
	fail(1, time.Second)
	store.armed = true
	check(t, eng)
	if got := brute(); len(got) != 1 || got[0].Status != storage.AlertClosed {
		t.Fatalf("an alert closed mid-check opened again from the events it covered: %+v", got)
	}
	// Reopened, then a lone failure long after the burst (1 in the window, below the threshold): it
	// would only be added to the open alert, which is closed before the raise.
	if _, err := repo.SetAlertStatus(ctx, brute()[0].ID, storage.AlertOpen, "test", "", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Hour)
	fail(1, time.Second)
	store.armed = true
	check(t, eng)
	if got := brute(); len(got) != 1 || got[0].Status != storage.AlertClosed {
		t.Fatalf("one failure opened an alert below the threshold: %+v", got)
	}
	// A new burst after the close opens a new alert, counting only itself.
	fail(10, time.Second)
	check(t, eng)
	if got := brute(); len(got) != 2 || got[0].Status != storage.AlertOpen || got[0].Count != 10 {
		t.Fatalf("a new burst: %+v", got)
	}
	if opened != 2 {
		t.Errorf("announced %d alerts, want 2", opened)
	}
}

// A rule counted for each source raises one alert per source, shown by the
// source's name; the alert's events are the ones from that source.
func TestRuleCountedPerSource(t *testing.T) {
	repo, _, eng := setup(t)
	ctx := context.Background()
	a, _ := repo.CreateTokenSource(ctx, "web-1", "ka", nil, false, 1)
	b, _ := repo.CreateTokenSource(ctx, "db-1", "kb", nil, false, 1)
	now := time.Now()
	var recs []storage.Record
	for i := 0; i < 6; i++ { // 6 from web-1, 3 from db-1: only web-1 reaches 5
		recs = append(recs, storage.Record{Timestamp: now.Add(-time.Duration(i) * time.Second).UnixMilli(), SourceID: a, CategoryUID: 3, ClassUID: 3002, SeverityID: 3, RawData: "boom"})
	}
	for i := 0; i < 3; i++ {
		recs = append(recs, storage.Record{Timestamp: now.Add(-time.Duration(i) * time.Second).UnixMilli(), SourceID: b, CategoryUID: 3, ClassUID: 3002, SeverityID: 3, RawData: "boom"})
	}
	if err := repo.InsertBatch(ctx, recs); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.SaveRule(ctx, storage.Rule{Name: "per source", Enabled: true, Severity: 3, Query: "boom", GroupBy: "source", Threshold: 5, WindowMinutes: 10}, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Check(ctx); err != nil {
		t.Fatal(err)
	}
	got := alertsByRule(t, repo)["per source"]
	if len(got) != 1 || got[0].GroupBy != "source" || got[0].Count != 6 || got[0].GroupValue != strconv.FormatInt(a, 10) || got[0].GroupLabel != "web-1" {
		t.Fatalf("alerts = %+v", got)
	}
	if n := repo.GroupDisplay(ctx, "source", got[0].GroupValue); n != "web-1" {
		t.Errorf("GroupDisplay = %q", n)
	}
	if n := repo.GroupDisplay(ctx, "source", "9999"); n != "Deleted source" {
		t.Errorf("a deleted source = %q", n)
	}
	if n := repo.GroupDisplay(ctx, "host", "h1"); n != "h1" {
		t.Errorf("other groups are shown as they are, got %q", n)
	}
}

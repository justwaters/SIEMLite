package alerts

import (
	"context"
	"testing"
	"time"

	"siemlite/pkg/ingest"
	"siemlite/pkg/storage"
)

// volumeRig is an engine with one volume rule on source a, and a clock the test moves.
type volumeRig struct {
	t    *testing.T
	repo *storage.Repository
	w    *ingest.Worker
	eng  *Engine
	now  time.Time
	a, b int64
	rule storage.Rule
}

func newVolumeRig(t *testing.T, kind string, window int) *volumeRig {
	t.Helper()
	repo, w, eng := setup(t)
	ctx := context.Background()
	v := &volumeRig{t: t, repo: repo, w: w, eng: eng, now: time.Now()}
	var err error
	if v.a, err = repo.CreateTokenSource(ctx, "a", "k1", nil, false, 1); err != nil {
		t.Fatal(err)
	}
	if v.b, err = repo.CreateTokenSource(ctx, "b", "k2", nil, false, 1); err != nil {
		t.Fatal(err)
	}
	eng.now = func() time.Time { return v.now }
	eng.started = v.now.Add(-48 * time.Hour)
	v.rule = storage.Rule{Name: "V", Kind: kind, SourceID: &v.a, Threshold: 20, WindowMinutes: window, Enabled: true, Severity: 4}
	if v.rule.ID, err = repo.SaveRule(ctx, v.rule, v.now.Add(-48*time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	return v
}

// send stores n events of a source, stamped from at on.
func (v *volumeRig) send(source int64, n int, at time.Time) {
	v.t.Helper()
	for i := 0; i < n; i++ {
		if err := v.w.SubmitWith(context.Background(), event(at.Add(time.Duration(i)*time.Millisecond), "hello", "10.0.0.1"),
			ingest.SubmitOptions{SourceID: source}); err != nil {
			v.t.Fatal(err)
		}
	}
	v.w.Drain(context.Background())
}

func (v *volumeRig) closeAll() {
	v.t.Helper()
	for _, a := range alertsByRule(v.t, v.repo)["V"] {
		if a.Status != storage.AlertClosed {
			if _, err := v.repo.SetAlertStatus(context.Background(), a.ID, storage.AlertClosed, "test", "closed in the test", v.now.UnixMilli()); err != nil {
				v.t.Fatal(err)
			}
		}
	}
}

// checkFor checks every step for d.
func (v *volumeRig) checkFor(d, step time.Duration) {
	v.t.Helper()
	for ; d > 0; d -= step {
		v.now = v.now.Add(step)
		check(v.t, v.eng)
	}
}

func (v *volumeRig) want(n int, why string) {
	v.t.Helper()
	if got := alertsByRule(v.t, v.repo)["V"]; len(got) != n {
		v.t.Fatalf("%s: %d alerts, want %d: %+v", why, len(got), n, got)
	}
}

// What a close covered goes by when events arrived, not by the time they carry: a burst that
// arrives after it counts though stamped before it (a sender that batches, or a slow clock), and
// one that had arrived doesn't though stamped after it (a fast clock).
func TestVolumeCloseGoesByArrival(t *testing.T) {
	v := newVolumeRig(t, storage.RuleVolumeOver, 10)
	v.send(v.a, 30, v.now.Add(-time.Minute))
	v.send(v.a, 30, v.now.Add(3*time.Minute))
	check(t, v.eng)
	v.want(1, "the burst")
	v.now = v.now.Add(time.Minute)
	v.closeAll()
	v.checkFor(5*time.Minute, 30*time.Second)
	v.want(1, "events stamped ahead that had arrived before the close")
	v.now = v.now.Add(time.Minute)
	v.closeAll()
	v.send(v.a, 25, v.now.Add(-7*time.Minute)) // stamped before the close
	check(t, v.eng)
	v.want(2, "a new burst stamped before the close")
	for _, a := range alertsByRule(t, v.repo)["V"] {
		if a.Status == storage.AlertOpen && a.Count != 25 {
			t.Errorf("the new alert counts %d events, want its own 25", a.Count)
		}
	}
}

// An alert closed while the clock was a day ahead doesn't silence the rule once the clock is right.
func TestVolumeCloseFromTheFuture(t *testing.T) {
	for _, kind := range []string{storage.RuleVolumeOver, storage.RuleVolumeUnder} {
		t.Run(kind, func(t *testing.T) {
			v := newVolumeRig(t, kind, 10)
			over := kind == storage.RuleVolumeOver
			if over {
				v.send(v.a, 30, v.now.Add(-time.Minute))
			}
			check(t, v.eng)
			v.want(1, "first")
			right := v.now
			v.now = right.Add(24 * time.Hour)
			v.closeAll()
			v.now = right.Add(time.Hour)
			if over {
				v.send(v.a, 30, v.now.Add(-time.Minute))
			}
			check(t, v.eng)
			v.want(2, "after the clock was corrected")
			// Closed with the right clock, it stays closed, for a window.
			v.closeAll()
			v.checkFor(5*time.Minute, time.Minute)
			v.want(2, "closed with the right clock")
		})
	}
}

// volumeClosesMidCheck closes a rule's alerts between the count and the raise.
type volumeClosesMidCheck struct {
	*storage.Repository
	close func()
}

func (c *volumeClosesMidCheck) RaiseVolumeAlert(ctx context.Context, ru storage.Rule, count, first, last, seen, now int64) (bool, error) {
	if c.close != nil {
		c.close()
		c.close = nil
	}
	return c.Repository.RaiseVolumeAlert(ctx, ru, count, first, last, seen, now)
}

// A volume alert closed while the check runs settles what was counted, also for a silence (no
// event arrives, so arrival numbers can't tell) and with a clock that was set back.
func TestVolumeAlertClosedDuringCheck(t *testing.T) {
	for _, kind := range []string{storage.RuleVolumeOver, storage.RuleVolumeUnder} {
		t.Run(kind, func(t *testing.T) {
			v := newVolumeRig(t, kind, 10)
			store := &volumeClosesMidCheck{Repository: v.repo}
			v.eng.store = store
			if kind == storage.RuleVolumeOver {
				v.send(v.a, 30, v.now.Add(-time.Minute))
			}
			check(t, v.eng)
			v.want(1, "first")
			store.close = func() {
				real := v.now
				v.now = real.Add(-time.Hour)
				v.closeAll()
				v.now = real
			}
			check(t, v.eng)
			v.want(1, "closed during the check")
		})
	}
}

// Closes from before a rule was pointed at another source, or changed kind, don't hold it back;
// any other edit leaves the old burst settled.
func TestClosesBeforeARuleIsRetargeted(t *testing.T) {
	ctx := context.Background()
	save := func(v *volumeRig) {
		t.Helper()
		v.now = v.now.Add(time.Minute)
		if _, err := v.repo.SaveRule(ctx, v.rule, v.now.UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("source", func(t *testing.T) {
		v := newVolumeRig(t, storage.RuleVolumeOver, 60)
		v.send(v.a, 30, v.now.Add(-time.Minute))
		v.send(v.b, 40, v.now.Add(-time.Minute))
		check(t, v.eng)
		v.closeAll()
		v.rule.Threshold, v.rule.Severity, v.rule.Name = 10, 5, "V"
		save(v)
		check(t, v.eng)
		v.want(1, "another edit reopened the old burst")
		v.rule.SourceID = &v.b
		save(v)
		check(t, v.eng)
		v.want(2, "the other source's burst")
		v.closeAll() // no event has arrived since the change: this close counts all the same
		v.checkFor(5*time.Minute, time.Minute)
		v.want(2, "closed after the change")
		v.rule.Threshold = 11
		save(v)
		check(t, v.eng)
		v.want(2, "an edit after the change")
	})
	t.Run("kind", func(t *testing.T) {
		v := newVolumeRig(t, storage.RuleVolumeUnder, 60)
		v.rule.Threshold = 100
		save(v)
		v.now = v.now.Add(time.Hour)
		v.send(v.a, 30, v.now.Add(-time.Minute))
		check(t, v.eng)
		v.want(1, "fewer than 100")
		v.closeAll()
		v.rule.Kind, v.rule.Threshold = storage.RuleVolumeOver, 20
		save(v)
		check(t, v.eng)
		v.want(2, "more than 20")
	})
	t.Run("match rule", func(t *testing.T) {
		v := newVolumeRig(t, storage.RuleMatch, 60)
		v.rule.GroupBy, v.rule.Threshold = "src_ip", 5
		save(v)
		v.send(v.a, 5, v.now.Add(-time.Minute))
		v.send(v.b, 4, v.now.Add(-time.Minute))
		check(t, v.eng)
		v.want(1, "source a")
		v.closeAll()
		v.rule.SourceID = &v.b
		save(v)
		v.send(v.b, 1, v.now)
		check(t, v.eng)
		v.want(2, "source b's fifth event")
		v.closeAll()
		v.rule.SourceID = nil // every source: b's events were covered
		save(v)
		v.send(v.b, 1, v.now)
		check(t, v.eng)
		v.want(2, "widening the rule reopened the old events")
	})
}

// A sign-in that had arrived when the user's improbable travel alert was closed opens no other,
// whether it wasn't checked yet or the alert was closed while it was; one arriving afterwards does.
func TestTravelSignInBeforeTheClose(t *testing.T) {
	repo, eng, told := travelSetup(t)
	ctx := context.Background()
	store := &closesMidCheck{Repository: repo}
	eng.store = store
	t0 := time.Now().Add(-20 * time.Hour)
	travel := func() []storage.Alert { return alertsByRule(t, repo)[storage.TravelRuleName] }
	insert(t, repo, signin("alice", "81.2.69.1", "auth.success", &london, t0),
		signin("alice", "1.128.0.1", "auth.success", &sydney, t0.Add(2*time.Hour)))
	check(t, eng)
	insert(t, repo, signin("alice", "81.2.69.1", "auth.success", &london, t0.Add(4*time.Hour)))
	id := travel()[0].ID
	if _, err := repo.SetAlertStatus(ctx, id, storage.AlertClosed, "test", "closed in the test", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	check(t, eng)
	if got := travel(); len(got) != 1 {
		t.Fatalf("a sign-in from before the close opened an alert: %+v", got)
	}
	if _, err := repo.SetAlertStatus(ctx, id, storage.AlertOpen, "test", "", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	insert(t, repo, signin("alice", "1.128.0.1", "auth.success", &sydney, t0.Add(6*time.Hour)))
	store.armed = true
	check(t, eng)
	if got := travel(); len(got) != 1 {
		t.Fatalf("an alert closed during the check opened again: %+v", got)
	}
	insert(t, repo, signin("alice", "81.2.69.1", "auth.success", &london, t0.Add(8*time.Hour)))
	check(t, eng)
	if got := travel(); len(got) != 2 || len(*told) != 2 {
		t.Fatalf("a sign-in after the close: %+v (announced %d)", got, len(*told))
	}
}

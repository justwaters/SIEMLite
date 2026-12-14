package alerts

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"siemlite/pkg/blocklist"
	"siemlite/pkg/search"
	"siemlite/pkg/storage"
)

// A rule grouped by source address with a block list strikes each alerting address: the address
// lands on the list at level 1, the alert says so, and blocked=true then finds its events. A rule
// whose severity is below the list's minimum raises its alert but blocks nothing.
func TestAlertStrikesTheBlockList(t *testing.T) {
	repo, w, eng := setup(t)
	ctx := context.Background()
	bl := blocklist.New(repo, nil, nil, nil)
	eng.SetBlocker(bl.StrikeAlert)
	var told []Opened
	eng.SetNotifier(func(_ context.Context, o Opened) { told = append(told, o) })
	name := "Edge firewall"
	list, _, err := bl.CreateList(ctx, blocklist.ListSpec{Name: &name, Kind: storage.BlockDynamic})
	if err != nil {
		t.Fatal(err)
	}
	high := storage.Rule{Name: "SSH guessing", Enabled: true, Severity: 4, Query: "password", GroupBy: "src_ip",
		Threshold: 3, WindowMinutes: 10, BlockListID: &list.ID}
	low := storage.Rule{Name: "Port probe", Enabled: true, Severity: 3, Query: "probe", GroupBy: "src_ip",
		Threshold: 1, WindowMinutes: 10, BlockListID: &list.ID}
	for _, ru := range []storage.Rule{high, low} {
		if _, err := repo.SaveRule(ctx, ru, time.Now().UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	if rules, _ := repo.ListRules(ctx); !strings.Contains(func() string {
		var s []string
		for _, r := range rules {
			if r.BlockListID != nil && *r.BlockListID == list.ID {
				s = append(s, r.Name)
			}
		}
		return strings.Join(s, ",")
	}(), "SSH guessing") {
		t.Fatal("the rule lost its block list")
	}
	// A user-grouped rule can't keep a block list.
	id, err := repo.SaveRule(ctx, storage.Rule{Name: "by user", Enabled: true, Severity: 5, GroupBy: "user", Threshold: 1, WindowMinutes: 5, BlockListID: &list.ID}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if ru, _ := repo.GetRule(ctx, id); ru.BlockListID != nil {
		t.Error("a rule grouped by user kept a block list")
	}

	now := time.Now()
	for i := 0; i < 3; i++ {
		if err := w.Submit(ctx, event(now.Add(time.Duration(i)*time.Second), "Failed password for root", "203.0.113.7")); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Submit(ctx, event(now, "port probe", "198.51.100.30")); err != nil {
		t.Fatal(err)
	}
	if err := w.Submit(ctx, event(now, "Failed password for admin", "192.0.2.200")); err != nil { // below the threshold
		t.Fatal(err)
	}
	w.Drain(ctx)
	if _, err := eng.Check(ctx); err != nil {
		t.Fatal(err)
	}

	got := alertsByRule(t, repo)
	if len(got["SSH guessing"]) != 1 || len(got["Port probe"]) != 1 {
		t.Fatalf("alerts = %+v", got)
	}
	a := got["SSH guessing"][0]
	if !strings.HasPrefix(a.BlockOutcome, "Blocked 203.0.113.7 on Edge firewall: level 1, until ") {
		t.Errorf("outcome = %q", a.BlockOutcome)
	}
	if p := got["Port probe"][0]; p.BlockOutcome != "Not blocked on Edge firewall: the alert's severity (medium) is below the list's minimum (high)" {
		t.Errorf("low outcome = %q", p.BlockOutcome)
	}
	st, err := bl.Status(ctx, netip.MustParseAddr("203.0.113.7"))
	if err != nil || len(st) != 1 || st[0].Level != 1 || !st[0].Active || len(st[0].Strikes) != 1 || st[0].Strikes[0].AlertID != a.ID || st[0].Strikes[0].RuleName != "SSH guessing" {
		t.Errorf("status = %+v %v", st, err)
	}
	if st, _ := bl.Status(ctx, netip.MustParseAddr("198.51.100.30")); len(st) != 0 {
		t.Errorf("the low-severity address was blocked: %+v", st)
	}
	var notified string
	for _, o := range told {
		if o.Rule.Name == "SSH guessing" {
			notified = o.Block
		}
	}
	if notified != a.BlockOutcome {
		t.Errorf("notifier told %q", notified)
	}

	// More events while the alert is open update it and don't strike again.
	if err := w.Submit(ctx, event(now.Add(5*time.Second), "Failed password for root", "203.0.113.7")); err != nil {
		t.Fatal(err)
	}
	w.Drain(ctx)
	if _, err := eng.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := bl.Status(ctx, netip.MustParseAddr("203.0.113.7")); len(st) != 1 || len(st[0].Strikes) != 1 {
		t.Errorf("an update struck again: %+v", st)
	}

	// blocked=true finds the blocked address's events; blocked=false the rest.
	count := func(q string) int {
		t.Helper()
		_, conds, _, err := search.ParseTerms(ctx, repo, q, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		recs, err := repo.Search(ctx, storage.Filter{Conds: conds, Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		return len(recs)
	}
	if n := count("blocked=true"); n != 4 {
		t.Errorf("blocked=true finds %d events, want 4", n)
	}
	if n := count("blocked=false"); n != 2 {
		t.Errorf("blocked=false finds %d events, want 2", n)
	}
	// A manual range counts too.
	mname := "Pinned"
	ml, _, err := bl.CreateList(ctx, blocklist.ListSpec{Name: &mname, Kind: storage.BlockManual})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bl.AddManual(ctx, ml.ID, []string{"198.51.100.0/24"}, "", "admin"); err != nil {
		t.Fatal(err)
	}
	if n := count("blocked=true"); n != 5 {
		t.Errorf("blocked=true with a range finds %d events, want 5", n)
	}
	if _, _, _, err := search.ParseTerms(ctx, repo, "blocked=maybe", false, nil); err == nil {
		t.Error("blocked=maybe was accepted")
	}
}

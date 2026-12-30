package blocklist

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"siemlite/pkg/audit"
	"siemlite/pkg/storage"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type auditLog struct {
	mu      sync.Mutex
	entries []audit.Entry
}

func (a *auditLog) Record(_ context.Context, e audit.Entry) {
	a.mu.Lock()
	a.entries = append(a.entries, e)
	a.mu.Unlock()
}

func (a *auditLog) actions() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, e := range a.entries {
		out = append(out, e.Action)
	}
	return out
}

func setup(t *testing.T) (*Service, *storage.Repository, *clock, *auditLog) {
	t.Helper()
	db, err := storage.Open(context.Background(), storage.Options{Path: filepath.Join(t.TempDir(), "b.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	repo := storage.NewRepository(db)
	c := &clock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	log := &auditLog{}
	s := New(repo, NewPeers(), log, nil)
	s.SetClock(c.now)
	return s, repo, c, log
}

func ptr[T any](v T) *T { return &v }

func dynamicList(t *testing.T, s *Service, name string) int64 {
	t.Helper()
	l, token, err := s.CreateList(context.Background(), ListSpec{Name: ptr(name), Kind: storage.BlockDynamic})
	if err != nil {
		t.Fatal(err)
	}
	if !tokenRe.MatchString(token) {
		t.Fatalf("token %q", token)
	}
	return l.ID
}

func TestLadderMath(t *testing.T) {
	l := DefaultLadder
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var st State
	want := []time.Duration{time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour, 365 * 24 * time.Hour, 365 * 24 * time.Hour}
	for i, d := range want {
		next, ignored := st.Strike(l, now)
		if ignored {
			t.Fatalf("strike %d ignored", i+1)
		}
		if next.Level != min(i+1, MaxLevel) || !next.Until.Equal(now.Add(d)) {
			t.Fatalf("strike %d: %+v, want level %d for %v", i+1, next, min(i+1, MaxLevel), d)
		}
		// A strike while blocked changes nothing.
		if again, ignored := next.Strike(l, now.Add(d/2)); !ignored || again != next {
			t.Fatalf("strike while blocked: %+v %v", again, ignored)
		}
		st = next
		now = next.Until.Add(time.Minute) // the block has ended; within the grace
	}
}

func TestLadderDecay(t *testing.T) {
	l := DefaultLadder
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	st, _ := State{}.Strike(l, start) // level 1 for an hour
	end := start.Add(time.Hour)
	// Within a day of the end: the next strike makes level 2.
	if next, _ := st.Strike(l, end.Add(23*time.Hour)); next.Level != 2 {
		t.Errorf("strike within the grace: level %d, want 2", next.Level)
	}
	// A day after the end: the level is gone, the next strike starts again at 1.
	if !st.Decayed(l, end.Add(24*time.Hour)) || st.Decayed(l, end.Add(24*time.Hour-time.Second)) {
		t.Error("decay boundary wrong")
	}
	if next, _ := st.Strike(l, end.Add(25*time.Hour)); next.Level != 1 {
		t.Errorf("strike after the grace: level %d, want 1", next.Level)
	}
	if e := st.Effective(l, end.Add(25*time.Hour)); e.Level != 0 {
		t.Errorf("effective after decay = %+v", e)
	}
	// Level 5 decays after level 5's duration.
	five := State{Level: 5, Until: start}
	if five.Decayed(l, start.Add(364*24*time.Hour)) || !five.Decayed(l, start.Add(365*24*time.Hour)) {
		t.Error("level 5 decay wrong")
	}
}

func TestLadderValidate(t *testing.T) {
	if err := DefaultLadder.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := DefaultLadder
	bad[2] = time.Hour // shorter than level 2
	if bad.Validate() == nil {
		t.Error("a decreasing ladder passed")
	}
	bad = DefaultLadder
	bad[0] = 0
	if bad.Validate() == nil {
		t.Error("a zero duration passed")
	}
	if got := LadderFromSeconds([]int64{1, 2}); got != DefaultLadder {
		t.Error("a short stored ladder isn't the default")
	}
}

// Striking through the service: levels 1 to 5 with a clock, level 5 again, ignored while blocked,
// unblock keeps the level and starts the decay clock, and the sweep forgets decayed entries.
func TestServiceStrikes(t *testing.T) {
	s, repo, c, log := setup(t)
	ctx := context.Background()
	id := dynamicList(t, s, "Edge firewall")
	ip := netip.MustParseAddr("203.0.113.7")
	strike := func() Result {
		t.Helper()
		r, err := s.Strike(ctx, id, ip, Strike{RuleName: "test", Severity: 4})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for level := 1; level <= 5; level++ {
		r := strike()
		if !r.Blocked || r.Level != level || !r.Until.Equal(c.now().Add(DefaultLadder.Dur(level))) {
			t.Fatalf("strike %d: %+v", level, r)
		}
		if !strings.HasPrefix(r.Sentence(), "Blocked 203.0.113.7 on Edge firewall: level ") {
			t.Errorf("sentence %q", r.Sentence())
		}
		if r2 := strike(); r2.Blocked || !strings.HasPrefix(r2.Reason, "already blocked until") {
			t.Fatalf("strike while blocked: %+v", r2)
		}
		c.add(DefaultLadder.Dur(level) + time.Minute)
	}
	if r := strike(); !r.Blocked || r.Level != 5 || !r.Until.Equal(c.now().Add(365*24*time.Hour)) {
		t.Fatalf("level 5 again: %+v", r)
	}

	// The feed serves it while blocked.
	feed := func() string {
		t.Helper()
		_, tok, err := s.RegenerateToken(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := s.Feed(ctx, tok, "198.51.100.1", &b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	if got := feed(); got != "203.0.113.7\n" {
		t.Errorf("feed = %q", got)
	}

	// Unblock: off the feed, level kept, so the next strike stays at 5.
	if _, _, err := s.Unblock(ctx, id, "203.0.113.7"); err != nil {
		t.Fatal(err)
	}
	if got := feed(); got != "" {
		t.Errorf("feed after unblock = %q", got)
	}
	if _, _, err := s.Unblock(ctx, id, "203.0.113.7"); err == nil {
		t.Error("unblocking twice worked")
	}
	st, err := s.Status(ctx, ip)
	if err != nil || len(st) != 1 || st[0].Active || st[0].Level != 5 {
		t.Fatalf("status after unblock = %+v %v", st, err)
	}
	c.add(time.Hour)
	if r := strike(); !r.Blocked || r.Level != 5 {
		t.Fatalf("strike after unblock: %+v", r)
	}

	// A second address at level 1; after its hour and a day without a strike, the sweep forgets it.
	other := netip.MustParseAddr("198.51.100.20")
	if r, err := s.Strike(ctx, id, other, Strike{By: "admin", Note: "by hand"}); err != nil || r.Level != 1 {
		t.Fatalf("manual strike %+v %v", r, err)
	}
	c.add(time.Hour + 24*time.Hour + time.Minute)
	if err := s.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if e, _ := repo.GetBlockEntry(ctx, id, "198.51.100.20"); e != nil {
		t.Errorf("decayed entry kept: %+v", e)
	}
	if e, _ := repo.GetBlockEntry(ctx, id, "203.0.113.7"); e == nil || e.Level != 5 {
		t.Errorf("level 5 entry = %+v", e)
	}
	acts := strings.Join(log.actions(), " ")
	if !strings.Contains(acts, "blocklist.expire") || !strings.Contains(acts, "blocklist.decay") {
		t.Errorf("audit = %s", acts)
	}
	// The end of each block is reported once.
	n := strings.Count(acts, "blocklist.expire")
	if err := s.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Count(strings.Join(log.actions(), " "), "blocklist.expire") != n {
		t.Error("an ended block was reported twice")
	}

	// Forget drops the level.
	if _, _, err := s.Forget(ctx, id, "203.0.113.7"); err != nil {
		t.Fatal(err)
	}
	if r := strike(); r.Level != 1 {
		t.Errorf("strike after forget: %+v", r)
	}
}

func TestMinSeverityAndCap(t *testing.T) {
	s, _, _, _ := setup(t)
	ctx := context.Background()
	id := dynamicList(t, s, "Small")
	if _, _, err := s.UpdateList(ctx, id, ListSpec{MaxEntries: ptr(2)}); err != nil {
		t.Fatal(err)
	}
	r, err := s.Strike(ctx, id, netip.MustParseAddr("203.0.113.1"), Strike{Severity: 3})
	if err != nil || r.Blocked || !strings.Contains(r.Reason, "below the list's minimum (high)") {
		t.Errorf("medium alert: %+v %v", r, err)
	}
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		if r, err := s.Strike(ctx, id, netip.MustParseAddr(ip), Strike{Severity: 5}); err != nil || !r.Blocked {
			t.Fatalf("%s: %+v %v", ip, r, err)
		}
	}
	r, err = s.Strike(ctx, id, netip.MustParseAddr("203.0.113.3"), Strike{Severity: 5})
	if err != nil || r.Blocked || r.Reason != "the list is full (2 blocked)" {
		t.Errorf("full list: %+v %v", r, err)
	}
	if _, _, err := s.UpdateList(ctx, id, ListSpec{Ladder: &Ladder{time.Hour, time.Minute, time.Hour, time.Hour, time.Hour}}); err == nil {
		t.Error("a decreasing ladder was saved")
	}
}

func TestNeverBlocked(t *testing.T) {
	s, repo, _, _ := setup(t)
	ctx := context.Background()
	id := dynamicList(t, s, "Edge")
	fid, err := repo.CreateFriendlyList(ctx, "Office", "", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.AddFriendlyEntries(ctx, fid, []string{"198.51.100.0/24", "2001:db8:1::5"}, "", 1); err != nil {
		t.Fatal(err)
	}
	s.Peers().NoteSource(netip.MustParseAddr("203.0.113.50"))
	s.Peers().NoteAdmin(netip.MustParseAddr("::ffff:203.0.113.60"))
	for ip, want := range map[string]string{
		"198.51.100.77":       "a friendly address (on Office)",
		"2001:db8:1::5":       "a friendly address (on Office)",
		"10.1.2.3":            "a private or reserved address",
		"192.168.0.1":         "a private or reserved address",
		"172.20.0.1":          "a private or reserved address",
		"100.64.1.1":          "a private or reserved address",
		"127.0.0.1":           "a private or reserved address",
		"169.254.1.1":         "a private or reserved address",
		"224.0.0.5":           "a private or reserved address",
		"255.255.255.255":     "a private or reserved address",
		"0.0.0.0":             "a private or reserved address",
		"::1":                 "a private or reserved address",
		"fd00::1":             "a private or reserved address",
		"fe80::1":             "a private or reserved address",
		"ff02::1":             "a private or reserved address",
		"::ffff:10.0.0.1":     "a private or reserved address",
		"203.0.113.50":        "a log source sending to SIEMLite",
		"203.0.113.60":        "a signed-in admin's address",
		"::ffff:203.0.113.50": "a log source sending to SIEMLite",
		"203.0.113.61":        "",
		"2001:db8:2::1":       "",
		"::ffff:203.0.113.70": "",
	} {
		r, err := s.Strike(ctx, id, netip.MustParseAddr(ip), Strike{Severity: 5})
		if err != nil {
			t.Fatal(err)
		}
		if r.Reason != want || r.Blocked != (want == "") {
			t.Errorf("%s: %+v, want %q", ip, r, want)
		}
	}
	// The mapped address was stored as IPv4.
	if e, _ := repo.GetBlockEntry(ctx, id, "203.0.113.70"); e == nil {
		t.Error("::ffff:203.0.113.70 wasn't stored as 203.0.113.70")
	}

	// Manual lists refuse ranges that hold any of these.
	ml, _, err := s.CreateList(ctx, ListSpec{Name: ptr("Pinned"), Kind: storage.BlockManual})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"198.51.0.0/16", "10.0.0.0/8", "203.0.113.0/24", "0.0.0.0/0", "2001:db8:1::/64"} {
		_, _, err := s.AddManual(ctx, ml.ID, []string{v}, "", "admin")
		var e *Error
		if !errors.As(err, &e) || e.Status != 400 {
			t.Errorf("%s: %v", v, err)
		}
	}
	if _, n, err := s.AddManual(ctx, ml.ID, []string{"192.0.2.0/24", "203.0.113.99", "2001:db8:2::/48"}, "known bad", "admin"); err != nil || n != 3 {
		t.Fatalf("manual add: %d %v", n, err)
	}
	// Pin moves an address over.
	if _, _, v, err := s.Pin(ctx, id, "203.0.113.61", ml.ID, "admin"); err != nil || v != "203.0.113.61" {
		t.Fatalf("pin: %q %v", v, err)
	}
	if e, _ := repo.GetBlockEntry(ctx, id, "203.0.113.61"); e != nil {
		t.Error("pinned address still on the dynamic list")
	}
	st, err := s.Status(ctx, netip.MustParseAddr("192.0.2.9"))
	if err != nil || len(st) != 1 || st[0].Value != "192.0.2.0/24" || !st[0].Active {
		t.Errorf("status in a range = %+v %v", st, err)
	}
}

func TestFeedToken(t *testing.T) {
	s, repo, _, _ := setup(t)
	ctx := context.Background()
	l, tok, err := s.CreateList(ctx, ListSpec{Name: ptr("M"), Kind: storage.BlockManual})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AddManual(ctx, l.ID, []string{"203.0.113.0/24", "192.0.2.1"}, "", "a"); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := s.Feed(ctx, tok, "198.51.100.9", &b); err != nil || b.String() != "203.0.113.0/24\n192.0.2.1\n" {
		t.Fatalf("feed %q %v", b.String(), err)
	}
	got, _ := repo.GetBlockList(ctx, l.ID, 0)
	if got.LastFetchIP != "198.51.100.9" || got.LastFetchAt == 0 {
		t.Errorf("last fetch = %+v", got)
	}
	for _, bad := range []string{"", "bl_x", tok + "x", strings.Replace(tok, "bl_", "bk_", 1), "bl_" + strings.Repeat("A", 43)} {
		if err := s.Feed(ctx, bad, "", &b); !errors.Is(err, storage.ErrBlockListNotFound) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	_, tok2, err := s.RegenerateToken(ctx, l.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Feed(ctx, tok, "", &b); !errors.Is(err, storage.ErrBlockListNotFound) {
		t.Error("the old token still works")
	}
	if err := s.Feed(ctx, tok2, "", &b); err != nil {
		t.Error(err)
	}
}

func TestParseValues(t *testing.T) {
	vals, bad := ParseValues("203.0.113.7, 198.51.100.0/24 # office\n::ffff:192.0.2.1 10.0.0.0/33 nope 203.0.113.7 192.0.2.5/32")
	if strings.Join(vals, " ") != "203.0.113.7 198.51.100.0/24 192.0.2.1 192.0.2.5" || strings.Join(bad, " ") != "10.0.0.0/33 nope" {
		t.Errorf("vals %v bad %v", vals, bad)
	}
}

// Fetching a feed proves only that someone holds the URL, so it never spares the address that
// fetched (a leaked token must not let an attacker exempt themselves, before or after a restart,
// even for a list whose last fetch is recorded). An admin choosing the address (a friendly list)
// does. A signed-in admin's address is kept across restarts and still ends with its window.
func TestFeedFetchDoesNotSpareButAdminChoicesDo(t *testing.T) {
	s, repo, c, _ := setup(t)
	ctx := context.Background()
	id := dynamicList(t, s, "Edge")
	_, tok, err := s.RegenerateToken(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Feed(ctx, tok, "198.51.100.30", io.Discard); err != nil {
		t.Fatal(err)
	}
	s.Peers().NoteAdmin(netip.MustParseAddr("203.0.113.60"))
	strike := func(s *Service, ip string) Result {
		t.Helper()
		r, err := s.Strike(ctx, id, netip.MustParseAddr(ip), Strike{Severity: 5})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := strike(s, "198.51.100.30"); !r.Blocked {
		t.Errorf("a fetch with a valid token made the address unblockable: %+v", r)
	}
	if err := s.Sweep(ctx); err != nil { // keeps the admin
		t.Fatal(err)
	}
	restarted := New(repo, NewPeers(), nil, nil)
	restarted.SetClock(c.now)
	if err := restarted.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	if r := strike(restarted, "198.51.100.31"); !r.Blocked {
		t.Errorf("an address with no admin choice: %+v", r)
	}
	if r := strike(restarted, "203.0.113.60"); r.Blocked || r.Reason != "a signed-in admin's address" {
		t.Errorf("after the restart, the admin: %+v", r)
	}
	// The admin confirms the fetching address: it goes on a friendly list.
	fid, err := repo.CreateFriendlyList(ctx, "Firewalls", "", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.AddFriendlyEntries(ctx, fid, []string{"198.51.100.32"}, "", 1); err != nil {
		t.Fatal(err)
	}
	if r := strike(restarted, "198.51.100.32"); r.Blocked || !strings.HasPrefix(r.Reason, "a friendly address") {
		t.Errorf("a friendly address: %+v", r)
	}
	ml, _, err := restarted.CreateList(ctx, ListSpec{Name: ptr("Pinned"), Kind: storage.BlockManual})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := restarted.AddManual(ctx, ml.ID, []string{"198.51.100.32"}, "", "admin"); err == nil || !strings.Contains(err.Error(), "friendly") {
		t.Errorf("a manual block of a friendly address: %v", err)
	}
	if _, _, err := restarted.AddManual(ctx, ml.ID, []string{"198.51.100.30"}, "", "admin"); err != nil {
		t.Errorf("a manual block of an address that only fetched a feed: %v", err)
	}
	c.add(AdminWindow + time.Minute)
	if r := strike(restarted, "203.0.113.60"); !r.Blocked {
		t.Errorf("the admin's address after %v: %+v", AdminWindow, r)
	}
}

// When the kept admin addresses couldn't be read at start, the next sweep reads them before it
// saves, so they aren't lost; a value that can't be understood is set aside.
func TestFailedRestoreKeepsSavedAdmins(t *testing.T) {
	s, repo, c, _ := setup(t)
	ctx := context.Background()
	s.Peers().NoteAdmin(netip.MustParseAddr("203.0.113.60"))
	if err := s.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	next := New(repo, NewPeers(), nil, nil)
	next.SetClock(c.now)
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if err := next.Restore(gone); err == nil {
		t.Fatal("Restore with a cancelled context didn't fail")
	}
	next.Peers().NoteAdmin(netip.MustParseAddr("203.0.113.61"))
	if err := next.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if !next.Peers().Admin(netip.MustParseAddr("203.0.113.60")) {
		t.Error("the saved admin wasn't read back by the sweep")
	}
	v, err := repo.Setting(ctx, peersKey, "")
	if err != nil || !strings.Contains(v, "203.0.113.60") || !strings.Contains(v, "203.0.113.61") {
		t.Errorf("saved: %s (%v)", v, err)
	}

	if err := repo.SetSetting(ctx, peersKey, "not JSON"); err != nil {
		t.Fatal(err)
	}
	last := New(repo, NewPeers(), nil, nil)
	last.SetClock(c.now)
	if err := last.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if v, _ := repo.Setting(ctx, peersKey+".unreadable", ""); v != "not JSON" {
		t.Errorf("the unreadable value was not set aside: %q", v)
	}
}

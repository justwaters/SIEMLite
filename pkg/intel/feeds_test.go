package intel

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"siemlite/pkg/enrich"
	"siemlite/pkg/ocsf"
	"siemlite/pkg/storage"
)

type fakeNet map[string]string // url -> body ("" means 500)

func (f fakeNet) RoundTrip(r *http.Request) (*http.Response, error) {
	body, ok := f[r.URL.String()]
	code := 200
	if !ok || body == "" {
		code = 500
	}
	return &http.Response{StatusCode: code, Status: http.StatusText(code), Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
}

// Choosing a feed downloads it; taking it off the list removes its indicators; a feed that fails keeps its error for the card.
func TestThreatFeedsCard(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo := storage.NewRepository(db)
	feodo, _ := PresetByID("feodo")
	ipsum, _ := PresetByID("ipsum3")
	net := fakeNet{feodo.URL: "# c2\n203.0.113.7\n198.51.100.9\n", ipsum.URL: ""}
	svc := NewService(repo, Config{HTTPClient: &http.Client{Transport: net}})

	if err := svc.SetFeeds(ctx, []string{"nope"}); err == nil {
		t.Error("an unknown feed was accepted")
	}
	if err := svc.SetFeeds(ctx, []string{"feodo", "ipsum3", "feodo"}); err != nil {
		t.Fatal(err)
	}
	for svc.running() { // SetFeeds started a download in the background
	}
	svc.refreshFeeds(ctx, refreshAll)
	if err := svc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	v, _ := svc.Feeds(ctx)
	got := map[string]FeedState{}
	for _, f := range v.Feeds {
		got[f.ID] = f
	}
	if f := got["feodo"]; !f.Selected || f.Indicators != 2 || f.Error != "" {
		t.Errorf("feodo = %+v", f)
	}
	if f := got["ipsum3"]; !f.Selected || f.Indicators != 0 || f.Error == "" {
		t.Errorf("a failing feed should show its error: %+v", f)
	}
	if got["c2intel"].Selected {
		t.Error("an unchosen feed is selected")
	}
	if svc.Matcher.Size() != 2 {
		t.Errorf("matcher has %d indicators, want 2", svc.Matcher.Size())
	}
	// Removing a feed from the list removes its indicators.
	if err := svc.SetFeeds(ctx, []string{"ipsum3"}); err != nil {
		t.Fatal(err)
	}
	srcs, _ := repo.ListIntelSources(ctx)
	for _, s := range srcs {
		if s.Source == feodo.Name {
			t.Error("a feed that was taken off still has indicators")
		}
	}
}

func TestParseFriendly(t *testing.T) {
	got, bad := ParseFriendly("203.0.113.7, 198.51.100.77/24\n# the office\n10.0.0.1/32 ::ffff:192.0.2.9\n2001:db8::/32;203.0.113.7\nnot-an-ip 300.1.1.1")
	want := []string{"203.0.113.7", "198.51.100.0/24", "10.0.0.1", "192.0.2.9", "2001:db8::/32"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("values = %v, want %v", got, want)
	}
	if strings.Join(bad, " ") != "not-an-ip 300.1.1.1" {
		t.Errorf("bad = %v", bad)
	}
}

// A friendly address or range is never flagged, however it is listed; other addresses still are.
func TestFriendlyAddressesAreNotFlagged(t *testing.T) {
	m := NewMatcher()
	m.Load([]storage.Indicator{
		{Type: TypeCIDR, Value: "198.51.100.0/24", Source: "feed"},
		{Type: TypeIP, Value: "203.0.113.7", Source: "feed"},
		{Type: TypeDomain, Value: "evil.example", Source: "feed"},
	}, []string{"198.51.100.0/25", "203.0.113.7"})
	check := func(src, raw string) int {
		ev := &ocsf.Event{RawData: raw}
		if src != "" {
			ev.SrcEndpoint = &ocsf.Endpoint{IP: src}
		}
		var d enrich.Data
		m.Enrich(ev, &d)
		return len(d.ThreatIntel)
	}
	if n := check("198.51.100.5", "x"); n != 0 {
		t.Errorf("an address in a friendly range matched %d", n)
	}
	if n := check("198.51.100.200", "x"); n != 1 {
		t.Errorf("an address outside it matched %d, want 1", n)
	}
	if n := check("203.0.113.7", "from 203.0.113.7"); n != 0 {
		t.Errorf("a friendly address matched %d (also in the raw line)", n)
	}
	if n := check("", "saw 203.0.113.7 and evil.example"); n != 1 {
		t.Errorf("only the domain should match, got %d", n)
	}
}

// Tor exit nodes are labelled, so a match says what kind of address it is.
func TestTorExitFeedIsLabelled(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tor, ok := PresetByID("tor-exit")
	if !ok {
		t.Fatal("no Tor exit preset")
	}
	svc := NewService(storage.NewRepository(db), Config{HTTPClient: &http.Client{Transport: fakeNet{tor.URL: "171.25.193.25\n80.67.167.81\n"}}})
	if err := svc.SetFeeds(ctx, []string{"tor-exit"}); err != nil {
		t.Fatal(err)
	}
	for svc.running() {
	}
	svc.refreshFeeds(ctx, refreshAll)
	if err := svc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	ev := &ocsf.Event{SrcEndpoint: &ocsf.Endpoint{IP: "171.25.193.25"}}
	var d enrich.Data
	svc.Matcher.Enrich(ev, &d)
	if len(d.ThreatIntel) != 1 || d.ThreatIntel[0].Description != "Tor exit node" || d.ThreatIntel[0].Source != "Tor exit nodes" {
		t.Errorf("match = %+v", d.ThreatIntel)
	}
	if m := d.ThreatIntel[0]; m.Category != "Anonymizer (Tor exit node)" || m.Confidence != "high" || m.Reference != tor.Terms {
		t.Errorf("the list's details are missing from the match: %+v", m)
	}
}

type slowNet struct{ release chan struct{} }

func (n slowNet) RoundTrip(r *http.Request) (*http.Response, error) {
	<-n.release
	return &http.Response{StatusCode: 200, Status: "OK", Body: io.NopCloser(strings.NewReader("203.0.113.7\n")), Header: http.Header{}}, nil
}

// While feeds download, the service says which one and how far along; afterwards it says nothing.
func TestFeedDownloadsReportProgress(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	net := slowNet{release: make(chan struct{})}
	svc := NewService(storage.NewRepository(db), Config{HTTPClient: &http.Client{Transport: net}})
	if err := svc.SetFeeds(ctx, []string{"feodo", "ipsum3"}); err != nil { // starts the downloads in the background
		t.Fatal(err)
	}
	var now string
	var done, total int
	for i := 0; i < 200 && total == 0; i++ {
		time.Sleep(10 * time.Millisecond)
		now, done, total = svc.Activity()
	}
	if total != 2 || done != 0 || now == "" {
		t.Errorf("during the first download: %q %d of %d", now, done, total)
	}
	close(net.release)
	for i := 0; i < 300; i++ {
		if _, _, total = svc.Activity(); total == 0 && !svc.running() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, _, total := svc.Activity(); total != 0 {
		t.Error("still reporting a download after it finished")
	}
}

// countNet counts the downloads of each address.
type countNet struct {
	fakeNet
	hits map[string]int
}

func (c *countNet) RoundTrip(r *http.Request) (*http.Response, error) {
	c.hits[r.URL.String()]++
	return c.fakeNet.RoundTrip(r)
}

// A feed already downloaded is not downloaded again by a restart (an update), or by choosing another
// feed. Only a feed whose last download is older than FeedInterval, or one never downloaded, is fetched.
func TestFeedsAlreadyHereAreNotDownloadedAgain(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo := storage.NewRepository(db)
	tor, _ := PresetByID("tor-exit")
	feodo, _ := PresetByID("feodo")
	net := &countNet{fakeNet: fakeNet{tor.URL: "171.25.193.25\n", feodo.URL: "203.0.113.7\n"}, hits: map[string]int{}}
	newSvc := func() *Service {
		return NewService(repo, Config{FeedInterval: time.Hour, HTTPClient: &http.Client{Transport: net}})
	}
	svc := newSvc()
	if err := svc.SetFeeds(ctx, []string{"tor-exit"}); err != nil {
		t.Fatal(err)
	}
	for svc.running() {
	}
	if net.hits[tor.URL] != 1 {
		t.Fatalf("the Tor list was downloaded %d times, want 1", net.hits[tor.URL])
	}

	// A restart straight away (a new service, as after an update) downloads nothing.
	svc = newSvc()
	svc.refreshFeeds(ctx, refreshDue)
	if net.hits[tor.URL] != 1 {
		t.Errorf("a restart downloaded the Tor list again (%d)", net.hits[tor.URL])
	}

	// Choosing one more feed downloads only that one.
	if err := svc.SetFeeds(ctx, []string{"tor-exit", "feodo"}); err != nil {
		t.Fatal(err)
	}
	for svc.running() {
	}
	if net.hits[tor.URL] != 1 || net.hits[feodo.URL] != 1 {
		t.Errorf("after choosing a second feed: Tor %d, Feodo %d downloads, want 1 and 1", net.hits[tor.URL], net.hits[feodo.URL])
	}

	// Once a feed is older than the interval it is due, whenever SIEMLite was started.
	svc = NewService(repo, Config{FeedInterval: time.Nanosecond, HTTPClient: &http.Client{Transport: net}})
	time.Sleep(5 * time.Millisecond)
	svc.refreshFeeds(ctx, refreshDue)
	if net.hits[tor.URL] != 2 || net.hits[feodo.URL] != 2 {
		t.Errorf("stale feeds: Tor %d, Feodo %d downloads, want 2 and 2", net.hits[tor.URL], net.hits[feodo.URL])
	}
	// The Refresh button downloads everything whatever its age.
	before := net.hits[feodo.URL]
	svc.refreshFeeds(ctx, refreshAll)
	if net.hits[feodo.URL] != before+1 {
		t.Errorf("Refresh did not download every feed")
	}
}

// A feed that fails to download is not tried again until FeedInterval has passed, so the
// regular check doesn't hammer a mirror that is down.
func TestFailedFeedIsNotRetriedAtOnce(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tor, _ := PresetByID("tor-exit")
	net := &countNet{fakeNet: fakeNet{tor.URL: ""}, hits: map[string]int{}}
	svc := NewService(storage.NewRepository(db), Config{FeedInterval: time.Hour, HTTPClient: &http.Client{Transport: net}})
	if err := svc.SetFeeds(ctx, []string{"tor-exit"}); err != nil {
		t.Fatal(err)
	}
	for svc.running() {
	}
	svc.refreshFeeds(ctx, refreshDue)
	svc.refreshFeeds(ctx, refreshDue)
	if net.hits[tor.URL] != 1 {
		t.Errorf("a failing feed was tried %d times, want 1", net.hits[tor.URL])
	}
}

// Choosing another feed doesn't retry one that just failed, and a feed taken off the list is forgotten.
func TestChoosingAFeedLeavesAFailedOneAlone(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tor, _ := PresetByID("tor-exit")
	feodo, _ := PresetByID("feodo")
	net := &countNet{fakeNet: fakeNet{tor.URL: "", feodo.URL: "203.0.113.7\n"}, hits: map[string]int{}}
	svc := NewService(storage.NewRepository(db), Config{FeedInterval: time.Hour, HTTPClient: &http.Client{Transport: net}})
	choose := func(ids ...string) {
		t.Helper()
		if err := svc.SetFeeds(ctx, ids); err != nil {
			t.Fatal(err)
		}
		for svc.running() {
		}
	}
	choose("tor-exit")
	choose("tor-exit", "feodo")
	if net.hits[tor.URL] != 1 || net.hits[feodo.URL] != 1 {
		t.Errorf("Tor (failing) %d, Feodo %d downloads, want 1 and 1", net.hits[tor.URL], net.hits[feodo.URL])
	}
	// Taken off and chosen again, a feed is tried at once.
	choose("feodo")
	svc.refreshFeeds(ctx, refreshDue) // prunes what is no longer chosen
	svc.triedMu.Lock()
	_, kept := svc.tried[tor.Name]
	svc.triedMu.Unlock()
	if kept {
		t.Error("a feed taken off the list is still remembered")
	}
	choose("tor-exit", "feodo")
	if net.hits[tor.URL] != 2 {
		t.Errorf("a feed chosen again was tried %d times in all, want 2", net.hits[tor.URL])
	}
}

// A scheduled check doesn't start while a round (the Refresh button, choosing a feed) is running.
func TestScheduledRoundWaitsForARunningOne(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tor, _ := PresetByID("tor-exit")
	net := &countNet{fakeNet: fakeNet{tor.URL: "171.25.193.25\n"}, hits: map[string]int{}}
	svc := NewService(storage.NewRepository(db), Config{FeedInterval: time.Hour, HTTPClient: &http.Client{Transport: net}})
	if err := svc.SetFeeds(ctx, []string{"tor-exit"}); err != nil {
		t.Fatal(err)
	}
	for svc.running() {
	}
	svc.setRunning(true) // a round is running
	svc.refreshRound(ctx, refreshAll)
	if net.hits[tor.URL] != 1 {
		t.Errorf("a round started while another ran: %d downloads", net.hits[tor.URL])
	}
	svc.setRunning(false)
	svc.refreshRound(ctx, refreshAll)
	if net.hits[tor.URL] != 2 || svc.running() {
		t.Errorf("the round did not run, or did not release the guard: %d downloads", net.hits[tor.URL])
	}
}

// running and setRunning read and set the round guard, for the tests.
func (s *Service) running() bool {
	s.roundMu.Lock()
	defer s.roundMu.Unlock()
	return s.refreshing
}

func (s *Service) setRunning(b bool) {
	s.roundMu.Lock()
	defer s.roundMu.Unlock()
	s.refreshing = b
}

// A feed chosen while a round runs (one at startup, a scheduled check, the Refresh button) is
// downloaded when that round ends, not left for the next check hours later; and rounds asked for
// meanwhile become one.
func TestFeedChosenDuringARoundIsDownloadedAfterIt(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tor, _ := PresetByID("tor-exit")
	feodo, _ := PresetByID("feodo")
	net := &countNet{fakeNet: fakeNet{tor.URL: "171.25.193.25\n", feodo.URL: "203.0.113.7\n"}, hits: map[string]int{}}
	svc := NewService(storage.NewRepository(db), Config{FeedInterval: time.Hour, HTTPClient: &http.Client{Transport: net}})
	if !svc.startRound(refreshDue, false) { // a scheduled round is running
		t.Fatal("no round should be running yet")
	}
	if err := svc.SetFeeds(ctx, []string{"tor-exit"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetFeeds(ctx, []string{"tor-exit", "feodo"}); err != nil {
		t.Fatal(err)
	}
	if net.hits[tor.URL]+net.hits[feodo.URL] != 0 {
		t.Fatal("a second round started while one ran")
	}
	svc.runRounds(ctx, refreshDue) // the running round goes on, and ends
	if net.hits[tor.URL] != 1 || net.hits[feodo.URL] != 1 {
		t.Errorf("feeds chosen during the round: tor %d, feodo %d downloads, want 1 each", net.hits[tor.URL], net.hits[feodo.URL])
	}
	if svc.running() {
		t.Error("the round guard wasn't released")
	}
	svc.setRunning(true)
	if m, more := svc.endRound(); more {
		t.Errorf("a follow-up was left waiting: %v", m)
	}
}

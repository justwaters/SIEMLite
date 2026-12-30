package api_test

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"siemlite/pkg/auth"
	"siemlite/pkg/search"
	"siemlite/pkg/storage"
)

// Setup for the source filter tests: four sources, each with one event whose
// message names it, an admin and a standard user limited to sources 2 and 3.
type sourceFilterEnv struct {
	*env
	root, sam *http.Client
	ids       []int64 // the four source ids, in order
}

func newSourceFilterEnv(t *testing.T) *sourceFilterEnv {
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	root := e.client()
	e.login(root, "root", password)
	f := &sourceFilterEnv{env: e, root: root}
	for _, name := range []string{"alpha", "beta", "gamma", "delta"} {
		var res struct {
			Source storage.Source `json:"source"`
			Token  string         `json:"token"`
		}
		if got := e.call(root, "POST", "/api/v1/sources", map[string]any{"name": name}, &res, nil); got != 201 {
			t.Fatalf("create %s = %d", name, got)
		}
		expect(t, "send "+name, e.do(e.client(), "POST", "/api/v1/logs", "multimark from "+name,
			map[string]string{"Authorization": "Bearer " + res.Token}), 202)
		f.ids = append(f.ids, res.Source.ID)
	}
	e.worker.Drain(context.Background())
	if got := e.call(root, "POST", "/api/v1/users", map[string]any{
		"username": "sam", "password": password, "role": "standard", "sources": []int64{f.ids[1], f.ids[2]}}, nil, nil); got != 201 {
		t.Fatalf("create sam = %d", got)
	}
	f.sam = e.client()
	e.login(f.sam, "sam", password)
	return f
}

// names runs a search as c and returns the sorted source names of the events.
func (f *sourceFilterEnv) names(c *http.Client, query string) ([]string, int) {
	f.t.Helper()
	var res search.Result
	code := f.call(c, "GET", "/api/v1/search?limit=1000&q=multimark&"+query, nil, &res, nil)
	var out []string
	for _, ev := range res.Events {
		out = append(out, ev.SourceName)
	}
	sort.Strings(out)
	return out, code
}

func TestSearchSourceIDsUnionAndForms(t *testing.T) {
	f := newSourceFilterEnv(t)
	a, b, c, d := f.ids[0], f.ids[1], f.ids[2], f.ids[3]
	for _, tc := range []struct {
		name, query string
		want        string
	}{
		{"single value still works", fmt.Sprintf("source_id=%d", b), "beta"},
		{"repeated parameter", fmt.Sprintf("source_id=%d&source_id=%d", a, d), "alpha delta"},
		{"comma list", fmt.Sprintf("source_id=%d,%d", a, c), "alpha gamma"},
		{"comma list and repeats mixed, with a duplicate", fmt.Sprintf("source_id=%d,%d&source_id=%d", a, b, a), "alpha beta"},
		{"spaces and a trailing comma", fmt.Sprintf("source_id=%d,%%20%d,", b, c), "beta gamma"},
		{"zero means any, as before", "source_id=0", "alpha beta delta gamma"},
		{"none", "", "alpha beta delta gamma"},
	} {
		got, code := f.names(f.root, tc.query)
		if code != 200 || strings.Join(got, " ") != tc.want {
			t.Errorf("%s: %d %v, want %s", tc.name, code, got, tc.want)
		}
	}
}

func TestSearchSourceIDsIntersectWithRestriction(t *testing.T) {
	f := newSourceFilterEnv(t)
	a, b, c := f.ids[0], f.ids[1], f.ids[2]
	for _, tc := range []struct {
		name, query string
		want        string
	}{
		{"no filter shows only the allowed sources", "", "beta gamma"},
		{"asking for one allowed and one forbidden", fmt.Sprintf("source_id=%d,%d", a, b), "beta"},
		{"both allowed", fmt.Sprintf("source_id=%d&source_id=%d", b, c), "beta gamma"},
		{"only forbidden ones", fmt.Sprintf("source_id=%d,%d", a, f.ids[3]), ""},
		{"a forbidden single id", fmt.Sprintf("source_id=%d", a), ""},
	} {
		got, code := f.names(f.sam, tc.query)
		if code != 200 || strings.Join(got, " ") != tc.want {
			t.Errorf("%s: %d %v, want %q", tc.name, code, got, tc.want)
		}
	}
}

func TestSearchSourceIDsBadValues(t *testing.T) {
	f := newSourceFilterEnv(t)
	tooMany := make([]string, 201)
	for i := range tooMany {
		tooMany[i] = fmt.Sprint(i + 1)
	}
	atCap := strings.Join(tooMany[:200], ",")
	for _, tc := range []struct {
		name  string
		query string
		code  int
	}{
		{"not a number", "source_id=abc", 400},
		{"one bad in a list", "source_id=1,x,3", 400},
		{"negative", "source_id=-4", 400},
		{"a decimal", "source_id=1.5", 400},
		{"the cap", "source_id=" + atCap, 200},
		{"over the cap", "source_id=" + strings.Join(tooMany, ","), 400},
		{"over the cap across repeats", "source_id=" + url.QueryEscape(atCap) + "&source_id=999", 400},
	} {
		if _, code := f.names(f.root, tc.query); code != tc.code {
			t.Errorf("%s: status %d, want %d", tc.name, code, tc.code)
		}
	}
}

func TestMCPSearchSourceIDs(t *testing.T) {
	f := newSourceFilterEnv(t)
	read := f.mcpToken(f.root, "multi", "read")
	count := func(args map[string]any) (map[string]bool, bool) {
		args["q"], args["limit"] = "multimark", 50
		text, isErr := f.tool(read, "search_events", args)
		got := map[string]bool{}
		for _, n := range []string{"alpha", "beta", "gamma", "delta"} {
			if strings.Contains(text, "multimark from "+n) {
				got[n] = true
			}
		}
		return got, isErr
	}
	if got, isErr := count(map[string]any{"source_id": f.ids[1]}); isErr || len(got) != 1 || !got["beta"] {
		t.Errorf("one id: %v %v", got, isErr)
	}
	if got, isErr := count(map[string]any{"source_id": []int64{f.ids[0], f.ids[3]}}); isErr || len(got) != 2 || !got["alpha"] || !got["delta"] {
		t.Errorf("an array: %v %v", got, isErr)
	}
	if got, isErr := count(map[string]any{}); isErr || len(got) != 4 {
		t.Errorf("no filter: %v %v", got, isErr)
	}
	if _, isErr := count(map[string]any{"source_id": "beta"}); !isErr {
		t.Error("a name for source_id was accepted")
	}
	if _, isErr := count(map[string]any{"source_id": []string{"x"}}); !isErr {
		t.Error("a non-numeric array was accepted")
	}
}

// The Ingest overview reads each source's 24-hour count and newest event from the
// events themselves, so a source whose last-used time is never set (syslog, uploads)
// still shows when it last sent, and one that went quiet is told apart from one that
// never sent.
func TestIngestOverview(t *testing.T) {
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	e.user("sam", auth.RoleStandard)
	root, sam := e.client(), e.client()
	e.login(root, "root", password)
	e.login(sam, "sam", password)
	mk := func(name string) int64 {
		var res struct {
			Source storage.Source `json:"source"`
		}
		if got := e.call(root, "POST", "/api/v1/sources", map[string]any{"name": name}, &res, nil); got != 201 {
			t.Fatalf("create %s = %d", name, got)
		}
		return res.Source.ID
	}
	live, quiet, never, old := mk("live"), mk("quiet"), mk("never"), mk("old")
	now := time.Now()
	ev := func(id int64, at time.Time) storage.Record {
		return storage.Record{Timestamp: at.UnixMilli(), CategoryUID: 1, ClassUID: 1001, SeverityID: 1, RawData: "x", SourceID: id}
	}
	quietAt, liveAt := now.Add(-3*24*time.Hour), now.Add(-5*time.Minute)
	if err := e.repo.InsertBatch(context.Background(), []storage.Record{
		ev(live, now.Add(-2*time.Hour)), ev(live, liveAt), ev(quiet, quietAt.Add(-time.Hour)), ev(quiet, quietAt), ev(old, now.Add(-45*24*time.Hour)),
	}); err != nil {
		t.Fatal(err)
	}
	var res struct {
		Hours   int `json:"hours"`
		Sources map[string]struct {
			Count int64  `json:"count"`
			Last  *int64 `json:"last_event_at"`
		} `json:"sources"`
	}
	if got := e.call(root, "GET", "/api/v1/ingest/overview", nil, &res, nil); got != 200 {
		t.Fatalf("overview = %d", got)
	}
	get := func(id int64) (int64, int64) {
		r := res.Sources[fmt.Sprint(id)]
		if r.Last == nil {
			return r.Count, 0
		}
		return r.Count, *r.Last
	}
	if n, last := get(live); n != 2 || last != liveAt.UnixMilli() {
		t.Errorf("live = %d events, last %d (want 2, %d)", n, last, liveAt.UnixMilli())
	}
	if n, last := get(quiet); n != 0 || last != quietAt.UnixMilli() {
		t.Errorf("quiet = %d events, last %d (want 0, %d)", n, last, quietAt.UnixMilli())
	}
	if n, last := get(never); n != 0 || last != 0 {
		t.Errorf("never = %d, %d", n, last)
	}
	if n, last := get(old); n != 0 || last != 0 {
		t.Errorf("a source last heard from beyond 30 days = %d, %d (want none)", n, last)
	}
	var list []storage.Source
	e.call(root, "GET", "/api/v1/sources", nil, &list, nil)
	for _, s := range list {
		if (s.ID == live || s.ID == quiet) && s.LastUsedAt != nil {
			t.Errorf("%s has a last-used time, so this doesn't test the events themselves", s.Name)
		}
	}
	if got := e.call(sam, "GET", "/api/v1/ingest/overview", nil, nil, nil); got != 403 {
		t.Errorf("standard user = %d, want 403", got)
	}
	if got := e.call(e.client(), "GET", "/api/v1/ingest/overview", nil, nil, nil); got != 401 {
		t.Errorf("anonymous = %d, want 401", got)
	}
}

// TestAdminRoleKeepsTheSourceLimitForLater: a limited user made an admin sees everything while an admin (the limit is
// ignored), and made Standard again has the limit back; it used to be cleared on the way up, so they came back down
// seeing every source. The Users page sends only the role for an admin.
func TestAdminRoleKeepsTheSourceLimitForLater(t *testing.T) {
	f := newSourceFilterEnv(t)
	all := "alpha beta delta gamma"
	limited := "beta gamma"
	got := func() string { n, _ := f.names(f.sam, ""); return strings.Join(n, " ") }
	if s := got(); s != limited {
		t.Fatalf("sam to start = %q", s)
	}
	var users []storage.User
	f.call(f.root, "GET", "/api/v1/users", nil, &users, nil)
	var id int64
	for _, u := range users {
		if u.Username == "sam" {
			id = u.ID
		}
	}
	patch := func(body map[string]any) {
		t.Helper()
		if code := f.call(f.root, "PATCH", fmt.Sprintf("/api/v1/users/%d", id), body, nil, nil); code != 200 {
			t.Fatalf("PATCH %v = %d", body, code)
		}
	}

	patch(map[string]any{"role": "admin"})
	if s := got(); s != all {
		t.Errorf("sam as an admin sees %q, want every source", s)
	}
	var me struct {
		Role    string  `json:"role"`
		Limited bool    `json:"limited"`
		Sources []int64 `json:"sources"`
	}
	if f.call(f.sam, "GET", "/api/v1/me", nil, &me, nil); me.Role != "admin" || me.Limited || len(me.Sources) != 0 {
		t.Errorf("an admin's session = %+v, want unlimited", me)
	}
	var visible []map[string]any
	if f.call(f.sam, "GET", "/api/v1/sources", nil, &visible, nil); len(visible) < 4 {
		t.Errorf("an admin sees %d sources", len(visible))
	}
	if code := f.call(f.sam, "GET", "/api/v1/alerts", nil, nil, nil); code != 200 {
		t.Errorf("an admin's alerts = %d", code)
	}

	patch(map[string]any{"role": "standard"})
	if s := got(); s != limited {
		t.Errorf("sam made Standard again sees %q, want %q as before", s, limited)
	}
	if code := f.call(f.sam, "GET", "/api/v1/alerts", nil, nil, nil); code != 403 {
		t.Errorf("limited again, alerts = %d, want 403", code)
	}
	// Choosing every source on the way down still widens it, as asked.
	patch(map[string]any{"role": "admin"})
	patch(map[string]any{"role": "standard", "limited": false})
	if s := got(); s != all {
		t.Errorf("made Standard seeing every source, sam sees %q", s)
	}
}

// TestAnAdminsKeptLimitIsAudited: an admin's stored limit has no effect until they are made Standard, so changing or
// clearing it is recorded; and an admin made with a limit keeps it for then.
func TestAnAdminsKeptLimitIsAudited(t *testing.T) {
	f := newSourceFilterEnv(t)
	var ada storage.User
	if code := f.call(f.root, "POST", "/api/v1/users", map[string]any{"username": "ada", "password": password, "role": "admin",
		"limited": true, "sources": []int64{f.ids[0]}}, &ada, nil); code != 201 {
		t.Fatalf("create ada = %d", code)
	}
	if ada.Role != "admin" || !ada.Limited || len(ada.Sources) != 1 {
		t.Errorf("an admin made with a limit = %+v, want it kept", ada)
	}
	patch := func(body map[string]any) (u storage.User) {
		t.Helper()
		if code := f.call(f.root, "PATCH", fmt.Sprintf("/api/v1/users/%d", ada.ID), body, &u, nil); code != 200 {
			t.Fatalf("PATCH %v = %d", body, code)
		}
		return u
	}
	patch(map[string]any{"role": "admin"}) // nothing kept changes, so nothing is said
	if u := patch(map[string]any{"role": "standard"}); !u.Limited || len(u.Sources) != 1 || u.Sources[0] != f.ids[0] {
		t.Errorf("made Standard = %+v, want limited to alpha", u)
	}
	patch(map[string]any{"role": "admin"})
	patch(map[string]any{"sources": []int64{f.ids[2], f.ids[1]}})
	patch(map[string]any{"limited": false})
	f.worker.Drain(context.Background())

	var res search.Result
	f.call(f.root, "GET", "/api/v1/search?limit=1000&q=ada", nil, &res, nil)
	got := map[string]int{}
	for _, ev := range res.Events {
		if strings.HasPrefix(ev.Message, "root ") {
			got[ev.Message]++
		}
	}
	want := map[string]int{
		"root added the admin user ada (if made standard: limited to 1 sources)":                  1,
		"root changed ada's access: admin, every source":                                          2,
		"root changed ada's access: standard, limited to 1 sources":                               1,
		"root changed ada's access: admin, every source (if made standard: limited to 2 sources)": 1,
		"root changed ada's access: admin, every source (if made standard: every source)":         1,
	}
	if !maps.Equal(got, want) {
		t.Errorf("audit log = %v\nwant %v", got, want)
	}
}

package api_test

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"siemlite/api"
	"siemlite/pkg/auth"
	"siemlite/pkg/blocklist"
	"siemlite/pkg/storage"
)

func blockEnv(t *testing.T) *env {
	return newEnvWith(t, func(d *api.Deps) { d.Blocklist = blocklist.New(d.Repo, nil, nil, nil) })
}

// fetch GETs a path with no session at all, as a firewall does.
func (e *env) fetch(path string) (int, http.Header, string) {
	e.t.Helper()
	resp, err := e.srv.Client().Get(e.srv.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

type madeList struct {
	List    storage.BlockList `json:"list"`
	URLPath string            `json:"url_path"`
}

// Block lists through the API: admins only, the feed URL serves only what is blocked now as plain
// text with no session, an unknown token gets a bare 404, a new token ends the old URL, and the
// list remembers its last fetch.
func TestBlockListsAPI(t *testing.T) {
	e := blockEnv(t)
	e.user("root", auth.RoleAdmin)
	e.user("jane", auth.RoleStandard)
	root, jane := e.client(), e.client()
	e.login(root, "root", password)
	e.login(jane, "jane", password)

	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/v1/intel/blocklists"}, {"POST", "/api/v1/intel/blocklists"}, {"PATCH", "/api/v1/intel/blocklists/1"},
		{"DELETE", "/api/v1/intel/blocklists/1"}, {"POST", "/api/v1/intel/blocklists/1/token"}, {"GET", "/api/v1/intel/blocklists/1/entries"},
		{"POST", "/api/v1/intel/blocklists/1/entries"}, {"DELETE", "/api/v1/intel/blocklists/1/entries?value=1.2.3.4"},
		{"POST", "/api/v1/intel/blocklists/1/unblock"}, {"POST", "/api/v1/intel/blocklists/1/forget"}, {"POST", "/api/v1/intel/blocklists/1/pin"},
	} {
		if got := e.call(jane, tc.method, tc.path, map[string]string{}, nil, nil); got != http.StatusForbidden {
			t.Errorf("%s %s as an analyst = %d, want 403", tc.method, tc.path, got)
		}
		if got := e.call(e.client(), tc.method, tc.path, map[string]string{}, nil, nil); got != http.StatusUnauthorized {
			t.Errorf("%s %s with no session = %d, want 401", tc.method, tc.path, got)
		}
	}

	var dyn, man madeList
	if got := e.call(root, "POST", "/api/v1/intel/blocklists", map[string]any{"name": "Edge firewall", "kind": "dynamic"}, &dyn, nil); got != 201 || dyn.List.ID == 0 {
		t.Fatalf("create = %d %+v", got, dyn)
	}
	if dyn.List.MinSeverity != 4 || dyn.List.MaxEntries != 50000 || fmt.Sprint(dyn.List.Ladder) != "[3600 86400 604800 2592000 31536000]" {
		t.Errorf("defaults = %+v", dyn.List)
	}
	if !strings.HasPrefix(dyn.URLPath, "/api/v1/blocklist/bl_") || !strings.HasSuffix(dyn.URLPath, ".txt") || len(dyn.URLPath) < 60 {
		t.Fatalf("url = %q", dyn.URLPath)
	}
	if got := e.call(root, "POST", "/api/v1/intel/blocklists", map[string]any{"name": "edge FIREWALL", "kind": "dynamic"}, nil, nil); got != 409 {
		t.Errorf("a repeated name = %d", got)
	}
	if got := e.call(root, "POST", "/api/v1/intel/blocklists", map[string]any{"name": "x", "kind": "other"}, nil, nil); got != 400 {
		t.Errorf("a bad kind = %d", got)
	}
	if got := e.call(root, "POST", "/api/v1/intel/blocklists", map[string]any{"name": "Pinned", "kind": "manual"}, &man, nil); got != 201 {
		t.Fatalf("create manual = %d", got)
	}
	base := fmt.Sprintf("/api/v1/intel/blocklists/%d", dyn.List.ID)
	mbase := fmt.Sprintf("/api/v1/intel/blocklists/%d", man.List.ID)
	if got := e.call(root, "PATCH", base, map[string]any{"ladder": []int64{60, 120, 30, 600, 900}}, nil, nil); got != 400 {
		t.Errorf("a decreasing ladder = %d", got)
	}
	if got := e.call(root, "PATCH", mbase, map[string]any{"min_severity": 3}, nil, nil); got != 400 {
		t.Errorf("a manual list took a minimum severity = %d", got)
	}
	var upd storage.BlockList
	if got := e.call(root, "PATCH", base, map[string]any{"min_severity": 3, "max_entries": 1000}, &upd, nil); got != 200 || upd.MinSeverity != 3 || upd.MaxEntries != 1000 {
		t.Errorf("update = %d %+v", got, upd)
	}

	// Strike two addresses by hand, then end one's block: the feed has only the other.
	for _, ip := range []string{"203.0.113.7", "203.0.113.8"} {
		var res struct {
			Level        int   `json:"level"`
			BlockedUntil int64 `json:"blocked_until"`
		}
		if got := e.call(root, "POST", base+"/entries", map[string]string{"ip": ip, "note": "seen probing"}, &res, nil); got != 200 || res.Level != 1 ||
			res.BlockedUntil < time.Now().Add(59*time.Minute).UnixMilli() {
			t.Fatalf("strike %s = %d %+v", ip, got, res)
		}
	}
	if got := e.call(root, "POST", base+"/entries", map[string]string{"ip": "203.0.113.7"}, nil, nil); got != 409 {
		t.Errorf("a strike while blocked = %d", got)
	}
	for ip, want := range map[string]int{"10.0.0.1": 409, "127.0.0.1": 409, "203.0.113.0/24": 400, "nope": 400} {
		if got := e.call(root, "POST", base+"/entries", map[string]string{"ip": ip}, nil, nil); got != want {
			t.Errorf("strike %s = %d, want %d", ip, got, want)
		}
	}
	if got := e.call(root, "POST", base+"/unblock", map[string]string{"ip": "203.0.113.8"}, nil, nil); got != 204 {
		t.Errorf("unblock = %d", got)
	}
	code, hdr, body := e.fetch(dyn.URLPath)
	if code != 200 || body != "203.0.113.7\n" {
		t.Errorf("feed = %d %q", code, body)
	}
	if ct := hdr.Get("Content-Type"); ct != "text/plain; charset=utf-8" || hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("feed headers = %v", hdr)
	}
	var lists struct{ Lists []storage.BlockList }
	e.call(root, "GET", "/api/v1/intel/blocklists", nil, &lists, nil)
	for _, l := range lists.Lists {
		if l.ID == dyn.List.ID && (l.LastFetchAt == 0 || l.LastFetchIP != "127.0.0.1" || l.Active != 1 || l.Total != 2) {
			t.Errorf("after a fetch: %+v", l)
		}
	}

	// Unknown tokens, and anything else under the feed path, are a bare 404.
	for _, p := range []string{"/api/v1/blocklist/bl_" + strings.Repeat("A", 43) + ".txt", "/api/v1/blocklist/x.txt",
		strings.TrimSuffix(dyn.URLPath, ".txt"), dyn.URLPath + "x", "/api/v1/blocklist/"} {
		if code, _, body := e.fetch(p); code != 404 || strings.Contains(body, "list") {
			t.Errorf("%s = %d %q", p, code, body)
		}
	}
	// The token reaches nothing else: it isn't a session or an API key.
	tok := strings.TrimSuffix(strings.TrimPrefix(dyn.URLPath, "/api/v1/blocklist/"), ".txt")
	if got := e.call(e.client(), "GET", "/api/v1/intel/blocklists", nil, nil, map[string]string{"Authorization": "Bearer " + tok}); got != 401 {
		t.Errorf("the feed token opened an admin route: %d", got)
	}

	// A new token: the old URL stops working, the new one works.
	var tokRes struct {
		URLPath string `json:"url_path"`
	}
	if got := e.call(root, "POST", base+"/token", nil, &tokRes, nil); got != 200 || tokRes.URLPath == dyn.URLPath {
		t.Fatalf("regenerate = %d %+v", got, tokRes)
	}
	if code, _, _ := e.fetch(dyn.URLPath); code != 404 {
		t.Errorf("old URL = %d", code)
	}
	if code, _, body := e.fetch(tokRes.URLPath); code != 200 || body != "203.0.113.7\n" {
		t.Errorf("new URL = %d %q", code, body)
	}

	// The entries, with their strikes.
	var page struct {
		Entries []blocklist.EntryView
		Total   int
	}
	if got := e.call(root, "GET", base+"/entries?q=203.0.113.7", nil, &page, nil); got != 200 || page.Total != 1 || len(page.Entries[0].Strikes) != 1 ||
		page.Entries[0].Strikes[0].By != "root" || page.Entries[0].Strikes[0].Note != "seen probing" || !page.Entries[0].Active {
		t.Errorf("entries = %d %+v", got, page)
	}

	// Manual list: ranges with a note; a private range is refused whole.
	if got := e.call(root, "POST", mbase+"/entries", map[string]string{"values": "192.0.2.0/24\n10.0.0.0/8"}, nil, nil); got != 400 {
		t.Errorf("a private range = %d", got)
	}
	var add struct{ Added int }
	if got := e.call(root, "POST", mbase+"/entries", map[string]string{"values": "192.0.2.0/24, 198.51.100.77", "note": "scanners"}, &add, nil); got != 200 || add.Added != 2 {
		t.Errorf("manual add = %d %+v", got, add)
	}
	// Pin from the dynamic list.
	if got := e.call(root, "POST", base+"/pin", map[string]any{"ip": "203.0.113.7", "to": man.List.ID}, nil, nil); got != 204 {
		t.Errorf("pin = %d", got)
	}
	var mfeed madeList
	e.call(root, "POST", mbase+"/token", nil, &mfeed, nil)
	if code, _, body := e.fetch(mfeed.URLPath); code != 200 || body != "192.0.2.0/24\n198.51.100.77\n203.0.113.7\n" {
		t.Errorf("manual feed = %d %q", code, body)
	}
	if code, _, body := e.fetch(tokRes.URLPath); code != 200 || body != "" {
		t.Errorf("dynamic feed after pin = %d %q", code, body)
	}

	// Status, for anyone who can search.
	var st struct {
		Lists []blocklist.IPStatus
	}
	if got := e.call(jane, "GET", "/api/v1/blocklist-status?ip=192.0.2.44", nil, &st, nil); got != 200 || len(st.Lists) != 1 || st.Lists[0].ListName != "Pinned" {
		t.Errorf("status = %d %+v", got, st)
	}
	if got := e.call(root, "GET", "/api/v1/blocklist-status?ip=203.0.113.8", nil, &st, nil); got != 200 || len(st.Lists) != 1 || st.Lists[0].Level != 1 || st.Lists[0].Active {
		t.Errorf("status of the unblocked address = %d %+v", got, st)
	}
	if got := e.call(root, "POST", base+"/forget", map[string]string{"ip": "203.0.113.8"}, nil, nil); got != 204 {
		t.Errorf("forget = %d", got)
	}
	if got := e.call(root, "POST", base+"/forget", map[string]string{"ip": "203.0.113.8"}, nil, nil); got != 404 {
		t.Errorf("forget twice = %d", got)
	}
	if got := e.call(root, "DELETE", mbase+"/entries?value=192.0.2.0/24", nil, nil, nil); got != 204 {
		t.Errorf("remove = %d", got)
	}

	// Rules: only an address grouping, only a dynamic list.
	rule := map[string]any{"name": "SSH", "severity": 4, "query": "password", "group_by": "src_ip", "threshold": 5, "window_minutes": 5,
		"enabled": true, "block_list_id": dyn.List.ID}
	var saved storage.Rule
	if got := e.call(root, "POST", "/api/v1/rules", rule, &saved, nil); got != 201 || saved.BlockListID == nil || *saved.BlockListID != dyn.List.ID {
		t.Errorf("rule with a block list = %d %+v", got, saved)
	}
	rule["name"], rule["group_by"] = "by user", "user"
	if got := e.call(root, "POST", "/api/v1/rules", rule, nil, nil); got != 400 {
		t.Errorf("a user-grouped rule with a block list = %d", got)
	}
	rule["group_by"], rule["block_list_id"] = "dst_ip", man.List.ID
	if got := e.call(root, "POST", "/api/v1/rules", rule, nil, nil); got != 400 {
		t.Errorf("a rule naming a manual list = %d", got)
	}
	rule["block_list_id"] = 9999
	if got := e.call(root, "POST", "/api/v1/rules", rule, nil, nil); got != 400 {
		t.Errorf("a rule naming no list = %d", got)
	}

	// Deleting the list takes it off the rule.
	if got := e.call(root, "DELETE", base, nil, nil, nil); got != 204 {
		t.Errorf("delete = %d", got)
	}
	if ru, err := e.repo.GetRule(t.Context(), saved.ID); err != nil || ru.BlockListID != nil {
		t.Errorf("rule after the list went: %+v %v", ru, err)
	}
	if code, _, _ := e.fetch(tokRes.URLPath); code != 404 {
		t.Errorf("a deleted list's URL = %d", code)
	}
}

// An admin's own address, seen on their requests, is never blocked.
func TestBlockListSparesSignedInAdmin(t *testing.T) {
	e := newEnvWith(t, func(d *api.Deps) {
		d.Blocklist = blocklist.New(d.Repo, nil, nil, nil)
		p, _ := api.ParseProxies("127.0.0.1")
		d.Proxies = p
	})
	e.user("root", auth.RoleAdmin)
	root := e.client()
	e.login(root, "root", password)
	var made madeList
	e.call(root, "POST", "/api/v1/intel/blocklists", map[string]any{"name": "E", "kind": "dynamic"}, &made, nil)
	fwd := map[string]string{"X-Forwarded-For": "203.0.113.200"}
	e.call(root, "GET", "/api/v1/intel/blocklists", nil, nil, fwd) // the admin, through a proxy, from 203.0.113.200
	var res struct{ Error string }
	if got := e.call(root, "POST", fmt.Sprintf("/api/v1/intel/blocklists/%d/entries", made.List.ID), map[string]string{"ip": "203.0.113.200"}, &res, nil); got != 409 ||
		!strings.Contains(res.Error, "signed-in admin") {
		t.Errorf("blocking the admin's address = %d %q", got, res.Error)
	}
}

// A caller with a source's access token isn't spared (a key can sit in a web page's code), and
// the status of an address shows analysts where it stands but not the notes, who added it or the
// strikes; a user limited to some sources is told nothing.
func TestBlockListKeysAndStatusDetail(t *testing.T) {
	e := newEnvWith(t, func(d *api.Deps) {
		d.Blocklist = blocklist.New(d.Repo, nil, nil, nil)
		p, _ := api.ParseProxies("127.0.0.1")
		d.Proxies = p
	})
	e.user("root", auth.RoleAdmin)
	e.user("jane", auth.RoleStandard)
	root, jane := e.client(), e.client()
	e.login(root, "root", password)
	e.login(jane, "jane", password)
	var src struct {
		Source storage.Source `json:"source"`
		Token  string         `json:"token"`
	}
	if got := e.call(root, "POST", "/api/v1/sources", map[string]any{"name": "web"}, &src, nil); got != 201 || src.Token == "" {
		t.Fatalf("create source = %d", got)
	}
	if r := e.do(e.client(), "POST", "/api/v1/logs", "hello", map[string]string{"Authorization": "Bearer " + src.Token, "X-Forwarded-For": "203.0.113.150"}); r.StatusCode != 202 {
		t.Fatalf("send = %d", r.StatusCode)
	}
	var made madeList
	e.call(root, "POST", "/api/v1/intel/blocklists", map[string]any{"name": "E", "kind": "dynamic"}, &made, nil)
	if got := e.call(root, "POST", fmt.Sprintf("/api/v1/intel/blocklists/%d/entries", made.List.ID), map[string]string{"ip": "203.0.113.150", "note": "secret reason"}, nil, nil); got >= 300 {
		t.Errorf("blocking an address that sent with a key = %d, want it blocked", got)
	}

	var st struct{ Lists []blocklist.IPStatus }
	e.call(root, "GET", "/api/v1/blocklist-status?ip=203.0.113.150", nil, &st, nil)
	if len(st.Lists) != 1 || st.Lists[0].Note != "secret reason" || st.Lists[0].AddedBy == "" || len(st.Lists[0].Strikes) == 0 {
		t.Errorf("admin status = %+v", st.Lists)
	}
	st.Lists = nil
	e.call(jane, "GET", "/api/v1/blocklist-status?ip=203.0.113.150", nil, &st, nil)
	if len(st.Lists) != 1 || st.Lists[0].Level != 1 || !st.Lists[0].Active || st.Lists[0].Note != "" || st.Lists[0].AddedBy != "" || st.Lists[0].Strikes != nil {
		t.Errorf("analyst status = %+v", st.Lists)
	}
	if got := e.call(root, "POST", "/api/v1/users", map[string]any{"username": "sam", "password": password, "role": "standard", "sources": []int64{src.Source.ID}}, nil, nil); got != 201 {
		t.Fatalf("create limited user = %d", got)
	}
	sam := e.client()
	e.login(sam, "sam", password)
	st.Lists = nil
	if got := e.call(sam, "GET", "/api/v1/blocklist-status?ip=203.0.113.150", nil, &st, nil); got != 200 || len(st.Lists) != 0 {
		t.Errorf("limited user status = %d %+v", got, st.Lists)
	}
}

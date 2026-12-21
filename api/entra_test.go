package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"siemlite/pkg/search"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"siemlite/pkg/auth"
	"siemlite/pkg/entra/entratest"
)

const (
	annOID  = "0000000a-0000-0000-0000-000000000001"
	bobOID  = "0000000b-0000-0000-0000-000000000002"
	caraOID = "0000000c-0000-0000-0000-000000000003"
)

func entraForm(e *env) map[string]any {
	return map[string]any{"tenant_id": entratest.Tenant, "client_id": entratest.ClientID, "client_secret": entratest.ClientSecret,
		"public_url": "https://siem.example.com:8443", "access_group_id": entratest.AccessGroup}
}

// browser is a client that doesn't follow redirects, so each step can be looked at.
func (e *env) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	c := *e.srv.Client()
	c.Jar = jar
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

func (e *env) get(c *http.Client, path string) *http.Response {
	e.t.Helper()
	resp, err := c.Get(e.srv.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func setCookie(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// startSSO runs the first step and returns Microsoft's address and the state in it.
func (e *env) startSSO(c *http.Client) (authURL, state string) {
	e.t.Helper()
	resp := e.get(c, "/api/v1/auth/entra/start")
	loc := resp.Header.Get("Location")
	if resp.StatusCode != 302 || !strings.HasPrefix(loc, e.ms.URL+"/"+entratest.Tenant+"/oauth2/v2.0/authorize?") {
		e.t.Fatalf("start = %d %q", resp.StatusCode, loc)
	}
	u, _ := url.Parse(loc)
	return loc, u.Query().Get("state")
}

func TestEntraSettingsAPI(t *testing.T) {
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	root := e.client()
	e.login(root, "root", password)
	e.ms.Set(entratest.AccessGroup, annOID, true)
	e.ms.Set(entratest.AccessGroup, bobOID, true)

	var v map[string]any
	if got := e.call(root, "GET", "/api/v1/integrations/entra", nil, &v, nil); got != 200 || v["configured"] != false {
		t.Fatalf("empty = %d %v", got, v)
	}
	// Mistakes are explained, and nothing is saved.
	for name, mod := range map[string]func(map[string]any){
		"tenant":    func(m map[string]any) { m["tenant_id"] = "contoso.com" },
		"client":    func(m map[string]any) { m["client_id"] = "x" },
		"http url":  func(m map[string]any) { m["public_url"] = "http://siem.example.com" },
		"group":     func(m map[string]any) { m["access_group_id"] = "Everyone" },
		"no secret": func(m map[string]any) { m["client_secret"] = "" },
		"long":      func(m map[string]any) { m["client_secret"] = strings.Repeat("x", 600) },
	} {
		bad := entraForm(e)
		mod(bad)
		var er map[string]string
		if got := e.call(root, "PUT", "/api/v1/integrations/entra", bad, &er, nil); got != 400 || er["error"] == "" {
			t.Errorf("%s = %d %v", name, got, er)
		}
	}
	var one struct {
		Configured bool `json:"configured"`
	}
	if e.call(root, "GET", "/api/v1/integrations/entra", nil, &one, nil); one.Configured {
		t.Fatal("a refused save changed the settings")
	}

	// Saved: the secret never comes back.
	if got := e.call(root, "PUT", "/api/v1/integrations/entra", entraForm(e), &v, nil); got != 200 || v["configured"] != true || v["enabled"] != true || v["has_secret"] != true {
		t.Fatalf("save = %d %v", got, v)
	}
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), entratest.ClientSecret) || strings.Contains(string(raw), "client_secret") {
		t.Errorf("the secret came back: %s", raw)
	}
	if v["redirect_uri"] != "https://siem.example.com:8443/api/v1/auth/entra/callback" {
		t.Errorf("redirect_uri = %v", v["redirect_uri"])
	}
	var list struct {
		Integrations []struct{ ID, State string }
	}
	e.call(root, "GET", "/api/v1/integrations", nil, &list, nil)
	states := map[string]string{}
	for _, i := range list.Integrations {
		states[i.ID] = i.State
	}
	if states["entra"] != "on" || states["email"] != "needs_setup" {
		t.Errorf("cards = %v", states)
	}

	// The connection test says what it found, and explains failures.
	var res map[string]any
	if got := e.call(root, "POST", "/api/v1/integrations/entra/test", map[string]any{"tenant_id": entratest.Tenant, "client_id": entratest.ClientID,
		"public_url": "https://siem.example.com:8443", "access_group_id": entratest.AccessGroup}, &res, nil); got != 200 || res["access_group_members"] != float64(2) {
		t.Errorf("test = %d %v", got, res)
	}
	wrong := entraForm(e)
	wrong["client_secret"] = "not-the-secret"
	var er map[string]string
	if got := e.call(root, "POST", "/api/v1/integrations/entra/test", wrong, &er, nil); got != 502 || !strings.Contains(er["error"], "client secret") {
		t.Errorf("wrong secret = %d %v", got, er)
	}
	// The saved secret isn't tried against a different app.
	other := map[string]any{"tenant_id": entratest.Tenant, "client_id": "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee",
		"public_url": "https://siem.example.com:8443", "access_group_id": entratest.AccessGroup}
	if got := e.call(root, "POST", "/api/v1/integrations/entra/test", other, &er, nil); got != 400 || !strings.Contains(er["error"], "enter its client secret") {
		t.Errorf("another app = %d %v", got, er)
	}
	if got := e.call(root, "PUT", "/api/v1/integrations/entra", other, &er, nil); got != 400 || !strings.Contains(er["error"], "enter the client secret again") {
		t.Errorf("save for another app = %d %v", got, er)
	}

	// Sync now.
	var st map[string]any
	if got := e.call(root, "POST", "/api/v1/integrations/entra/sync", nil, &st, nil); got != 200 || st["ok"] != true || st["members"] != float64(2) {
		t.Errorf("sync = %d %v", got, st)
	}
	e.ms.GraphStatus = 403
	if got := e.call(root, "POST", "/api/v1/integrations/entra/sync", nil, &er, nil); got != 502 || !strings.Contains(er["error"], "GroupMember.Read.All") {
		t.Errorf("sync without permission = %d %v", got, er)
	}
	e.ms.GraphStatus = 0

	// Off, and the sign-in page stops offering it.
	var prov map[string]bool
	if got := e.call(e.client(), "GET", "/api/v1/auth/providers", nil, &prov, nil); got != 200 || !prov["entra"] {
		t.Errorf("providers on = %d %v", got, prov)
	}
	var card map[string]any
	if got := e.call(root, "POST", "/api/v1/integrations/entra/enabled", map[string]any{"enabled": false}, &card, nil); got != 200 || card["state"] != "off" {
		t.Errorf("turn off = %d %v", got, card)
	}
	if e.call(e.client(), "GET", "/api/v1/auth/providers", nil, &prov, nil); prov["entra"] {
		t.Error("providers still lists Microsoft while it is off")
	}
	if got := e.call(root, "POST", "/api/v1/integrations/entra/sync", nil, &er, nil); got != 400 {
		t.Errorf("sync while off = %d", got)
	}
	// Remove.
	if got := e.call(root, "PUT", "/api/v1/integrations/entra", map[string]any{}, &v, nil); got != 200 || v["configured"] != false {
		t.Errorf("remove = %d %v", got, v)
	}
}

func TestSignInWithMicrosoft(t *testing.T) {
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	root := e.client()
	e.login(root, "root", password)
	e.ms.Set(entratest.AccessGroup, annOID, true)
	e.ms.Set(entratest.AccessGroup, caraOID, true)
	if got := e.call(root, "PUT", "/api/v1/integrations/entra", entraForm(e), nil, nil); got != 200 {
		t.Fatalf("save = %d", got)
	}

	// Start: a redirect to Microsoft with a short-lived, locked-down cookie.
	br := e.browser()
	resp := e.get(br, "/api/v1/auth/entra/start")
	fc := setCookie(resp, "siemlite_sso")
	if fc == nil || !fc.HttpOnly || !fc.Secure || fc.SameSite != http.SameSiteLaxMode || fc.Path != "/api/v1/auth/entra" || fc.MaxAge <= 0 || fc.MaxAge > 600 {
		t.Fatalf("flow cookie = %+v", fc)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("the start redirect can be cached")
	}
	authURL, state := e.startSSO(br)
	e.ms.Expect(authURL, annOID, "Jane.Doe@Example.com")

	// Back from Microsoft: signed in, the flow cookie gone, the session cookie strict.
	resp = e.get(br, "/api/v1/auth/entra/callback?code="+entratest.Code+"&state="+state)
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/" {
		t.Fatalf("callback = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp.Header.Get("Referrer-Policy") != "no-referrer" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("the callback redirect leaks or caches")
	}
	sess := setCookie(resp, auth.CookieName)
	if sess == nil || sess.Value == "" || !sess.HttpOnly || !sess.Secure || sess.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie = %+v", sess)
	}
	if cleared := setCookie(resp, "siemlite_sso"); cleared == nil || cleared.MaxAge >= 0 {
		t.Errorf("the flow cookie wasn't cleared: %+v", cleared)
	}
	var me struct{ Username, Role string }
	if got := e.call(br, "GET", "/api/v1/me", nil, &me, nil); got != 200 || me.Username != "jane.doe@example.com" || me.Role != "standard" {
		t.Fatalf("me = %d %+v", got, me)
	}
	// A Standard user, so not the admin pages.
	if got := e.call(br, "GET", "/api/v1/integrations/entra", nil, nil, nil); got != 403 {
		t.Errorf("an SSO standard user reached admin = %d", got)
	}
	// The account shows how it signs in, and has no password to guess or reset.
	var users []struct {
		Username     string `json:"username"`
		AuthProvider string `json:"auth_provider"`
		Disabled     bool   `json:"disabled"`
		ID           int64  `json:"id"`
	}
	e.call(root, "GET", "/api/v1/users", nil, &users, nil)
	var annID int64
	for _, u := range users {
		if u.Username == "jane.doe@example.com" && u.AuthProvider == "entra" && !u.Disabled {
			annID = u.ID
		}
	}
	if annID == 0 {
		t.Fatalf("users = %+v", users)
	}
	var er map[string]string
	if got := e.call(root, "POST", "/api/v1/users/"+strconv.FormatInt(annID, 10)+"/password", map[string]any{"password": "a-long-enough-password"}, &er, nil); got != 400 || !strings.Contains(er["error"], "another service") {
		t.Errorf("password for an SSO user = %d %v", got, er)
	}
	if got := e.login(e.client(), "jane.doe@example.com", "anything-at-all-123"); got.StatusCode != 401 {
		t.Errorf("password sign-in for an SSO user = %d", got.StatusCode)
	}

	// Audit: a sign-in event with no secrets in it.
	deadline := time.Now().Add(3 * time.Second)
	var found bool
	for !found && time.Now().Before(deadline) {
		var ev struct {
			Events []struct {
				Message     string
				UserName    string `json:"user_name"`
				UserDisplay string `json:"user_display"`
			}
		}
		e.call(root, "GET", "/api/v1/search?q=Microsoft&limit=20", nil, &ev, nil)
		for _, x := range ev.Events {
			if strings.Contains(x.Message, "Test Person (jane.doe@example.com) signed in with Microsoft") {
				found = true
				// The User column shows the name, and the account name stays for filtering.
				if x.UserName != "jane.doe@example.com" || x.UserDisplay != "Test Person" {
					t.Errorf("user = %q, display = %q", x.UserName, x.UserDisplay)
				}
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !found {
		t.Error("no audit event for the sign-in")
	}

	// Removal: the next membership check switches her off and ends the session.
	e.ms.Remove(entratest.AccessGroup, annOID)
	var st map[string]any
	if got := e.call(root, "POST", "/api/v1/integrations/entra/sync", nil, &st, nil); got != 200 || st["disabled"] != float64(1) {
		t.Fatalf("sync = %d %v", got, st)
	}
	if got := e.call(br, "GET", "/api/v1/me", nil, nil, nil); got != 401 {
		t.Errorf("a removed person's session still works = %d", got)
	}
	// And she can't get back in until she is in the group again.
	br2 := e.browser()
	authURL, state = e.startSSO(br2)
	e.ms.Expect(authURL, annOID, "jane.doe@example.com")
	resp = e.get(br2, "/api/v1/auth/entra/callback?code="+entratest.Code+"&state="+state)
	if resp.Header.Get("Location") != "/?sso_error=not_in_group" || setCookie(resp, auth.CookieName) != nil {
		t.Errorf("a removed person signed in: %d %q cookie=%v", resp.StatusCode, resp.Header.Get("Location"), setCookie(resp, auth.CookieName))
	}
}

func TestSignInWithMicrosoftRefusals(t *testing.T) {
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	root := e.client()
	e.login(root, "root", password)

	// Not set up: the start goes back to the sign-in page, and the page offers no button.
	br := e.browser()
	if resp := e.get(br, "/api/v1/auth/entra/start"); resp.Header.Get("Location") != "/?sso_error=off" {
		t.Errorf("start while off = %q", resp.Header.Get("Location"))
	}
	e.call(root, "PUT", "/api/v1/integrations/entra", entraForm(e), nil, nil)
	e.ms.Set(entratest.AccessGroup, annOID, true)

	for name, tc := range map[string]struct {
		query string
		prep  func(c *http.Client)
		want  string
	}{
		"no flow cookie": {"code=" + entratest.Code + "&state=x", func(c *http.Client) {}, "expired"},
		"cancelled":      {"error=access_denied&error_description=hidden", func(c *http.Client) {}, "denied"},
		"no parameters":  {"", func(c *http.Client) {}, "expired"},
	} {
		c := e.browser()
		tc.prep(c)
		resp := e.get(c, "/api/v1/auth/entra/callback?"+tc.query)
		if resp.Header.Get("Location") != "/?sso_error="+tc.want || setCookie(resp, auth.CookieName) != nil {
			t.Errorf("%s: %q session=%v", name, resp.Header.Get("Location"), setCookie(resp, auth.CookieName))
		}
	}

	// A wrong state with a real flow cookie.
	c := e.browser()
	authURL, _ := e.startSSO(c)
	e.ms.Expect(authURL, annOID, "jane.doe@example.com")
	resp := e.get(c, "/api/v1/auth/entra/callback?code="+entratest.Code+"&state=not-the-state")
	if resp.Header.Get("Location") != "/?sso_error=failed" || setCookie(resp, auth.CookieName) != nil {
		t.Errorf("wrong state: %q", resp.Header.Get("Location"))
	}
	// The cookie is spent: the genuine state no longer works for this browser.
	u, _ := url.Parse(authURL)
	state := u.Query().Get("state")
	resp = e.get(c, "/api/v1/auth/entra/callback?code="+entratest.Code+"&state="+state)
	if resp.Header.Get("Location") != "/?sso_error=expired" {
		t.Errorf("reusing a spent flow: %q", resp.Header.Get("Location"))
	}
	// A forged token never signs anyone in.
	c = e.browser()
	authURL, state = e.startSSO(c)
	e.ms.Opts.OtherKey = entratest.RSAKey(t)
	e.ms.Expect(authURL, annOID, "jane.doe@example.com")
	resp = e.get(c, "/api/v1/auth/entra/callback?code="+entratest.Code+"&state="+state)
	if resp.Header.Get("Location") != "/?sso_error=failed" || setCookie(resp, auth.CookieName) != nil {
		t.Errorf("forged token: %q", resp.Header.Get("Location"))
	}
	e.ms.Opts = entratest.TokenOptions{}

	// A name already used by a local account is refused, and not taken over.
	e.user("jane.doe@example.com", auth.RoleAdmin)
	c = e.browser()
	authURL, state = e.startSSO(c)
	e.ms.Expect(authURL, annOID, "jane.doe@example.com")
	resp = e.get(c, "/api/v1/auth/entra/callback?code="+entratest.Code+"&state="+state)
	if resp.Header.Get("Location") != "/?sso_error=name_taken" || setCookie(resp, auth.CookieName) != nil {
		t.Errorf("name taken: %q", resp.Header.Get("Location"))
	}

	// Repeated failures lock the address out of sign-in, like wrong passwords do.
	for i := 0; i < 12; i++ {
		e.get(e.browser(), "/api/v1/auth/entra/callback?code=x&state=y")
	}
	if resp := e.get(e.browser(), "/api/v1/auth/entra/callback?code=x&state=y"); resp.Header.Get("Location") != "/?sso_error=too_many" {
		t.Errorf("after many failures: %q", resp.Header.Get("Location"))
	}
}

func TestTurningOffEntraCannotLockEveryoneOut(t *testing.T) {
	e := newEnv(t)
	e.user("root", auth.RoleAdmin) // a local admin, to configure it
	root := e.client()
	e.login(root, "root", password)
	form := entraForm(e)
	form["admin_group_id"] = entratest.AdminGroup
	if got := e.call(root, "PUT", "/api/v1/integrations/entra", form, nil, nil); got != 200 {
		t.Fatalf("save = %d", got)
	}
	e.ms.Set(entratest.AccessGroup, annOID, true)
	e.ms.Set(entratest.AdminGroup, annOID, true)
	br := e.browser()
	authURL, state := e.startSSO(br)
	e.ms.Expect(authURL, annOID, "jane.doe@example.com")
	if resp := e.get(br, "/api/v1/auth/entra/callback?code="+entratest.Code+"&state="+state); resp.Header.Get("Location") != "/" {
		t.Fatalf("sign-in = %q", resp.Header.Get("Location"))
	}
	var me struct{ Role string }
	if got := e.call(br, "GET", "/api/v1/me", nil, &me, nil); got != 200 || me.Role != "admin" {
		t.Fatalf("jane.doe = %d %+v", got, me)
	}

	// The local admin can turn it off: Jane.Doe's session ends, and she can't sign in again until it is back on.
	var card map[string]any
	if got := e.call(root, "POST", "/api/v1/integrations/entra/enabled", map[string]any{"enabled": false}, &card, nil); got != 200 || card["state"] != "off" {
		t.Fatalf("turn off = %d %v", got, card)
	}
	if got := e.call(br, "GET", "/api/v1/me", nil, nil, nil); got != 401 {
		t.Errorf("a Microsoft session survived turning it off = %d", got)
	}
	if got := e.call(root, "GET", "/api/v1/me", nil, nil, nil); got != 200 {
		t.Errorf("the local admin was signed out = %d", got)
	}
	e.call(root, "POST", "/api/v1/integrations/entra/enabled", map[string]any{"enabled": true}, nil, nil)

	// Without any local admin left, the same request is refused.
	if err := e.repo.SetUserDisabled(t.Context(), 1, true); err != nil && !strings.Contains(err.Error(), "admin") {
		t.Fatal(err)
	}
	janeDoe := e.browser()
	authURL, state = e.startSSO(janeDoe)
	e.ms.Expect(authURL, annOID, "jane.doe@example.com")
	e.get(janeDoe, "/api/v1/auth/entra/callback?code="+entratest.Code+"&state="+state)
	var er map[string]string
	if got := e.call(janeDoe, "POST", "/api/v1/integrations/entra/enabled", map[string]any{"enabled": false}, &er, nil); got != 400 || !strings.Contains(er["error"], "lock everyone out") {
		t.Errorf("turning off as the only admin = %d %v", got, er)
	}
	if got := e.call(janeDoe, "PUT", "/api/v1/integrations/entra", map[string]any{}, &er, nil); got != 400 {
		t.Errorf("removing as the only admin = %d %v", got, er)
	}
	if got := e.call(janeDoe, "GET", "/api/v1/me", nil, nil, nil); got != 200 {
		t.Errorf("the refused change signed her out = %d", got)
	}
}

// A sign-in that is under way when Microsoft sign-in is turned off must not
// leave a session behind: turning it off ends every Microsoft session, and
// this one doesn't exist yet when that happens.
func TestTurningOffDuringASignInLeavesNoSession(t *testing.T) {
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	root := e.client()
	e.login(root, "root", password)
	e.ms.Set(entratest.AccessGroup, annOID, true)
	if got := e.call(root, "PUT", "/api/v1/integrations/entra", entraForm(e), nil, nil); got != 200 {
		t.Fatalf("save = %d", got)
	}
	br := e.browser()
	authURL, state := e.startSSO(br)
	e.ms.Expect(authURL, annOID, "jane.doe@example.com")
	// The admin turns it off while the sign-in is being completed.
	e.ms.BeforeCodeExchange = func() {
		if got := e.call(root, "POST", "/api/v1/integrations/entra/enabled", map[string]any{"enabled": false}, nil, nil); got != 200 {
			t.Errorf("turning off mid-sign-in = %d", got)
		}
	}
	resp := e.get(br, "/api/v1/auth/entra/callback?code="+entratest.Code+"&state="+state)
	e.ms.BeforeCodeExchange = nil
	if resp.Header.Get("Location") != "/?sso_error=off" || setCookie(resp, auth.CookieName) != nil {
		t.Errorf("callback = %q session cookie = %v", resp.Header.Get("Location"), setCookie(resp, auth.CookieName))
	}
	var n int
	if err := e.repo.DB().Read.QueryRow(`SELECT COUNT(*) FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.auth_provider = 'entra'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d Microsoft sessions exist after it was turned off (%v)", n, err)
	}
}

// TestMembershipCheckAtSignIn: the access group is checked by asking Graph
// for the group's members filtered to the person, and, where Graph won't
// filter, by reading the whole member list; someone outside the group is
// refused either way.
func TestMembershipCheckAtSignIn(t *testing.T) {
	for _, noFilter := range []bool{false, true} {
		e := newEnv(t)
		e.user("root", auth.RoleAdmin)
		root := e.client()
		e.login(root, "root", password)
		e.ms.Set(entratest.AccessGroup, annOID, true)
		if got := e.call(root, "PUT", "/api/v1/integrations/entra", entraForm(e), nil, nil); got != 200 {
			t.Fatalf("save = %d", got)
		}
		e.ms.NoFilter = noFilter
		e.ms.Filtered, e.ms.Listed = 0, 0

		br := e.browser()
		authURL, state := e.startSSO(br)
		e.ms.Expect(authURL, annOID, "jane.doe@example.com")
		e.get(br, "/api/v1/auth/entra/callback?code="+entratest.Code+"&state="+state)
		if got := e.call(br, "GET", "/api/v1/me", nil, nil, nil); got != 200 {
			t.Errorf("noFilter=%v: a member couldn't sign in (%d)", noFilter, got)
		}
		if !noFilter && (e.ms.Filtered == 0 || e.ms.Listed != 0) {
			t.Errorf("the filtered lookup wasn't used: filtered %d, listed %d", e.ms.Filtered, e.ms.Listed)
		}
		if noFilter && e.ms.Listed == 0 {
			t.Error("no fallback to the member list")
		}

		out := e.browser()
		authURL, state = e.startSSO(out)
		e.ms.Expect(authURL, bobOID, "jane.doe2@example.com")
		resp := e.get(out, "/api/v1/auth/entra/callback?code="+entratest.Code+"&state="+state)
		if loc := resp.Header.Get("Location"); !strings.Contains(loc, "sso_error=not_in_group") {
			t.Errorf("noFilter=%v: someone outside the group = %q", noFilter, loc)
		}
	}
}

// TestNewMemberNotYetInTheFilteredList: Graph's filtered lists can lag; the
// full list decides before anyone is refused.
func TestNewMemberNotYetInTheFilteredList(t *testing.T) {
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	root := e.client()
	e.login(root, "root", password)
	e.ms.Set(entratest.AccessGroup, annOID, true)
	if got := e.call(root, "PUT", "/api/v1/integrations/entra", entraForm(e), nil, nil); got != 200 {
		t.Fatalf("save = %d", got)
	}
	e.ms.Lag = annOID // the filtered lookup doesn't know about jane.doe yet
	br := e.browser()
	authURL, state := e.startSSO(br)
	e.ms.Expect(authURL, annOID, "jane.doe@example.com")
	e.get(br, "/api/v1/auth/entra/callback?code="+entratest.Code+"&state="+state)
	if got := e.call(br, "GET", "/api/v1/me", nil, nil, nil); got != 200 || e.ms.Listed == 0 {
		t.Errorf("a new member was refused (%d, listed %d)", got, e.ms.Listed)
	}
}

// TestMicrosoftDisplayName: a Microsoft account shows its display name, keeps
// its email as the unique account name, and follows a rename in Entra.
func TestMicrosoftDisplayName(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	root := e.client()
	e.login(root, "root", password)
	e.ms.Set(entratest.AccessGroup, annOID, true)
	e.ms.Names = map[string]string{annOID: "Jane  Doe\u202e"} // spaces and a direction override to tidy
	if got := e.call(root, "PUT", "/api/v1/integrations/entra", entraForm(e), nil, nil); got != 200 {
		t.Fatalf("save = %d", got)
	}
	br := e.browser()
	authURL, state := e.startSSO(br)
	e.ms.Expect(authURL, annOID, "Jane.Doe@Example.com")
	e.get(br, "/api/v1/auth/entra/callback?code="+entratest.Code+"&state="+state)

	var me struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
	}
	if got := e.call(br, "GET", "/api/v1/me", nil, &me, nil); got != 200 || me.Username != "jane.doe@example.com" || me.DisplayName != "Jane Doe" {
		t.Fatalf("me = %d %+v", got, me)
	}
	var users []struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
	}
	e.call(root, "GET", "/api/v1/users", nil, &users, nil)
	found := false
	for _, u := range users {
		found = found || (u.Username == "jane.doe@example.com" && u.DisplayName == "Jane Doe")
	}
	if !found {
		t.Errorf("users = %+v", users)
	}
	// Audit messages name her by both; the actor stays the account name.
	if err := e.worker.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	var res search.Result
	e.call(root, "GET", "/api/v1/search?q="+url.QueryEscape(`"signed in with Microsoft"`), nil, &res, nil)
	if res.Count != 1 || !strings.Contains(res.Events[0].Message, "Jane Doe (jane.doe@example.com) signed in with Microsoft") {
		t.Errorf("audit = %d %+v", res.Count, res.Events)
	}

	// Renamed in Entra: the group check updates the name.
	e.ms.Names[annOID] = "Jane.Doe Renamed"
	if got := e.call(root, "POST", "/api/v1/integrations/entra/sync", nil, nil, nil); got != 200 {
		t.Fatalf("sync = %d", got)
	}
	if e.call(br, "GET", "/api/v1/me", nil, &me, nil); me.DisplayName != "Jane.Doe Renamed" || me.Username != "jane.doe@example.com" {
		t.Errorf("after rename = %+v", me)
	}
	// Any other message that starts with her account name gets her display name too.
	if got := e.call(br, "POST", "/api/v1/logout", nil, nil, nil); got != 200 {
		t.Fatalf("logout = %d", got)
	}
	if err := e.worker.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	e.call(root, "GET", "/api/v1/search?q="+url.QueryEscape(`"signed out"`), nil, &res, nil)
	if res.Count != 1 || res.Events[0].Message != "Jane.Doe Renamed (jane.doe@example.com) signed out" {
		t.Errorf("sign-out audit = %d %+v", res.Count, res.Events)
	}
}

// TestDisplayNameCantPassForAnotherAccount: a display name is free text in
// Entra, so one that could be taken for another account isn't shown; the
// account's email is shown instead.
func TestDisplayNameCantPassForAnotherAccount(t *testing.T) {
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	e.user("admin", auth.RoleAdmin)
	root := e.client()
	e.login(root, "root", password)
	e.ms.Set(entratest.AccessGroup, annOID, true)
	e.ms.Set(entratest.AccessGroup, caraOID, true)
	e.ms.Names = map[string]string{annOID: "Jane Doe", caraOID: "John Doe"}
	if got := e.call(root, "PUT", "/api/v1/integrations/entra", entraForm(e), nil, nil); got != 200 {
		t.Fatalf("save = %d", got)
	}
	signIn := func(oid, upn string) string {
		br := e.browser()
		authURL, state := e.startSSO(br)
		e.ms.Expect(authURL, oid, upn)
		e.get(br, "/api/v1/auth/entra/callback?code="+entratest.Code+"&state="+state)
		var me struct {
			Username    string `json:"username"`
			DisplayName string `json:"display_name"`
		}
		if got := e.call(br, "GET", "/api/v1/me", nil, &me, nil); got != 200 || me.Username != upn {
			t.Fatalf("%s: me = %d %+v", upn, got, me)
		}
		return me.DisplayName
	}
	if got := signIn(annOID, "jane.doe@example.com"); got != "Jane Doe" {
		t.Fatalf("an ordinary name = %q", got)
	}
	for _, name := range []string{
		"ADMIN",                           // a local account's username
		"Jane Doe",                        // another person's display name
		"jane.doe@example.com",            // another account's email
		"John Doe (john.doe@example.com)", // shaped like "Name (account)"
		"root ",                           // tidied, then a username
	} {
		e.ms.Names[caraOID] = name
		if got := signIn(caraOID, "jane.doe8@example.com"); got != "" {
			t.Errorf("%q was shown as %q", name, got)
		}
	}
	// The membership check applies the same rule.
	e.ms.Names[caraOID] = "John Doe"
	signIn(caraOID, "jane.doe8@example.com")
	e.ms.Names[caraOID] = "Jane Doe"
	if got := e.call(root, "POST", "/api/v1/integrations/entra/sync", nil, nil, nil); got != 200 {
		t.Fatalf("sync = %d", got)
	}
	var users []struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
	}
	e.call(root, "GET", "/api/v1/users", nil, &users, nil)
	for _, u := range users {
		if u.Username == "jane.doe8@example.com" && u.DisplayName != "" {
			t.Errorf("after the check, jane.doe8 shows as %q", u.DisplayName)
		}
	}
}

// A browser (or something in front of it) can send the callback twice. The
// code works once, so the repeat must not show up as a failed sign-in, and a
// repeat that carries the cookie gets the same session.
func TestRepeatedMicrosoftCallbackIsNotAFailure(t *testing.T) {
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	root := e.client()
	e.login(root, "root", password)
	e.ms.Set(entratest.AccessGroup, annOID, true)
	if got := e.call(root, "PUT", "/api/v1/integrations/entra", entraForm(e), nil, nil); got != 200 {
		t.Fatalf("save = %d", got)
	}
	failures := func() int {
		var ev struct{ Events []struct{ Message string } }
		e.call(root, "GET", "/api/v1/search?q=%22Microsoft%20failed%22&limit=20", nil, &ev, nil)
		return len(ev.Events)
	}

	// At once, both with the flow cookie: each is sent to the same place, with
	// the same session.
	br := e.browser()
	authURL, state := e.startSSO(br)
	e.ms.Expect(authURL, annOID, "jane.doe@example.com")
	path := "/api/v1/auth/entra/callback?code=" + entratest.Code + "&state=" + state
	var wg sync.WaitGroup
	resps := make([]*http.Response, 2)
	for i := range resps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest("GET", e.srv.URL+path, nil)
			for _, c := range br.Jar.Cookies(req.URL) {
				req.AddCookie(c)
			}
			resp, err := br.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
			resps[i] = resp
		}()
	}
	wg.Wait()
	var tokens []string
	for _, r := range resps {
		if r == nil {
			t.FailNow()
		}
		if r.Header.Get("Location") != "/" {
			t.Errorf("a callback went to %q", r.Header.Get("Location"))
		}
		if c := setCookie(r, auth.CookieName); c != nil {
			tokens = append(tokens, c.Value)
		}
	}
	if len(tokens) != 2 || tokens[0] != tokens[1] {
		t.Errorf("sessions from the two callbacks = %d, same = %v", len(tokens), len(tokens) == 2 && tokens[0] == tokens[1])
	}

	// Again afterwards, without the flow cookie (the first answer cleared it).
	later := e.browser()
	resp := e.get(later, path)
	if resp.Header.Get("Location") != "/" || setCookie(resp, auth.CookieName) != nil {
		t.Errorf("a late repeat: %q, session cookie %v", resp.Header.Get("Location"), setCookie(resp, auth.CookieName) != nil)
	}
	time.Sleep(200 * time.Millisecond)
	if n := failures(); n != 0 {
		t.Errorf("%d failed sign-ins recorded for one sign-in", n)
	}
}

// TestDeletedMicrosoftAccountStaysRemoved: deleting a Microsoft account signs the person out and keeps them out, even
// while they are still in the Entra access group; their next sign-in used to make a new account that saw every source.
// The Users page lists who was removed, and an admin can allow them again.
func TestDeletedMicrosoftAccountStaysRemoved(t *testing.T) {
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	e.user("sam", auth.RoleStandard)
	root, sam := e.client(), e.client()
	e.login(root, "root", password)
	e.login(sam, "sam", password)
	e.ms.Set(entratest.AccessGroup, annOID, true)
	if got := e.call(root, "PUT", "/api/v1/integrations/entra", entraForm(e), nil, nil); got != 200 {
		t.Fatalf("save = %d", got)
	}
	signIn := func() (*http.Client, string) {
		br := e.browser()
		authURL, state := e.startSSO(br)
		e.ms.Expect(authURL, annOID, "jane.doe@example.com")
		resp := e.get(br, "/api/v1/auth/entra/callback?code="+entratest.Code+"&state="+state)
		if c := setCookie(resp, auth.CookieName); c != nil && resp.Header.Get("Location") != "/" {
			t.Errorf("a refused sign-in set a session cookie")
		}
		return br, resp.Header.Get("Location")
	}
	type user struct {
		ID       int64   `json:"id"`
		Username string  `json:"username"`
		Limited  bool    `json:"limited"`
		Sources  []int64 `json:"sources"`
	}
	jane := func() *user {
		var users []user
		e.call(root, "GET", "/api/v1/users", nil, &users, nil)
		for _, u := range users {
			if u.Username == "jane.doe@example.com" {
				return &u
			}
		}
		return nil
	}

	br, loc := signIn()
	if loc != "/" || jane() == nil {
		t.Fatalf("first sign-in went to %q", loc)
	}
	var src struct {
		Source struct{ ID int64 } `json:"source"`
	}
	if got := e.call(root, "POST", "/api/v1/sources", map[string]any{"name": "web"}, &src, nil); got != 201 {
		t.Fatalf("create source = %d", got)
	}
	id := jane().ID
	if got := e.call(root, "PATCH", fmt.Sprintf("/api/v1/users/%d", id), map[string]any{"sources": []int64{src.Source.ID}}, nil, nil); got != 200 {
		t.Fatalf("limit = %d", got)
	}
	// Nothing to list yet: the Users page shows no Removed panel.
	var removed []map[string]any
	if got := e.call(root, "GET", "/api/v1/users/removed", nil, &removed, nil); got != 200 || removed == nil || len(removed) != 0 {
		t.Fatalf("removed before any = %d %v", got, removed)
	}

	// Deleted: her session ends at once, and she can't sign in again, still in the group.
	if got := e.call(root, "DELETE", fmt.Sprintf("/api/v1/users/%d", id), nil, nil, nil); got != 200 {
		t.Fatalf("delete = %d", got)
	}
	if got := e.call(br, "GET", "/api/v1/me", nil, nil, nil); got != 401 {
		t.Errorf("a deleted person's session still works = %d", got)
	}
	if _, loc := signIn(); loc != "/?sso_error=removed" {
		t.Errorf("a deleted person signing in again went to %q", loc)
	}
	if u := jane(); u != nil {
		t.Fatalf("a deleted person got a new account: %+v", u)
	}

	// Admins see who was removed; nobody else does.
	if got := e.call(root, "GET", "/api/v1/users/removed", nil, &removed, nil); got != 200 || len(removed) != 1 {
		t.Fatalf("removed = %d %v", got, removed)
	}
	r := removed[0]
	if r["username"] != "jane.doe@example.com" || r["display_name"] != "Test Person" || r["provider"] != "entra" || r["removed_by"] != "root" || r["removed_at"] == float64(0) {
		t.Errorf("removed entry = %v", r)
	}
	if raw, _ := json.Marshal(r); strings.Contains(string(raw), annOID) {
		t.Errorf("the Microsoft object ID is shown: %s", raw)
	}
	rid := int64(r["id"].(float64))
	if got := e.call(sam, "GET", "/api/v1/users/removed", nil, nil, nil); got != 403 {
		t.Errorf("a standard user listed removed accounts = %d", got)
	}
	if got := e.call(sam, "DELETE", fmt.Sprintf("/api/v1/users/removed/%d", rid), nil, nil, nil); got != 403 {
		t.Errorf("a standard user allowed a removed account = %d", got)
	}

	// Allowed again: she signs in and gets a new account.
	if got := e.call(root, "DELETE", fmt.Sprintf("/api/v1/users/removed/%d", rid), nil, nil, nil); got != 200 {
		t.Fatalf("allow again = %d", got)
	}
	if got := e.call(root, "DELETE", fmt.Sprintf("/api/v1/users/removed/%d", rid), nil, nil, nil); got != 404 {
		t.Errorf("allowing twice = %d, want 404", got)
	}
	if e.call(root, "GET", "/api/v1/users/removed", nil, &removed, nil); len(removed) != 0 {
		t.Errorf("still listed after allowing: %v", removed)
	}
	br, loc = signIn()
	if u := jane(); loc != "/" || u == nil || u.ID == id {
		t.Errorf("allowed again: went to %q, account %+v", loc, u)
	}
	if got := e.call(br, "GET", "/api/v1/me", nil, nil, nil); got != 200 {
		t.Errorf("signed in again = %d", got)
	}
	// Both are in the audit log.
	deadline := time.Now().Add(3 * time.Second)
	var deleted, allowed bool
	for !(deleted && allowed) && time.Now().Before(deadline) {
		var ev struct{ Events []struct{ Message string } }
		e.call(root, "GET", "/api/v1/search?limit=50&q="+url.QueryEscape("jane.doe@example.com"), nil, &ev, nil)
		for _, x := range ev.Events {
			deleted = deleted || strings.Contains(x.Message, "root deleted the user jane.doe@example.com")
			allowed = allowed || strings.Contains(x.Message, "root allowed jane.doe@example.com to sign in with Microsoft again")
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !deleted || !allowed {
		t.Errorf("audit: deleted %v, allowed %v", deleted, allowed)
	}
}

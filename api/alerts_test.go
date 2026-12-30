package api_test

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"siemlite/pkg/auth"
	"siemlite/pkg/ingest"
	"siemlite/pkg/ocsf"
	"siemlite/pkg/search"
	"siemlite/pkg/storage"
)

// TestFailedSignInsRaiseAnAlert follows a password-guessing attempt from the
// audit log in INTERNAL through the built-in rule to an alert an analyst works.
func TestFailedSignInsRaiseAnAlert(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.user("root", auth.RoleAdmin)
	e.user("sam", auth.RoleStandard)
	for i := 0; i < 5; i++ {
		expect(t, "wrong password", e.login(e.client(), "root", fmt.Sprintf("guess %d", i)), 401)
	}
	root := e.client()
	expect(t, "root login", e.login(root, "root", password), 200)
	if err := e.worker.Drain(ctx); err != nil {
		t.Fatal(err)
	}

	// Each attempt is an INTERNAL event with the action and caller's address.
	var res search.Result
	e.call(root, "GET", "/api/v1/search?q="+url.QueryEscape(`"sign-in failed"`), nil, &res, nil)
	if res.Count != 5 {
		t.Fatalf("audit events for failed sign-ins = %d, want 5", res.Count)
	}
	for _, ev := range res.Events {
		if ev.SourceName != "INTERNAL" || !strings.Contains(string(ev.Fields), `"action":"signin.failed"`) ||
			ev.SrcIP != "127.0.0.1" {
			t.Errorf("audit event = source %q, src %q, fields %s", ev.SourceName, ev.SrcIP, ev.Fields)
		}
	}

	if _, err := e.alerts.Check(ctx); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Alerts []storage.Alert `json:"alerts"`
		Counts map[string]int  `json:"counts"`
	}
	sam := e.client()
	e.login(sam, "sam", password)
	e.call(sam, "GET", "/api/v1/alerts?status=open", nil, &list, nil)
	if len(list.Alerts) != 1 || list.Alerts[0].RuleName != "Failed sign-ins to SIEMLite" ||
		list.Alerts[0].GroupValue != "127.0.0.1" || list.Alerts[0].Count != 5 {
		t.Fatalf("open alerts = %+v", list.Alerts)
	}
	id := list.Alerts[0].ID

	// A standard user may work alerts; bad statuses and ids are refused.
	path := fmt.Sprintf("/api/v1/alerts/%d", id)
	if got := e.call(sam, "PATCH", path, map[string]any{"status": "snoozed"}, nil, nil); got != 400 {
		t.Errorf("bad status = %d", got)
	}
	if got := e.call(sam, "PATCH", "/api/v1/alerts/999", map[string]any{"status": "closed", "note": "no such alert"}, nil, nil); got != 404 {
		t.Errorf("missing alert = %d", got)
	}
	if got := e.call(sam, "GET", "/api/v1/alerts?status=bogus", nil, nil, nil); got != 400 {
		t.Errorf("bad status filter = %d", got)
	}
	// Acknowledging needs a note, as closing does (below); a refused one changes nothing.
	for name, body := range map[string]map[string]any{
		"no note": {"status": "acknowledged"}, "blank": {"status": "acknowledged", "note": "  \n\t "},
		"too short": {"status": "acknowledged", "note": "ok"}, "too long": {"status": "acknowledged", "note": strings.Repeat("x", 1001)},
		"control": {"status": "acknowledged", "note": "bad\x07note"},
	} {
		var er struct {
			Error string `json:"error"`
		}
		if got := e.call(sam, "PATCH", path, body, &er, nil); got != 400 || er.Error != "Say why you're acknowledging this alert." {
			t.Errorf("acknowledge with %s = %d %q", name, got, er.Error)
		}
	}
	e.call(sam, "GET", "/api/v1/alerts?status=open", nil, &list, nil)
	if len(list.Alerts) != 1 {
		t.Fatalf("a refused acknowledgement changed the alert: %+v", list.Alerts)
	}
	var a storage.Alert
	if got := e.call(sam, "PATCH", path, map[string]any{"status": "acknowledged", "note": "Looking into it."}, &a, nil); got != 200 ||
		a.Status != "acknowledged" || a.UpdatedBy != "sam" {
		t.Fatalf("acknowledge = %d %+v", got, a)
	}

	// More failures while acknowledged add to the same alert.
	for i := 0; i < 2; i++ {
		e.login(e.client(), "root", "another guess")
	}
	e.worker.Drain(ctx)
	if _, err := e.alerts.Check(ctx); err != nil {
		t.Fatal(err)
	}
	e.call(sam, "GET", "/api/v1/alerts?status=all", nil, &list, nil)
	if len(list.Alerts) != 1 || list.Alerts[0].Count != 7 || list.Alerts[0].Status != "acknowledged" {
		t.Errorf("after more failures = %+v", list.Alerts)
	}
	if list.Counts["acknowledged"] != 1 || list.Counts["open"] != 0 {
		t.Errorf("counts = %v", list.Counts)
	}

	// Closing needs a note: none, blank, too short, too long or with control characters is refused.
	for name, body := range map[string]map[string]any{
		"no note": {"status": "closed"}, "blank": {"status": "closed", "note": "  \n\t "},
		"too short": {"status": "closed", "note": "ok"}, "too long": {"status": "closed", "note": strings.Repeat("x", 1001)},
		"control": {"status": "closed", "note": "bad\x07note"},
	} {
		var er struct {
			Error string `json:"error"`
		}
		if got := e.call(sam, "PATCH", path, body, &er, nil); got != 400 || er.Error != "Say why you're closing this alert." {
			t.Errorf("close with %s = %d %q", name, got, er.Error)
		}
	}
	e.call(sam, "GET", "/api/v1/alerts?status=acknowledged", nil, &list, nil)
	if len(list.Alerts) != 1 {
		t.Fatalf("a refused close changed the alert: %+v", list.Alerts)
	}

	// Closing is audited too, under the analyst's name, with the note.
	var closed storage.Alert
	if got := e.call(sam, "PATCH", path, map[string]any{"status": "closed", "note": "  Test traffic from the pen test.\nNo action needed. "}, &closed, nil); got != 200 ||
		closed.Status != "closed" || closed.CloseNote != "Test traffic from the pen test.\nNo action needed." || closed.UpdatedBy != "sam" {
		t.Fatalf("close = %d %+v", got, closed)
	}
	e.worker.Drain(ctx)
	e.call(root, "GET", "/api/v1/search?q="+url.QueryEscape(`"closed the alert"`), nil, &res, nil)
	if res.Count != 1 || !strings.Contains(string(res.Events[0].Fields), `"action":"alert.closed"`) ||
		!strings.Contains(res.Events[0].Message, "Test traffic from the pen test.") {
		t.Errorf("close audit = %d %+v", res.Count, res.Events)
	}
	e.call(sam, "GET", "/api/v1/alerts?status=closed", nil, &list, nil)
	if len(list.Alerts) != 1 || !strings.Contains(list.Alerts[0].CloseNote, "pen test") {
		t.Errorf("listed closed alert = %+v", list.Alerts)
	}
	// Reopening needs no note and shows none.
	var re storage.Alert
	if got := e.call(sam, "PATCH", path, map[string]any{"status": "open"}, &re, nil); got != 200 || re.Status != "open" || re.CloseNote != "" {
		t.Errorf("reopen = %d %+v", got, re)
	}
	// The alert's popup reads what was done to it: who, when and why, oldest first.
	var one struct {
		Alert   storage.Alert         `json:"alert"`
		Actions []storage.AlertAction `json:"actions"`
	}
	if got := e.call(sam, "GET", path, nil, &one, nil); got != 200 || one.Alert.ID == 0 {
		t.Fatalf("get alert = %d %+v", got, one)
	}
	var seq []string
	for _, a := range one.Actions {
		seq = append(seq, a.Status+" by "+a.By)
		if a.At == 0 {
			t.Errorf("action %+v has no time", a)
		}
	}
	if strings.Join(seq, ", ") != "acknowledged by sam, closed by sam, open by sam" {
		t.Errorf("actions = %v", seq)
	}
	if n := one.Actions[1].Note; !strings.Contains(n, "pen test") {
		t.Errorf("close action note = %q", n)
	}
	// The reason for an acknowledgement is kept with the action.
	if got := e.call(sam, "PATCH", path, map[string]any{"status": "acknowledged", "note": "x"}, nil, nil); got != 400 {
		t.Errorf("acknowledge with a one-character reason = %d", got)
	}
	if got := e.call(sam, "PATCH", path, map[string]any{"status": "acknowledged", "note": "Looking into it now."}, nil, nil); got != 200 {
		t.Errorf("acknowledge with a reason = %d", got)
	}
	e.call(sam, "GET", path, nil, &one, nil)
	if last := one.Actions[len(one.Actions)-1]; last.Status != "acknowledged" || last.Note != "Looking into it now." {
		t.Errorf("last action = %+v", last)
	}
	if got := e.call(sam, "GET", "/api/v1/alerts/999", nil, nil, nil); got != 404 {
		t.Errorf("get a missing alert = %d", got)
	}
}

func TestRuleValidation(t *testing.T) {
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	root := e.client()
	e.login(root, "root", password)
	ok := map[string]any{"name": "Port scan", "enabled": true, "severity": 3, "query": "connection refused",
		"group_by": "src_ip", "threshold": 50, "window_minutes": 10}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for kk, vv := range ok {
			m[kk] = vv
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"no name", with("name", nil)},
		{"long name", with("name", strings.Repeat("x", 81))},
		{"severity 0", with("severity", 0)},
		{"severity 7", with("severity", 7)},
		{"threshold 0", with("threshold", 0)},
		{"huge threshold", with("threshold", 1_000_001)},
		{"window 0", with("window_minutes", 0)},
		{"window over a week", with("window_minutes", 7*24*60+1)},
		{"bad group", with("group_by", "src_port")},
		{"bad min severity", with("min_severity", 9)},
		{"missing source", with("source_id", 999)},
		{"broken query", with("query", `"unterminated`)},
		{"long description", with("description", strings.Repeat("x", 301))},
		{"unknown kind", with("kind", "volume_sideways")},
		{"volume rule without a source", with("kind", "volume_over")},
		{"volume rule with a missing source", func() map[string]any { m := with("kind", "volume_under"); m["source_id"] = 999; return m }()},
	} {
		if got := e.call(root, "POST", "/api/v1/rules", tc.body, nil, nil); got != 400 {
			t.Errorf("%s = %d, want 400", tc.name, got)
		}
	}

	var r storage.Rule
	if got := e.call(root, "POST", "/api/v1/rules", ok, &r, nil); got != 201 || r.ID == 0 {
		t.Fatalf("create = %d %+v", got, r)
	}
	if got := e.call(root, "POST", "/api/v1/rules", with("name", "PORT SCAN"), nil, nil); got != 409 {
		t.Errorf("duplicate name (any case) = %d, want 409", got)
	}
	if got := e.call(root, "PUT", fmt.Sprintf("/api/v1/rules/%d", r.ID), with("threshold", 20), &r, nil); got != 200 || r.Threshold != 20 {
		t.Errorf("update = %d %+v", got, r)
	}
	var rules []storage.Rule
	e.call(root, "GET", "/api/v1/rules", nil, &rules, nil)
	var builtin int64
	for _, ru := range rules {
		if ru.Builtin {
			builtin = ru.ID
		}
	}
	if len(rules) != 6 || builtin == 0 { // five built-in rules and this one
		t.Fatalf("rules = %d (built-in %d)", len(rules), builtin)
	}
	// A volume rule watches one source; it has no search or grouping, which are cleared.
	src, err := e.repo.CreateTokenSource(context.Background(), "chatty", "hash-chatty", nil, false, 1)
	if err != nil {
		t.Fatal(err)
	}
	var vr storage.Rule
	vol := with("kind", "volume_under")
	vol["name"], vol["source_id"], vol["threshold"] = "Chatty went quiet", src, 1
	if got := e.call(root, "POST", "/api/v1/rules", vol, &vr, nil); got != 201 || vr.Kind != "volume_under" || vr.Query != "" || vr.GroupBy != "" ||
		vr.SourceID == nil || *vr.SourceID != src || vr.Threshold != 1 || vr.WindowMinutes != 10 {
		t.Fatalf("create volume rule = %d %+v", got, vr)
	}
	if got := e.call(root, "DELETE", fmt.Sprintf("/api/v1/rules/%d", vr.ID), nil, nil, nil); got != 200 {
		t.Errorf("delete volume rule = %d", got)
	}
	rules = nil
	e.call(root, "GET", "/api/v1/rules", nil, &rules, nil)
	if len(rules) != 6 {
		t.Fatalf("rules after the volume rule = %d", len(rules))
	}
	if got := e.call(root, "DELETE", fmt.Sprintf("/api/v1/rules/%d", builtin), nil, nil, nil); got != 400 {
		t.Errorf("delete built-in = %d, want 400", got)
	}
	if got := e.call(root, "DELETE", fmt.Sprintf("/api/v1/rules/%d", r.ID), nil, nil, nil); got != 200 {
		t.Errorf("delete = %d", got)
	}
	if got := e.call(root, "DELETE", fmt.Sprintf("/api/v1/rules/%d", r.ID), nil, nil, nil); got != 404 {
		t.Errorf("delete again = %d, want 404", got)
	}
}

// A failed sign-in names the account only if it exists (people type
// passwords into the username field), and a locked-out address can't fill the
// database by trying again and again.
// The improbable travel rule is a built-in: it can be switched off or edited, not deleted or renamed.
func TestTravelRuleIsABuiltIn(t *testing.T) {
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	root := e.client()
	e.login(root, "root", password)
	if err := e.repo.EnsureTravelRule(context.Background()); err != nil {
		t.Fatal(err)
	}
	var rules []storage.Rule
	e.call(root, "GET", "/api/v1/rules", nil, &rules, nil)
	var tr storage.Rule
	for _, ru := range rules {
		if ru.Name == storage.TravelRuleName {
			tr = ru
		}
	}
	if tr.ID == 0 || !tr.Builtin || !tr.Enabled || tr.Severity != 4 || tr.Threshold != 900 {
		t.Fatalf("rule = %+v", tr)
	}
	url := fmt.Sprintf("/api/v1/rules/%d", tr.ID)
	body := func(mut func(m map[string]any)) map[string]any {
		m := map[string]any{"name": tr.Name, "enabled": tr.Enabled, "severity": tr.Severity, "query": tr.Query, "group_by": tr.GroupBy,
			"threshold": tr.Threshold, "window_minutes": tr.WindowMinutes, "kind": tr.Kind, "description": tr.Description}
		mut(m)
		return m
	}
	var got storage.Rule
	if c := e.call(root, "PUT", url, body(func(m map[string]any) {
		m["enabled"], m["severity"], m["threshold"], m["query"] = false, 5, 600, "action=signin"
	}), &got, nil); c != 200 || got.Enabled || got.Severity != 5 || got.Threshold != 600 || got.Query != "action=signin" || !got.Builtin {
		t.Errorf("edit = %d %+v", c, got)
	}
	if c := e.call(root, "PUT", url, body(func(m map[string]any) { m["name"] = "Something else" }), nil, nil); c != 400 {
		t.Errorf("rename = %d, want 400", c)
	}
	if c := e.call(root, "PUT", url, body(func(m map[string]any) { m["kind"] = "volume_over" }), nil, nil); c != 400 {
		t.Errorf("kind change = %d, want 400", c)
	}
	if c := e.call(root, "DELETE", url, nil, nil, nil); c != 400 {
		t.Errorf("delete = %d, want 400", c)
	}
}

func TestFailedSignInAuditIsSafe(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.user("root", auth.RoleAdmin)
	expect(t, "typo'd password as username", e.login(e.client(), "Tr0ub4dor&3-secret", "x"), 401)
	for i := 0; i < 60; i++ { // the address is locked out after 10; blocked attempts are recorded too
		e.login(e.client(), fmt.Sprintf("guess%d", i), "x")
	}
	e.worker.Drain(ctx)
	count := func(match string) int {
		t.Helper()
		recs, err := e.repo.Search(ctx, storage.Filter{Match: match, Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		return len(recs)
	}
	if n := count("Tr0ub4dor*"); n != 0 {
		t.Errorf("the text typed as a username was recorded %d times", n)
	}
	// Every failure until the lockout, then the lockout once, however many
	// more tries there are.
	if n := count(`"unknown username"`); n != 11 {
		t.Errorf("failed and blocked sign-ins recorded = %d, want 10 failures and 1 block", n)
	}
}

// Managing an alert (acknowledge, close, reopen) is recorded in the audit log under a message
// that names the alert. No rule may count those records: they used to match the rule that
// raised the alert, so each one raised or inflated an alert, forever.
func TestManagingAnAlertRaisesNoAlerts(t *testing.T) {
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	root := e.client()
	e.login(root, "root", password)
	ctx := context.Background()

	// A rule of ours whose phrase is in another rule's name, and an alert for that other rule.
	for name, query := range map[string]string{"Unusual zebra activity": `"zebra sighting"`, "Zebra rule watcher": `"unusual zebra"`} {
		if _, err := e.repo.SaveRule(ctx, storage.Rule{Name: name, Enabled: true, Severity: 3, Query: query, Threshold: 1, WindowMinutes: 5}, 1); err != nil {
			t.Fatal(err)
		}
	}
	// And the built-in rule: a real ingest.late event, as the worker records it.
	e.deps.Audit.LateBatch(ctx, "DealTracker - Prod01", ingest.LateBatch{Stored: 481, Oldest: time.Now().AddDate(0, 0, -60), Newest: time.Now().AddDate(0, 0, -35)}, 730)
	if err := e.worker.Submit(ctx, &ocsf.Event{Time: time.Now().UnixMilli(), CategoryUID: 6, ClassUID: 6003, SeverityID: 1,
		Message: "zebra sighting at the north gate", RawData: "zebra sighting at the north gate"}); err != nil {
		t.Fatal(err)
	}
	e.worker.Drain(ctx)
	if _, err := e.alerts.Check(ctx); err != nil {
		t.Fatal(err)
	}
	alerts := func() map[string][]storage.Alert {
		var res struct{ Alerts []storage.Alert }
		e.call(root, "GET", "/api/v1/alerts?status=all", nil, &res, nil)
		out := map[string][]storage.Alert{}
		for _, a := range res.Alerts {
			out[a.RuleName] = append(out[a.RuleName], a)
		}
		return out
	}
	before := alerts()
	if len(before["Mass ingestion of late logs"]) != 1 || before["Mass ingestion of late logs"][0].Count != 1 {
		t.Fatalf("an ingest.late event should open the built-in rule's alert once: %+v", before["Mass ingestion of late logs"])
	}
	if len(before["Unusual zebra activity"]) != 1 || len(before["Zebra rule watcher"]) != 0 {
		t.Fatalf("the real zebra event: %+v", before)
	}

	// Manage both alerts through the API, as an analyst does.
	for _, name := range []string{"Mass ingestion of late logs", "Unusual zebra activity"} {
		id := before[name][0].ID
		for _, status := range []string{"acknowledged", "closed", "open"} {
			if got := e.call(root, "PATCH", fmt.Sprintf("/api/v1/alerts/%d", id), map[string]string{"status": status, "note": "closed by the test"}, nil, nil); got != 200 {
				t.Fatalf("%s -> %s = %d", name, status, got)
			}
		}
	}
	e.worker.Drain(ctx)
	for i := 0; i < 3; i++ {
		if _, err := e.alerts.Check(ctx); err != nil {
			t.Fatal(err)
		}
	}
	after := alerts()
	for name, list := range before {
		if len(after[name]) != len(list) || after[name][0].Count != list[0].Count {
			t.Errorf("managing the alert changed %s: before %+v, after %+v", name, list, after[name])
		}
	}
	if len(after["Zebra rule watcher"]) != 0 {
		t.Errorf("a rule fired on an alert's lifecycle events: %+v", after["Zebra rule watcher"])
	}
	if len(after) != len(before) {
		t.Errorf("new alerts appeared from managing alerts: %v", after)
	}
	// The audit log does hold the lifecycle events (they are real); they are just not counted.
	waitForEvent(t, e, root, "acknowledged the alert Mass ingestion of late logs")

	// A second real ingest.late event still raises it.
	e.deps.Audit.LateBatch(ctx, "Another source", ingest.LateBatch{Stored: 70, Oldest: time.Now().AddDate(0, 0, -50), Newest: time.Now().AddDate(0, 0, -40)}, 730)
	e.worker.Drain(ctx)
	e.alerts.Check(ctx)
	if got := alerts()["Mass ingestion of late logs"]; len(got) != 1 || got[0].Count != 2 {
		t.Errorf("after a second ingest.late event: %+v", got)
	}
}

// Repeat rules ("the same keyword or severity, again and again, by one user") are checked when saved,
// always count per user, and are listed back as the kind they were saved as.
func TestRepeatRuleValidation(t *testing.T) {
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	root := e.client()
	e.login(root, "root", password)
	with := func(kind, query string, kv ...any) map[string]any {
		m := map[string]any{"name": "Repeat " + kind + query, "kind": kind, "query": query, "severity": 3, "threshold": 5,
			"window_minutes": 10, "group_by": "src_ip", "enabled": true}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	long := strings.Repeat("x", 101)
	var many []string
	for i := 0; i < 21; i++ {
		many = append(many, fmt.Sprintf("k%d", i))
	}
	bad := []struct {
		name string
		body map[string]any
	}{
		{"threshold 1", with("repeat_keyword", "denied", "threshold", 1)},
		{"threshold 0", with("repeat_severity", "", "threshold", 0)},
		{"no window", with("repeat_both", "denied", "window_minutes", 0)},
		{"window over 7 days", with("repeat_keyword", "denied", "window_minutes", 7*24*60+1)},
		{"no keywords", with("repeat_keyword", "")},
		{"only commas", with("repeat_both", " , ,")},
		{"keyword too long", with("repeat_keyword", "ok, "+long)},
		{"too many keywords", with("repeat_keyword", strings.Join(many, ","))},
		{"control character", with("repeat_keyword", "den\x01ied")},
		{"unknown kind", with("repeat_whatever", "denied")},
		{"bad search filter", with("repeat_severity", "severity=bogus")},
		{"stored marker", with("match", "\x1erepeat_keyword\x1ex")},
	}
	for _, c := range bad {
		if got := e.call(root, "POST", "/api/v1/rules", c.body, nil, nil); got != 400 {
			t.Errorf("%s: status %d, want 400", c.name, got)
		}
	}
	var r storage.Rule
	if got := e.call(root, "POST", "/api/v1/rules", with("repeat_keyword", "denied,  failed , DENIED,, bad password"), &r, nil); got != 201 ||
		r.Kind != "repeat_keyword" || r.GroupBy != "user" || r.Query != "denied, failed, bad password" || r.Threshold != 5 {
		t.Fatalf("keyword rule = %d %+v", got, r)
	}
	var s storage.Rule
	if got := e.call(root, "POST", "/api/v1/rules", with("repeat_severity", "", "threshold", 2), &s, nil); got != 201 || s.Kind != "repeat_severity" || s.GroupBy != "user" {
		t.Fatalf("severity rule = %d %+v", got, s)
	}
	var rules []storage.Rule
	e.call(root, "GET", "/api/v1/rules", nil, &rules, nil)
	seen := 0
	for _, ru := range rules {
		if ru.ID == r.ID && ru.Kind == "repeat_keyword" && ru.Query == "denied, failed, bad password" {
			seen++
		}
		if ru.ID == s.ID && ru.Kind == "repeat_severity" {
			seen++
		}
	}
	if seen != 2 {
		t.Errorf("listed rules = %+v", rules)
	}
	if got := e.call(root, "PUT", fmt.Sprintf("/api/v1/rules/%d", r.ID), with("repeat_both", "x", "name", r.Name), &r, nil); got != 200 || r.Kind != "repeat_both" || r.Query != "x" {
		t.Errorf("edit = %d %+v", got, r)
	}
}

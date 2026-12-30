package aialerts

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"siemlite/pkg/ai"
	"siemlite/pkg/search"
	"siemlite/pkg/secret"
	"siemlite/pkg/storage"
)

// looker is AI Alerts over a real database, with a cloud worker that scrambles user names and answers
// with reply. sent is the last prompt it was sent.
type looker struct {
	s     *Service
	repo  *storage.Repository
	reply string
	sent  string
}

func newLooker(t *testing.T) *looker {
	t.Helper()
	ctx := context.Background()
	l := &looker{reply: `{"rules":[]}`}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Messages []struct{ Role, Content string } `json:"messages"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		for _, m := range req.Messages {
			if m.Role != "system" {
				l.sent = m.Content
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]any{"content": l.reply}}},
			"usage": map[string]any{"prompt_tokens": 1, "completion_tokens": 1}})
	}))
	t.Cleanup(srv.Close)
	path := filepath.Join(t.TempDir(), "siemlite.db")
	db, err := storage.Open(ctx, storage.Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	l.repo = storage.NewRepository(db)
	svc := ai.NewService(l.repo, secret.NewBox(secret.KeyPath(path)), ai.Defaults{}, nil)
	svc.Runs, svc.Scrambles, svc.OpenRouterURL = l.repo, l.repo, srv.URL
	if err := svc.SaveKey(ctx, ai.ProviderCloud, "sk-or-test"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SaveWorker(ctx, ai.Worker{Name: "Cloud", Provider: ai.ProviderCloud, Model: "~anthropic/claude-haiku-latest", Scramble: true}); err != nil {
		t.Fatal(err)
	}
	if err := svc.SaveMasking(ctx, ai.Masking{IP: "full", Users: true}); err != nil {
		t.Fatal(err)
	}
	l.s = New(l.repo, search.NewEngine(l.repo), svc.ForTask(ai.TaskAlerts), nil, nil)
	return l
}

// add stores n events of a user, ago in the past.
func (l *looker) add(t *testing.T, n int, ago time.Duration, user, msg string) {
	t.Helper()
	var recs []storage.Record
	for i := range n {
		recs = append(recs, storage.Record{Timestamp: time.Now().Add(-ago).UnixMilli() - int64(i)*1000, CategoryUID: 3, ClassUID: 3002, SeverityID: 3,
			Source: "sshd", UserName: user, Message: msg})
	}
	if err := l.repo.InsertBatch(context.Background(), recs); err != nil {
		t.Fatal(err)
	}
}

func (l *looker) look(t *testing.T) outcome {
	t.Helper()
	out, err := l.s.propose(context.Background(), Settings{LookbackHours: 24})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Nobody a look can know of is named to the model: not a user outside the busiest ones who is named in
// another's message, nor one only an older event has, nor one an earlier proposal or a rule names, nor
// half of a name where an example was cut.
func TestLookNamesNobody(t *testing.T) {
	ctx := context.Background()
	l := newLooker(t)
	l.add(t, 30, 0, "bob", "bob switched to kwalker")
	for i := range 9 { // more than the summary lists
		l.add(t, 5, 0, fmt.Sprintf("staff%c", 'a'+i), "heartbeat ok")
	}
	l.add(t, 1, 0, "kwalker", "heartbeat ok")
	l.add(t, 30, 0, "jonathansmith", strings.Repeat("x", 189)+" by jonathansmith logged in")
	l.add(t, 1, 72*time.Hour, "jsmith", "heartbeat ok")
	l.add(t, 1, 72*time.Hour, "pgreen", "heartbeat ok")
	if _, err := l.repo.AddProposal(ctx, storage.Proposal{Name: "Repeated sudo failures by JSmith", Severity: 3, Query: "zzz", Threshold: 1, WindowMinutes: 5}, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := l.repo.SaveRule(ctx, storage.Rule{Name: "Watch pgreen", Kind: "match", Enabled: true, Severity: 3, Query: `"su to pgreen"`, Threshold: 1, WindowMinutes: 5}, 1); err != nil {
		t.Fatal(err)
	}
	l.look(t)
	if !strings.Contains(l.sent, "Repeated sudo failures by ") || !strings.Contains(l.sent, "Watch ") || !strings.Contains(l.sent, "switched to ") {
		t.Fatalf("sent %s", l.sent)
	}
	for _, name := range []string{"bob", "kwalker", "staff", "jonath", "jsmith", "pgreen"} {
		if strings.Contains(strings.ToLower(l.sent), name) {
			t.Errorf("%q was sent: %s", name, l.sent)
		}
	}
}

// A name in a proposal is still known once the events it came from are gone.
func TestNamesInProposalsAreRemembered(t *testing.T) {
	ctx := context.Background()
	l := newLooker(t)
	if err := l.s.rememberUsers(ctx, storage.Proposal{Name: "Logins by rgone", Query: `"by rgone"`}, []string{"rgone", "bob"}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.repo.AddProposal(ctx, storage.Proposal{Name: "Logins by rgone", Severity: 3, Query: "zzz", Threshold: 1, WindowMinutes: 5}, 1); err != nil {
		t.Fatal(err)
	}
	l.add(t, 30, 0, "bob", "bob signed in")
	l.look(t)
	if !strings.Contains(l.sent, "Logins by user") || strings.Contains(l.sent, "rgone") {
		t.Errorf("sent %s", l.sent)
	}
	if got, _ := l.s.remembered(ctx); len(got) != 1 || got[0] != "rgone" {
		t.Errorf("remembered %v", got)
	}
}

// The model sees < and > as entities, and quotes them back that way. Its search has to match the
// message as it was logged, also when the log itself says &lt;.
func TestProposedSearchQuotingEntitiesMatches(t *testing.T) {
	for _, tc := range []struct{ logged, kept string }{
		{"init of <main> failed badly", `"init of <main> failed"`},
		{"init of &lt;main&gt; failed badly", `"init of &lt;main&gt; failed"`},
	} {
		l := newLooker(t)
		l.add(t, 30, 0, "bob", tc.logged)
		l.reply = `{"rules":[{"name":"Init of &lt;main&gt;","severity":4,"query":"\"init of &lt;main&gt; failed\"","group_by":"","threshold":1,"window_minutes":5,"reasoning":"r"}]}`
		out := l.look(t)
		got, err := l.repo.ListProposals(context.Background(), "", 10)
		if err != nil || len(got) != 1 {
			t.Fatalf("%q: %d proposals (%s), err %v", tc.logged, len(got), out.Message, err)
		}
		if got[0].Query != tc.kept || got[0].Name != "Init of <main>" {
			t.Errorf("%q: kept %q, %q", tc.logged, got[0].Name, got[0].Query)
		}
	}
}

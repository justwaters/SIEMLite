package api_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"siemlite/api"
	"siemlite/pkg/ai"
	"siemlite/pkg/aialerts"
	"siemlite/pkg/auth"
)

// The Agents page end to end: a worker on OpenRouter takes every task, an alert is explained
// (and the explanation kept with it), runs are listed, a budget pauses, and only admins get in.
func TestAgentsPage(t *testing.T) {
	e := newEnv(t)
	var sentMu = make(chan string, 16)
	or := http.NewServeMux()
	or.HandleFunc("GET /models", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"data":[{"id":"~anthropic/claude-haiku-latest","name":"Haiku","supported_parameters":["structured_outputs"],"pricing":{"prompt":"0.000001","completion":"0.000005"}}]}`)
	})
	or.HandleFunc("POST /chat/completions", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		select {
		case sentMu <- string(b):
		default:
		}
		json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": `{"summary":"A burst of failed logins.","why":"It passed the threshold.","check_first":["Look up the address."]}`}}},
			"usage":   map[string]any{"prompt_tokens": 800, "completion_tokens": 200, "cost": 0.001}})
	})
	fake := httptest.NewServer(or)
	defer fake.Close()
	e.deps.AI.OpenRouterURL = fake.URL

	e.user("root", auth.RoleAdmin)
	e.user("sam", auth.RoleStandard)
	root, sam := e.client(), e.client()
	e.login(root, "root", password)
	e.login(sam, "sam", password)

	if got := e.call(sam, "GET", "/api/v1/agents", nil, nil, nil); got != 403 {
		t.Errorf("a standard user on the Agents page = %d", got)
	}
	type view struct {
		Workers []struct {
			ID       int64    `json:"id"`
			Name     string   `json:"name"`
			Scramble bool     `json:"scramble"`
			Tasks    []string `json:"tasks"`
		} `json:"workers"`
		Tasks []struct {
			ID     string `json:"id"`
			Worker int64  `json:"worker"`
			State  string `json:"state"`
		} `json:"tasks"`
	}
	var v view
	if got := e.call(root, "GET", "/api/v1/agents", nil, &v, nil); got != 200 || len(v.Workers) != 0 || len(v.Tasks) != 3 || v.Tasks[0].State != "no_worker" {
		t.Fatalf("empty = %d %+v", got, v)
	}
	var er map[string]string
	worker := map[string]any{"name": "Cloud", "provider": "openrouter", "model": "~anthropic/claude-haiku-latest", "scramble": true}
	if got := e.call(root, "POST", "/api/v1/agents/workers", worker, &er, nil); got != 400 || !strings.Contains(er["error"], "API key") {
		t.Errorf("a cloud worker without a key = %d %v", got, er)
	}
	if got := e.call(root, "PUT", "/api/v1/agents/keys/openrouter", map[string]string{"api_key": "sk-or-good"}, nil, nil); got != 204 {
		t.Fatalf("save key = %d", got)
	}
	if got := e.call(root, "POST", "/api/v1/agents/workers", worker, nil, nil); got != 200 {
		t.Fatalf("add worker = %d", got)
	}
	if got := e.call(root, "POST", "/api/v1/agents/workers", worker, &er, nil); got != 400 || !strings.Contains(er["error"], "already a worker") {
		t.Errorf("a second worker with the name = %d %v", got, er)
	}
	e.call(root, "GET", "/api/v1/agents", nil, &v, nil)
	if len(v.Workers) != 1 || len(v.Workers[0].Tasks) != 3 || v.Tasks[2].State != "ready" {
		t.Fatalf("after adding = %+v", v)
	}
	if got := e.call(root, "PUT", "/api/v1/agents/keys/openrouter", map[string]string{"api_key": ""}, &er, nil); got != 400 || !strings.Contains(er["error"], "Cloud") {
		t.Errorf("removing a key a worker uses = %d %v", got, er)
	}

	// The session tells the alert popup it can explain.
	var me struct {
		AI struct {
			Explain bool `json:"explain"`
		} `json:"ai"`
	}
	if e.call(sam, "GET", "/api/v1/me", nil, &me, nil); !me.AI.Explain {
		t.Error("me.ai.explain is off")
	}

	// Explain an alert as an analyst; the explanation is kept with it.
	var made struct {
		ID int64 `json:"id"`
	}
	if got := e.call(root, "POST", "/api/v1/alerts", map[string]any{"title": "Odd login", "severity": 4, "group_by": "src_ip", "group_value": "203.0.113.7"}, &made, nil); got != 201 {
		t.Fatalf("create alert = %d", got)
	}
	var ex struct {
		Summary    string   `json:"summary"`
		CheckFirst []string `json:"check_first"`
		Model      string   `json:"model"`
		By         string   `json:"by"`
	}
	path := fmt.Sprintf("/api/v1/alerts/%d", made.ID)
	if got := e.call(sam, "POST", path+"/explain", nil, &ex, nil); got != 200 || ex.Summary == "" || ex.By != "sam" || !strings.Contains(ex.Model, "OpenRouter") {
		t.Fatalf("explain = %d %+v", got, ex)
	}
	if body := <-sentMu; strings.Contains(body, "203.0.113.7") {
		t.Errorf("the alert's address went to the cloud: %s", body)
	}
	var one struct {
		Explanation *struct {
			Summary string `json:"summary"`
		} `json:"explanation"`
	}
	if e.call(sam, "GET", path, nil, &one, nil); one.Explanation == nil || one.Explanation.Summary != ex.Summary {
		t.Errorf("the explanation wasn't kept: %+v", one)
	}
	var runs struct {
		Runs []struct {
			Task        string  `json:"task"`
			InputTokens int64   `json:"input_tokens"`
			CostUSD     float64 `json:"cost_usd"`
			By          string  `json:"by"`
		} `json:"runs"`
	}
	if got := e.call(root, "GET", "/api/v1/agents/runs", nil, &runs, nil); got != 200 || len(runs.Runs) != 1 || runs.Runs[0].Task != "explain" || runs.Runs[0].InputTokens != 800 || runs.Runs[0].By != "sam" {
		t.Errorf("runs = %d %+v", got, runs)
	}

	// A dollar budget for the explainer that is used up pauses it.
	budget := map[string]any{"budgets": []map[string]any{{"scope": "task", "target": "explain", "unit": "usd", "amount": 0.001, "period": "month"}}}
	if got := e.call(root, "PUT", "/api/v1/agents/budgets", budget, nil, nil); got != 204 {
		t.Fatalf("save budget = %d", got)
	}
	if got := e.call(sam, "POST", path+"/explain", nil, &er, nil); got != 409 || !strings.Contains(er["error"], "Paused") {
		t.Errorf("explain over budget = %d %v", got, er)
	}
	bad := map[string]any{"budgets": []map[string]any{{"scope": "task", "target": "nope", "unit": "usd", "amount": 1, "period": "month"}}}
	if got := e.call(root, "PUT", "/api/v1/agents/budgets", bad, nil, nil); got != 400 {
		t.Errorf("a budget for no task = %d", got)
	}

	// Masking choices are checked and kept; a task can lose its worker.
	if got := e.call(root, "PUT", "/api/v1/agents/masking", map[string]any{"ip": "sometimes"}, nil, nil); got != 400 {
		t.Errorf("an odd masking choice = %d", got)
	}
	if got := e.call(root, "PUT", "/api/v1/agents/masking", map[string]any{"ip": "subnet", "address": true, "users": true, "domains": false}, nil, nil); got != 204 {
		t.Errorf("save masking = %d", got)
	}
	if got := e.call(root, "PUT", "/api/v1/agents/tasks/explain", map[string]any{"worker": 0, "enabled": true}, nil, nil); got != 204 {
		t.Errorf("take the explainer's worker away = %d", got)
	}
	if got := e.call(sam, "POST", path+"/explain", nil, &er, nil); got != 404 || !strings.Contains(er["error"], "Agents page") {
		t.Errorf("explain with no worker = %d %v", got, er)
	}
	if got := e.call(root, "DELETE", fmt.Sprintf("/api/v1/agents/workers/%d", v.Workers[0].ID), nil, nil, nil); got != 204 {
		t.Errorf("remove worker = %d", got)
	}
}

// Turning on Alert suggestions with a worker that can't do it, or a schedule that isn't
// offered, is refused and changes nothing.
func TestAlertSuggestionsRefusalChangesNothing(t *testing.T) {
	e := newEnvWith(t, func(d *api.Deps) {
		d.AIAlerts = aialerts.New(d.Repo, d.Search, d.AI.ForTask(ai.TaskAlerts), d.Audit, nil)
	})
	e.user("root", auth.RoleAdmin)
	root := e.client()
	e.login(root, "root", password)
	if got := e.call(root, "PUT", "/api/v1/agents/keys/openrouter", map[string]string{"api_key": "sk-or-good"}, nil, nil); got != 204 {
		t.Fatalf("save key = %d", got)
	}
	if got := e.call(root, "POST", "/api/v1/agents/workers", map[string]any{"name": "Cloud", "provider": "openrouter", "model": "~anthropic/claude-haiku-latest"}, nil, nil); got != 200 {
		t.Fatalf("add worker = %d", got)
	}
	type view struct {
		Tasks []struct {
			ID     string `json:"id"`
			Worker int64  `json:"worker"`
		} `json:"tasks"`
		Alerts struct {
			Enabled       bool `json:"enabled"`
			IntervalHours int  `json:"interval_hours"`
		} `json:"alerts"`
	}
	for _, body := range []map[string]any{
		{"worker": 99, "enabled": true, "interval_hours": 1, "lookback_hours": 24},
		{"worker": 0, "enabled": true, "interval_hours": 1, "lookback_hours": 24},
		{"worker": 1, "enabled": true, "interval_hours": 5, "lookback_hours": 24},
	} {
		if got := e.call(root, "PUT", "/api/v1/agents/tasks/alerts", body, nil, nil); got != 400 {
			t.Errorf("%v = %d", body, got)
		}
		var v view
		e.call(root, "GET", "/api/v1/agents", nil, &v, nil)
		if v.Alerts.Enabled || v.Alerts.IntervalHours != 6 || v.Tasks[1].Worker != 1 {
			t.Errorf("after refusing %v: %+v", body, v)
		}
	}
	if got := e.call(root, "PUT", "/api/v1/agents/tasks/alerts", map[string]any{"worker": 1, "enabled": true, "interval_hours": 24, "lookback_hours": 24}, nil, nil); got != 204 {
		t.Errorf("a good change = %d", got)
	}
}

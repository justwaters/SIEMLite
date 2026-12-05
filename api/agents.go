package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"siemlite/pkg/ai"
	"siemlite/pkg/aialerts"
	"siemlite/pkg/audit"
	"siemlite/pkg/auth"
	"siemlite/pkg/chatnotify"
	"siemlite/pkg/enrich"
	"siemlite/pkg/ocsf"
	"siemlite/pkg/search"
	"siemlite/pkg/storage"
)

// The Agents page (pkg/ai): workers, the tasks they do, scrambling, budgets and prices.

// agentsError answers with a mistake the person can fix, a budget pause, or a failure.
func (s *Server) agentsError(w http.ResponseWriter, what string, err error) {
	var bad ai.InputError
	switch {
	case errors.As(err, &bad):
		writeError(w, http.StatusBadRequest, err.Error())
	case ai.IsPaused(err):
		writeError(w, http.StatusConflict, err.Error())
	default:
		s.internal(w, what, err)
	}
}

// alertsTaskView is the Alert suggestions task's own settings and last look, from AI Alerts.
type agentsView struct {
	ai.AgentsView
	Alerts *aialerts.View `json:"alerts,omitempty"`
}

func (s *Server) handleGetAgents(w http.ResponseWriter, r *http.Request) {
	if !s.aiReady(w) {
		return
	}
	v, err := s.deps.AI.Overview(r.Context())
	if err != nil {
		s.internal(w, "read the Agents settings", err)
		return
	}
	out := agentsView{AgentsView: v}
	if s.deps.AIAlerts != nil {
		av, err := s.deps.AIAlerts.Get(r.Context())
		if err != nil {
			s.internal(w, "read the Alert suggestions settings", err)
			return
		}
		out.Alerts = &av
		for i := range out.Tasks {
			if out.Tasks[i].ID == ai.TaskAlerts {
				out.Tasks[i].Enabled = av.Enabled
				if !av.Enabled && out.Tasks[i].State == "ready" || !av.Enabled && out.Tasks[i].State == "waiting" {
					out.Tasks[i].State, out.Tasks[i].Reason = "off", ""
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleSaveWorker(w http.ResponseWriter, r *http.Request) {
	if !s.aiReady(w) {
		return
	}
	var req ai.Worker
	if !decodeJSON(w, r, &req, 4<<10) {
		return
	}
	req.ID = 0
	if r.Method == http.MethodPut {
		id, ok := pathID(w, r)
		if !ok {
			return
		}
		req.ID = id
	}
	saved, err := s.deps.AI.SaveWorker(r.Context(), req)
	if err != nil {
		s.agentsError(w, "save the worker", err)
		return
	}
	model, cloud := workerWhere(saved)
	verb := "added"
	if r.Method == http.MethodPut {
		verb = "changed"
	}
	s.audit(r, audit.Entry{Action: "agents.worker.save", Severity: 3, Message: fmt.Sprintf("%s %s the AI worker %s: %s, thinking %s, %s",
		auth.FromContext(r.Context()).Name, verb, saved.Name, model, saved.Thinking, scrambleWords(saved, cloud)),
		Fields: map[string]string{"worker": saved.Name, "model": model}})
	writeJSON(w, http.StatusOK, saved)
}

func workerWhere(wk ai.Worker) (string, bool) {
	if svc, ok := cloudServiceNamed(wk.Provider); ok {
		return svc + " " + wk.Model, true
	}
	return "Ollama " + wk.Model, false
}

func scrambleWords(wk ai.Worker, cloud bool) string {
	switch {
	case wk.Scramble:
		return "scrambled"
	case cloud:
		return "sent as it is (not scrambled)"
	}
	return "not scrambled"
}

func (s *Server) handleDeleteWorker(w http.ResponseWriter, r *http.Request) {
	if !s.aiReady(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	gone, err := s.deps.AI.DeleteWorker(r.Context(), id)
	if err != nil {
		s.agentsError(w, "remove the worker", err)
		return
	}
	s.audit(r, audit.Entry{Action: "agents.worker.delete", Severity: 3,
		Message: fmt.Sprintf("%s removed the AI worker %s", auth.FromContext(r.Context()).Name, gone.Name)})
	w.WriteHeader(http.StatusNoContent)
}

// handleTestWorker checks a worker's settings (the key typed, or the saved one) without saving.
func (s *Server) handleTestWorker(w http.ResponseWriter, r *http.Request) {
	if !s.aiReady(w) {
		return
	}
	var req struct {
		Provider  string  `json:"provider"`
		Model     string  `json:"model"`
		OllamaURL string  `json:"ollama_url"`
		APIKey    *string `json:"api_key"`
	}
	if !decodeJSON(w, r, &req, 4<<10) {
		return
	}
	in := ai.Settings{Provider: req.Provider, OllamaURL: req.OllamaURL, LocalModel: req.Model, CloudModel: req.Model}
	if in.OllamaURL == "" {
		if v, err := s.deps.AI.Get(r.Context()); err == nil {
			in.OllamaURL = v.OllamaURL
		}
	}
	res, err := s.deps.AI.Test(r.Context(), in, req.APIKey)
	if err != nil {
		var bad ai.InputError
		if errors.As(err, &bad) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSaveProviders(w http.ResponseWriter, r *http.Request) {
	if !s.aiReady(w) {
		return
	}
	var req ai.ProviderSettings
	if !decodeJSON(w, r, &req, 2<<10) {
		return
	}
	if err := s.deps.AI.SaveProviders(r.Context(), req); err != nil {
		s.agentsError(w, "save the service settings", err)
		return
	}
	s.audit(r, audit.Entry{Action: "agents.providers.save", Severity: 3, Message: fmt.Sprintf("%s set Ollama's address to %s, free OpenRouter models %s",
		auth.FromContext(r.Context()).Name, orNone(req.OllamaURL), map[bool]string{true: "allowed", false: "not allowed"}[req.AllowFree])})
	w.WriteHeader(http.StatusNoContent)
}

func orNone(v string) string {
	if v == "" {
		return "none"
	}
	return v
}

func (s *Server) handleSaveKey(w http.ResponseWriter, r *http.Request) {
	if !s.aiReady(w) {
		return
	}
	provider := r.PathValue("provider")
	var req struct {
		APIKey string `json:"api_key"`
	}
	if !decodeJSON(w, r, &req, 2<<10) {
		return
	}
	if err := s.deps.AI.SaveKey(r.Context(), provider, req.APIKey); err != nil {
		s.agentsError(w, "save the API key", err)
		return
	}
	svc, _ := cloudServiceNamed(provider)
	verb := "saved a new"
	if strings.TrimSpace(req.APIKey) == "" {
		verb = "removed the"
	}
	s.audit(r, audit.Entry{Action: "agents.key.save", Severity: 3, Message: fmt.Sprintf("%s %s %s API key", auth.FromContext(r.Context()).Name, verb, svc)})
	w.WriteHeader(http.StatusNoContent)
}

// handleSaveTask assigns a task's worker and turns it on or off; Alert suggestions also take
// how often they look and how far back.
func (s *Server) handleSaveTask(w http.ResponseWriter, r *http.Request) {
	if !s.aiReady(w) {
		return
	}
	task := r.PathValue("task")
	var req struct {
		Worker        int64 `json:"worker"`
		Enabled       bool  `json:"enabled"`
		IntervalHours int   `json:"interval_hours"`
		LookbackHours int   `json:"lookback_hours"`
	}
	if !decodeJSON(w, r, &req, 1<<10) {
		return
	}
	ctx := r.Context()
	// Everything is checked before anything is saved, so a refusal changes nothing.
	alerts := task == ai.TaskAlerts && s.deps.AIAlerts != nil
	sched := aialerts.Settings{IntervalHours: req.IntervalHours, LookbackHours: req.LookbackHours}
	if alerts && req.IntervalHours != 0 {
		if err := aialerts.CheckSettings(sched); err != nil {
			s.agentsError(w, "check the Alert suggestions schedule", err)
			return
		}
	}
	if alerts && req.Enabled {
		if err := s.deps.AI.CheckTaskWorker(ctx, req.Worker); err != nil {
			s.agentsError(w, "check the worker", err)
			return
		}
	}
	if alerts && req.IntervalHours != 0 {
		if err := s.deps.AIAlerts.Save(ctx, sched); err != nil {
			s.agentsError(w, "save the Alert suggestions schedule", err)
			return
		}
	}
	if err := s.deps.AI.SetTask(ctx, task, req.Worker, req.Enabled); err != nil {
		s.agentsError(w, "save the task", err)
		return
	}
	if task == ai.TaskAlerts && s.deps.AIAlerts != nil {
		if err := s.deps.AIAlerts.SetEnabled(ctx, req.Enabled); err != nil {
			s.agentsError(w, "turn Alert suggestions on or off", err)
			return
		}
	}
	who := "no worker"
	if v, err := s.deps.AI.Overview(ctx); err == nil {
		for _, wk := range v.Workers {
			if wk.ID == req.Worker {
				who = "the worker " + wk.Name
			}
		}
	}
	s.audit(r, audit.Entry{Action: "agents.task.save", Severity: 3, Message: fmt.Sprintf("%s set %s to %s, %s", auth.FromContext(ctx).Name,
		ai.TaskName(task), who, map[bool]string{true: "on", false: "off"}[req.Enabled])})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	runs, err := s.deps.Repo.ListAIRuns(r.Context(), r.URL.Query().Get("task"), limit)
	if err != nil {
		s.internal(w, "list AI runs", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (s *Server) handleSaveMasking(w http.ResponseWriter, r *http.Request) {
	if !s.aiReady(w) {
		return
	}
	var req ai.Masking
	if !decodeJSON(w, r, &req, 1<<10) {
		return
	}
	if err := s.deps.AI.SaveMasking(r.Context(), req); err != nil {
		s.agentsError(w, "save the scrambling settings", err)
		return
	}
	onOff := map[bool]string{true: "on", false: "off"}
	s.audit(r, audit.Entry{Action: "agents.masking.save", Severity: 3, Message: fmt.Sprintf("%s set scrambling: IP addresses %s, email and MAC addresses %s, user names %s, domains %s",
		auth.FromContext(r.Context()).Name, map[string]string{"none": "not scrambled", "subnet": "keeping subnets", "full": "fully"}[req.IP],
		onOff[req.Address], onOff[req.Users], onOff[req.Domains])})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleResetScramble(w http.ResponseWriter, r *http.Request) {
	if !s.aiReady(w) {
		return
	}
	if err := s.deps.AI.ResetScramble(r.Context()); err != nil {
		s.agentsError(w, "reset scrambling", err)
		return
	}
	s.audit(r, audit.Entry{Action: "agents.masking.reset", Severity: 3,
		Message: auth.FromContext(r.Context()).Name + " reset scrambling: every value gets a new stand-in from now on"})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSaveBudgets(w http.ResponseWriter, r *http.Request) {
	if !s.aiReady(w) {
		return
	}
	var req struct {
		Budgets []ai.Budget `json:"budgets"`
	}
	if !decodeJSON(w, r, &req, 32<<10) {
		return
	}
	if len(req.Budgets) > 100 {
		writeError(w, http.StatusBadRequest, "There can be up to 100 budgets.")
		return
	}
	if req.Budgets == nil {
		req.Budgets = []ai.Budget{}
	}
	if err := s.deps.AI.SaveBudgets(r.Context(), req.Budgets); err != nil {
		s.agentsError(w, "save the budgets", err)
		return
	}
	s.audit(r, audit.Entry{Action: "agents.budgets.save", Severity: 3,
		Message: fmt.Sprintf("%s saved the AI budgets (%d)", auth.FromContext(r.Context()).Name, len(req.Budgets))})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSavePrices(w http.ResponseWriter, r *http.Request) {
	if !s.aiReady(w) {
		return
	}
	var req struct {
		Prices []ai.Price `json:"prices"`
	}
	if !decodeJSON(w, r, &req, 32<<10) {
		return
	}
	if len(req.Prices) > 200 {
		writeError(w, http.StatusBadRequest, "There can be up to 200 prices.")
		return
	}
	if req.Prices == nil {
		req.Prices = []ai.Price{}
	}
	if err := s.deps.AI.SavePrices(r.Context(), req.Prices); err != nil {
		s.agentsError(w, "save the prices", err)
		return
	}
	s.audit(r, audit.Entry{Action: "agents.prices.save", Severity: 3,
		Message: fmt.Sprintf("%s saved the AI model prices (%d)", auth.FromContext(r.Context()).Name, len(req.Prices))})
	w.WriteHeader(http.StatusNoContent)
}

// --- Explaining an alert ---

// explainTimeout outlasts a slow local model; the write deadline follows it.
const explainTimeout = 4 * time.Minute

func (s *Server) handleExplainAlert(w http.ResponseWriter, r *http.Request) {
	if !s.canSeeAlerts(w, r) || !s.aiReady(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	a, _, err := s.deps.Repo.GetAlert(r.Context(), id)
	if errors.Is(err, storage.ErrAlertNotFound) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	} else if err != nil {
		s.internal(w, "get alert", err)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(explainTimeout))
	ctx, cancel := context.WithTimeout(r.Context(), explainTimeout)
	defer cancel()
	in, err := s.explainInput(ctx, a)
	if err != nil {
		s.internal(w, "gather the alert's events", err)
		return
	}
	who := auth.FromContext(r.Context()).Name
	ex, model, err := s.deps.AI.Explain(ctx, who, in)
	var bad ai.InputError
	switch {
	case errors.Is(err, ai.ErrOff):
		writeError(w, http.StatusNotFound, "The alert explainer is off. An admin can give it a worker and turn it on on the Agents page.")
		return
	case ai.IsPaused(err):
		writeError(w, http.StatusConflict, err.Error())
		return
	case errors.As(err, &bad):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case errors.Is(err, ai.ErrNotReady):
		writeError(w, http.StatusServiceUnavailable, "The explainer's model is still downloading or Ollama isn't reachable. Try again in a few minutes.")
		return
	case err != nil:
		s.deps.Logger.Warn("alert explanation failed", "alert", id, "err", err)
		writeError(w, http.StatusBadGateway, "The model couldn't explain this alert: "+err.Error())
		return
	}
	body, _ := jsonString(ex)
	saved := storage.AlertExplanation{Body: body, Model: model, By: who, At: time.Now().UnixMilli()}
	if err := s.deps.Repo.SetAlertExplanation(r.Context(), id, saved); err != nil {
		s.internal(w, "save the explanation", err)
		return
	}
	_, cloud := s.deps.AI.TaskUsing(r.Context(), ai.TaskExplain)
	where := ""
	if cloud {
		where = " (the alert and some of its events left this server)"
	}
	s.audit(r, audit.Entry{Action: "alert.explain", Message: fmt.Sprintf("%s asked %s to explain the alert %s%s", who, model, alertName(a), where),
		Fields: map[string]string{"alert_id": strconv.FormatInt(id, 10), "model": model}})
	writeJSON(w, http.StatusOK, explanationOut(&saved))
}

// explanationOut is a saved explanation as the popup reads it.
func explanationOut(e *storage.AlertExplanation) map[string]any {
	if e == nil {
		return nil
	}
	var ex ai.Explanation
	_ = jsonUnmarshalString(e.Body, &ex)
	return map[string]any{"summary": ex.Summary, "why": ex.Why, "check_first": ex.CheckFirst, "model": e.Model, "by": e.By, "at": e.At}
}

func alertName(a *storage.Alert) string {
	n := a.RuleName
	if a.GroupValue != "" {
		n += " (" + a.GroupValue + ")"
	}
	return n
}

// explainInput gathers what the explainer is shown: the alert, its rule, and its newest events
// (the same search as the alert's View events link).
func (s *Server) explainInput(ctx context.Context, a *storage.Alert) (ai.ExplainInput, error) {
	var in ai.ExplainInput
	t := func(ms int64) string { return time.UnixMilli(ms).UTC().Format("2006-01-02 15:04:05 UTC") }
	in.Alert = fmt.Sprintf("Title: %s\nSeverity: %s\nStatus: %s\nEvents counted: %d\nFirst seen: %s\nLast seen: %s",
		a.RuleName, chatnotify.SeverityName(a.Severity), a.Status, a.Count, t(a.FirstSeen), t(a.LastSeen))
	if a.GroupBy != "" {
		v := a.GroupValue
		if a.GroupLabel != "" {
			v = a.GroupLabel
		}
		in.Alert += fmt.Sprintf("\nGrouped by %s: %s", a.GroupBy, v)
	}
	if a.Note != "" {
		in.Alert += "\nWhy it was raised by hand: " + a.Note
	}
	q := search.Query{Start: time.UnixMilli(a.FirstSeen).Add(-time.Minute), End: time.UnixMilli(a.LastSeen).Add(time.Minute), Limit: 20}
	switch a.GroupBy {
	case "src_ip":
		q.SrcIP = a.GroupValue
	case "dst_ip":
		q.DstIP = a.GroupValue
	case "user":
		q.UserName = a.GroupValue
	case "host":
		q.Host = a.GroupValue
	case "source":
		q.SourceID, _ = strconv.ParseInt(a.GroupValue, 10, 64)
	}
	in.Rule = "Raised by hand, with no rule."
	if a.RuleID != nil {
		rule, err := s.deps.Repo.GetRule(ctx, *a.RuleID)
		if err == nil && rule != nil {
			in.Rule = fmt.Sprintf("Name: %s\nDescription: %s\nKind: %s\nSearch: %s\nThreshold: %d events in %d minutes",
				rule.Name, orNone(rule.Description), rule.Kind, orNone(rule.Query), rule.Threshold, rule.WindowMinutes)
			if rule.GroupBy != "" {
				in.Rule += "\nCounted separately for each " + rule.GroupBy
			}
			if rule.ThreatOnly {
				in.Rule += "\nOnly events that matched threat intel"
			}
			if rule.MinSeverity != nil {
				in.Rule += "\nOnly events of severity " + chatnotify.SeverityName(*rule.MinSeverity) + " or worse"
			}
			if strings.HasPrefix(rule.Kind, "repeat_") && rule.Kind != "repeat_severity" {
				var phrases []string
				for _, k := range strings.Split(rule.Query, ",") {
					if k = strings.Join(strings.Fields(strings.ReplaceAll(k, `"`, " ")), " "); k != "" {
						phrases = append(phrases, `"`+k+`"`)
					}
				}
				q.Text = strings.Join(phrases, " OR ")
			} else {
				q.Text = rule.Query
			}
			q.ThreatOnly = rule.ThreatOnly
			if rule.SourceID != nil {
				q.SourceID = *rule.SourceID
			}
		}
	}
	if s.deps.Search == nil {
		return in, nil
	}
	res, err := s.deps.Search.Search(ctx, q)
	if err != nil {
		var bad *search.InvalidQueryError
		if errors.As(err, &bad) {
			return in, nil // a rule whose search no longer runs: explain it without events
		}
		return in, err
	}
	users := map[string]bool{}
	for _, e := range res.Events {
		in.Events = append(in.Events, eventLine(e))
		if e.UserName != "" {
			users[e.UserName] = true
		}
	}
	for u := range users {
		in.Users = append(in.Users, u)
	}
	return in, nil
}

// eventLine is an event on one line, for a model.
func eventLine(e storage.Record) string {
	parts := []string{time.UnixMilli(e.Timestamp).UTC().Format("2006-01-02 15:04:05"), chatnotify.SeverityName(e.SeverityID)}
	add := func(k, v string) {
		if v != "" {
			parts = append(parts, k+"="+v)
		}
	}
	add("source", e.SourceName)
	add("program", e.Source)
	add("host", e.Host)
	add("src", e.SrcIP)
	add("dst", e.DstIP)
	add("user", e.UserName)
	if e.Threat {
		parts = append(parts, "threat-intel-match")
	}
	msg := e.Message
	if msg == "" {
		msg = e.RawData
	}
	return strings.Join(parts, " ") + " | " + msg
}

// --- What a model is told about an address it only sees as a stand-in ---

// ipFacts describes an address without naming it: inside or outside the network, country,
// network and threat lists.
func (s *Server) ipFacts(ctx context.Context, ip string) string {
	addr, err := netipParse(ip)
	if err != nil {
		return ""
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return "a private (internal) address"
	}
	facts := []string{"a public address"}
	if s.deps.Enricher != nil {
		ev := &ocsf.Event{SrcEndpoint: &ocsf.Endpoint{IP: addr.String()}}
		var d enrich.Data
		s.deps.Enricher.Enrich(ev, &d)
		if d.Src != nil {
			if d.Src.Location != nil && d.Src.Location.Country != "" {
				facts = append(facts, "country "+d.Src.Location.Country)
			}
			if as := d.Src.AutonomousSystem; as != nil && as.Number != 0 {
				facts = append(facts, fmt.Sprintf("network AS%d %s", as.Number, as.Name))
			}
		}
		for _, m := range d.ThreatIntel {
			f := "on the threat list " + m.Source
			if m.Category != "" {
				f += " (" + m.Category + ")"
			}
			facts = append(facts, f)
		}
	}
	return strings.Join(facts, ", ")
}

// budgetNotice tells the audit log, and chat when a budget runs out.
func (s *Server) budgetNotice(ctx context.Context, msg string, out bool) {
	sev := 3
	if out {
		sev = 4
	}
	if s.deps.Audit != nil {
		s.deps.Audit.Record(ctx, audit.Entry{Action: "agents.budget", Actor: "SIEMLite", Severity: sev, Message: msg})
	}
	if s.deps.Notify != nil {
		title := "AI budget nearly used"
		if out {
			title = "AI budget used up"
		}
		go s.deps.Notify(context.WithoutCancel(ctx), chatnotify.Alert{Title: title, Description: msg, Severity: sev, At: time.Now(), Manual: true})
	}
}

func jsonString(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

func jsonUnmarshalString(s string, v any) error { return json.Unmarshal([]byte(s), v) }

func netipParse(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	return a.Unmap(), err
}

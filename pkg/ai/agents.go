package ai

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"siemlite/pkg/storage"
)

// The Agents page splits "who thinks" from "what they are asked to do". A worker is a model
// with its settings (where it runs, which model, how hard it thinks, whether what it is sent
// is scrambled). A task is a job SIEMLite has for a model, done by the worker assigned to it.
// API keys and the Ollama address belong to the service, so workers on one service share them.

// The tasks.
const (
	TaskParser  = "parser"  // parser drafting, from the Parsers tab of the Ingest page
	TaskAlerts  = "alerts"  // alert suggestions, on a schedule
	TaskExplain = "explain" // explaining an alert, from its popup
)

// TaskInfo names a task for the page.
type TaskInfo struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	About string `json:"about"`
}

// TaskList is every task, in the page's order.
var TaskList = []TaskInfo{
	{TaskParser, "Parser drafting", "Suggests a parser from sample log lines, from the Suggest with AI button on the Parsers tab of the Ingest page."},
	{TaskAlerts, "Alert suggestions", "Now and then reads a summary of recent logs and proposes alert rules for you to accept."},
	{TaskExplain, "Alert explainer", "Adds Explain this alert to an alert's popup: what happened, why the rule fired and what to check first."},
}

func knownTask(id string) bool {
	for _, t := range TaskList {
		if t.ID == id {
			return true
		}
	}
	return false
}

// TaskName is a task's name for messages.
func TaskName(id string) string {
	for _, t := range TaskList {
		if t.ID == id {
			return t.Name
		}
	}
	return id
}

// Worker is a model with its settings.
type Worker struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Provider string `json:"provider"` // ProviderLocal or a cloud service's ID
	Model    string `json:"model"`
	Thinking string `json:"thinking"` // off, low, medium or high
	Scramble bool   `json:"scramble"` // replace addresses, names and so on before sending (see Masking)
}

// TaskSetting is which worker does a task, and whether the task is on. Alert suggestions keep
// their own switch and schedule (with AI Alerts), so Enabled isn't used for them.
type TaskSetting struct {
	Worker  int64 `json:"worker"`
	Enabled bool  `json:"enabled"`
}

// Masking is what scrambling replaces, for every worker that scrambles. The same real value
// always gets the same stand-in, across workers, tasks and time.
type Masking struct {
	IP      string `json:"ip"`      // none, subnet (each /24 keeps one stand-in /24), or full
	Address bool   `json:"address"` // email and MAC addresses
	Users   bool   `json:"users"`
	Domains bool   `json:"domains"` // host and domain names
}

// DefaultMasking is what scrambling covered before the Agents page: addresses and host names.
var DefaultMasking = Masking{IP: "full", Address: true, Users: false, Domains: true}

// Budget limits what a worker (all its tasks) or a task may use in a period.
type Budget struct {
	ID     int64   `json:"id"`
	Scope  string  `json:"scope"`  // worker or task
	Target string  `json:"target"` // the worker's ID, or the task's
	Unit   string  `json:"unit"`   // usd or tokens
	Amount float64 `json:"amount"`
	Period string  `json:"period"`  // day, week or month
	PerRun float64 `json:"per_run"` // the most one run may use, in Unit; 0 for no cap
}

// Price is what a model costs, in US dollars per million tokens, for services that don't say.
type Price struct {
	Model  string  `json:"model"`
	Input  float64 `json:"input"`
	Output float64 `json:"output"`
}

const agentsKey = "ai_agents"

type agentsCfg struct {
	Workers    []Worker               `json:"workers"`
	NextWorker int64                  `json:"next_worker"`
	Tasks      map[string]TaskSetting `json:"tasks"`
	Masking    Masking                `json:"masking"`
	Budgets    []Budget               `json:"budgets"`
	NextBudget int64                  `json:"next_budget"`
	Prices     []Price                `json:"prices"`
	// Warned is, for each budget, the start of the period it last warned about (at 80%).
	Warned map[string]int64 `json:"warned,omitempty"`
	// Salt keys the scramble map's hashes (sealed).
	Salt string `json:"salt,omitempty"`
}

func (c agentsCfg) clone() agentsCfg {
	b, _ := json.Marshal(c)
	var out agentsCfg
	_ = json.Unmarshal(b, &out)
	out.fill()
	return out
}

func (c *agentsCfg) fill() {
	if c.Tasks == nil {
		c.Tasks = map[string]TaskSetting{}
	}
	if c.Warned == nil {
		c.Warned = map[string]int64{}
	}
	if c.Masking.IP == "" {
		c.Masking = DefaultMasking
	}
	if c.Workers == nil {
		c.Workers = []Worker{}
	}
	if c.Budgets == nil {
		c.Budgets = []Budget{}
	}
	if c.Prices == nil {
		c.Prices = []Price{}
	}
}

func (c agentsCfg) worker(id int64) (Worker, bool) {
	for _, w := range c.Workers {
		if w.ID == id {
			return w, true
		}
	}
	return Worker{}, false
}

// taskWorker is the worker assigned to a task.
func (c agentsCfg) taskWorker(task string) (Worker, bool) {
	t, ok := c.Tasks[task]
	if !ok || t.Worker == 0 {
		return Worker{}, false
	}
	return c.worker(t.Worker)
}

// agentsFrom makes the first Agents settings from the AI Parsers settings: a "Default"
// worker with that model, doing every task.
func agentsFrom(st stored) agentsCfg {
	c := agentsCfg{Masking: DefaultMasking}
	c.fill()
	if configured(st) {
		// Scrambling was only ever for the cloud.
		w := Worker{ID: 1, Name: "Default", Provider: st.Provider, Model: legacyModel(st), Thinking: "off", Scramble: IsCloud(st.Provider) && !st.SendAddresses}
		c.Workers, c.NextWorker = []Worker{w}, 1
	}
	c.Tasks[TaskParser] = TaskSetting{Worker: c.NextWorker, Enabled: !st.Disabled}
	c.Tasks[TaskAlerts] = TaskSetting{Worker: c.NextWorker, Enabled: true}
	// The explainer is new. On an upgrade it starts off, so alerts don't go to a model until an
	// admin turns it on; on a new install it comes on with the first worker an admin adds.
	c.Tasks[TaskExplain] = TaskSetting{Worker: c.NextWorker, Enabled: len(c.Workers) == 0}
	return c
}

func legacyModel(st stored) string {
	if IsCloud(st.Provider) {
		return st.Models[st.Provider]
	}
	return st.LocalModel
}

// agents returns the Agents settings, made from the AI Parsers settings the first time.
func (s *Service) agents(ctx context.Context) (agentsCfg, error) {
	s.mu.Lock()
	if s.agentsLoaded {
		c := s.ag.clone()
		s.mu.Unlock()
		return c, nil
	}
	s.mu.Unlock()
	raw, err := s.store.Setting(ctx, agentsKey, "")
	if err != nil {
		return agentsCfg{}, err
	}
	var c agentsCfg
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return agentsCfg{}, fmt.Errorf("saved Agents settings are damaged: %w", err)
		}
		c.fill()
	} else {
		st, err := s.current(ctx)
		if err != nil {
			return agentsCfg{}, err
		}
		c = agentsFrom(st)
		// Kept once there are saved AI settings to make it from; until then -ai-url and
		// -ai-model are the settings, as before.
		saved, err := s.store.Setting(ctx, settingKey, "")
		if err != nil {
			return agentsCfg{}, err
		}
		if len(c.Workers) > 0 && saved != "" {
			if err := s.saveAgents(ctx, c); err != nil {
				return agentsCfg{}, err
			}
		}
	}
	s.mu.Lock()
	s.ag, s.agentsLoaded = c.clone(), true
	s.mu.Unlock()
	return c, nil
}

func (s *Service) saveAgents(ctx context.Context, c agentsCfg) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := s.store.SetSetting(ctx, agentsKey, string(b)); err != nil {
		return err
	}
	s.mu.Lock()
	s.ag, s.agentsLoaded = c.clone(), true
	s.mu.Unlock()
	s.nudge()
	return nil
}

// updateAgents changes the Agents settings: read, change, write, one at a time.
func (s *Service) updateAgents(ctx context.Context, fn func(*agentsCfg) error) (agentsCfg, error) {
	s.agMu.Lock()
	defer s.agMu.Unlock()
	c, err := s.agents(ctx)
	if err != nil {
		return agentsCfg{}, err
	}
	if err := fn(&c); err != nil {
		return agentsCfg{}, err
	}
	return c, s.saveAgents(ctx, c)
}

// reloadAgents forgets the cached settings (a restore), so they are read again.
func (s *Service) reloadAgents() {
	s.mu.Lock()
	s.agentsLoaded, s.salt = false, nil
	s.mu.Unlock()
}

// --- Workers ---

// workerConfigured reports whether a worker has what it needs to run.
func workerConfigured(st stored, w Worker) bool {
	switch {
	case w.Provider == ProviderLocal:
		return st.OllamaURL != "" && w.Model != ""
	case IsCloud(w.Provider):
		return st.Keys[w.Provider] != "" && w.Model != ""
	}
	return false
}

// describe is how a worker's model is named in messages: "Ollama qwen2.5-coder:3b".
func describe(w Worker) (string, bool) {
	if svc, ok := cloudService(w.Provider); ok {
		return svc.Name + " " + w.Model, true
	}
	return "Ollama " + w.Model, false
}

// checkWorker tidies a worker from the page and says what is wrong with it.
func (s *Service) checkWorker(st stored, c agentsCfg, w *Worker) error {
	w.Name = strings.Join(strings.Fields(w.Name), " ")
	w.Model = strings.TrimSpace(w.Model)
	if w.Name == "" || utf8.RuneCountInString(w.Name) > 60 {
		return InputError("Give the worker a name of up to 60 characters.")
	}
	for _, o := range c.Workers {
		if o.ID != w.ID && strings.EqualFold(o.Name, w.Name) {
			return InputError("There's already a worker called " + o.Name + ".")
		}
	}
	if w.Thinking == "" {
		w.Thinking = "off"
	}
	if !validThinking(w.Thinking) {
		return InputError("Choose how hard the worker thinks: off, low, medium or high.")
	}
	switch {
	case w.Provider == ProviderLocal:
		if !localModelRe.MatchString(w.Model) {
			return InputError("Choose a model, or enter an Ollama model name such as qwen2.5-coder:3b.")
		}
		if st.OllamaURL == "" {
			return InputError("Enter Ollama's address first.")
		}
	case IsCloud(w.Provider):
		svc, _ := cloudService(w.Provider)
		if !cloudModelRe.MatchString(w.Model) {
			return InputError("Choose a " + svc.Name + " model, or enter its model ID.")
		}
		if st.Keys[w.Provider] == "" {
			return InputError("Enter your " + svc.Name + " API key (from " + strings.TrimPrefix(svc.KeyURL, "https://") + ").")
		}
	default:
		return InputError("Choose where the worker's model runs: on this server, or with a cloud service.")
	}
	return nil
}

// SaveWorker adds a worker (ID 0) or changes one, and returns it.
func (s *Service) SaveWorker(ctx context.Context, w Worker) (Worker, error) {
	st, err := s.current(ctx)
	if err != nil {
		return Worker{}, err
	}
	if w.Provider == ProviderLocal && st.OllamaURL == "" {
		// The first local worker: Ollama is where it usually is (the address the page shows).
		u := s.def.OllamaURL
		if u == "" {
			u = defaultOllamaURL()
		}
		if err := s.SaveProviders(ctx, ProviderSettings{OllamaURL: u, AllowFree: st.AllowFree}); err != nil {
			return Worker{}, err
		}
		if st, err = s.current(ctx); err != nil {
			return Worker{}, err
		}
	}
	_, err = s.updateAgents(ctx, func(c *agentsCfg) error {
		if w.ID != 0 {
			if _, ok := c.worker(w.ID); !ok {
				return ErrNoWorker
			}
		}
		if err := s.checkWorker(st, *c, &w); err != nil {
			return err
		}
		if w.ID == 0 {
			if len(c.Workers) >= 50 {
				return InputError("There can be up to 50 workers.")
			}
			first := len(c.Workers) == 0
			c.NextWorker++
			w.ID = c.NextWorker
			c.Workers = append(c.Workers, w)
			// A first worker takes every task that has none, so setting one up is enough to start.
			// Later ones take nothing: a task left without a worker stays that way.
			for _, t := range TaskList {
				if !first {
					break
				}
				if ts := c.Tasks[t.ID]; ts.Worker == 0 {
					if _, had := c.Tasks[t.ID]; !had {
						ts.Enabled = true
					}
					ts.Worker = w.ID
					c.Tasks[t.ID] = ts
				}
			}
			return nil
		}
		for i := range c.Workers {
			if c.Workers[i].ID == w.ID {
				c.Workers[i] = w
			}
		}
		return nil
	})
	return w, err
}

// ErrNoWorker is a worker that doesn't exist.
var ErrNoWorker = InputError("There's no such worker; it may have been removed.")

// DeleteWorker removes a worker. Its tasks are left without one, and its budgets go.
func (s *Service) DeleteWorker(ctx context.Context, id int64) (Worker, error) {
	var gone Worker
	_, err := s.updateAgents(ctx, func(c *agentsCfg) error {
		w, ok := c.worker(id)
		if !ok {
			return ErrNoWorker
		}
		gone = w
		keep := c.Workers[:0]
		for _, x := range c.Workers {
			if x.ID != id {
				keep = append(keep, x)
			}
		}
		c.Workers = keep
		for k, t := range c.Tasks {
			if t.Worker == id {
				t.Worker = 0
				c.Tasks[k] = t
			}
		}
		b := c.Budgets[:0]
		for _, x := range c.Budgets {
			if !(x.Scope == "worker" && x.Target == strconv.FormatInt(id, 10)) {
				b = append(b, x)
			}
		}
		c.Budgets = b
		return nil
	})
	return gone, err
}

// CheckTaskWorker says why a worker can't do a task, if it can't: it doesn't exist, or isn't set up.
func (s *Service) CheckTaskWorker(ctx context.Context, worker int64) error {
	if worker == 0 {
		return InputError("Choose a worker for the task first.")
	}
	c, err := s.agents(ctx)
	if err != nil {
		return err
	}
	st, err := s.current(ctx)
	if err != nil {
		return err
	}
	w, ok := c.worker(worker)
	if !ok {
		return ErrNoWorker
	}
	if !workerConfigured(st, w) {
		return InputError("The worker " + w.Name + " isn't set up (its service has no key or address); fix it on the Workers tab first.")
	}
	return nil
}

// SetTask assigns a worker (0 for none) to a task, and turns it on or off.
func (s *Service) SetTask(ctx context.Context, task string, worker int64, enabled bool) error {
	if !knownTask(task) {
		return InputError("There's no task called " + task + ".")
	}
	_, err := s.updateAgents(ctx, func(c *agentsCfg) error {
		if worker != 0 {
			if _, ok := c.worker(worker); !ok {
				return ErrNoWorker
			}
		}
		c.Tasks[task] = TaskSetting{Worker: worker, Enabled: enabled}
		return nil
	})
	return err
}

// --- Providers (shared by workers on the same service) ---

// ProviderSettings are a service's settings: Ollama's address, and for OpenRouter whether
// free models may be used. Keys are saved one at a time with SaveKey.
type ProviderSettings struct {
	OllamaURL string `json:"ollama_url"`
	AllowFree bool   `json:"allow_free_models"`
}

// SaveProviders stores Ollama's address and the free-model choice.
func (s *Service) SaveProviders(ctx context.Context, in ProviderSettings) error {
	in.OllamaURL = strings.TrimRight(strings.TrimSpace(in.OllamaURL), "/")
	if in.OllamaURL != "" {
		if err := CheckOllamaURL(in.OllamaURL); err != nil {
			return InputError(capitalize(err.Error()) + ".")
		}
	}
	return s.updateStored(ctx, func(st *stored) error {
		st.OllamaURL, st.AllowFree = in.OllamaURL, in.AllowFree
		return nil
	})
}

// SaveKey stores (or, empty, removes) a cloud service's API key. A key that a worker still
// needs can't be removed.
func (s *Service) SaveKey(ctx context.Context, provider, key string) error {
	svc, ok := cloudService(provider)
	if !ok {
		return InputError("Choose which cloud service the API key is for.")
	}
	k := strings.TrimSpace(key)
	if k == "" {
		c, err := s.agents(ctx)
		if err != nil {
			return err
		}
		for _, w := range c.Workers {
			if w.Provider == provider {
				return InputError("The worker " + w.Name + " uses " + svc.Name + "; change or remove it before removing the key.")
			}
		}
	}
	if k != "" && (len(k) > 512 || strings.ContainsAny(k, " \t\r\n")) {
		return InputError("That doesn't look like a " + svc.Name + " API key.")
	}
	sealed := ""
	if k != "" {
		var err error
		if sealed, err = s.box.Seal(k); err != nil {
			return err
		}
	}
	return s.updateStored(ctx, func(st *stored) error {
		if sealed == "" {
			delete(st.Keys, provider)
		} else {
			st.Keys[provider] = sealed
		}
		return nil
	})
}

func (s *Service) updateStored(ctx context.Context, fn func(*stored) error) error {
	s.agMu.Lock()
	defer s.agMu.Unlock()
	st, err := s.load(ctx)
	if err != nil {
		return err
	}
	next := st.copyMaps()
	if err := fn(&next); err != nil {
		return err
	}
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := s.store.SetSetting(ctx, settingKey, string(b)); err != nil {
		return err
	}
	next.normalize()
	s.mu.Lock()
	s.cur, s.loaded = next, true
	s.mu.Unlock()
	s.nudge()
	return nil
}

// --- Masking ---

// SaveMasking stores what scrambling replaces.
func (s *Service) SaveMasking(ctx context.Context, m Masking) error {
	switch m.IP {
	case "none", "subnet", "full":
	default:
		return InputError("Choose how IP addresses are scrambled: not at all, keeping subnets, or fully.")
	}
	_, err := s.updateAgents(ctx, func(c *agentsCfg) error { c.Masking = m; return nil })
	return err
}

// ResetScramble forgets every stand-in, so values get new ones from now on.
func (s *Service) ResetScramble(ctx context.Context) error {
	if s.Scrambles == nil {
		return nil
	}
	_, err := s.updateAgents(ctx, func(c *agentsCfg) error { c.Salt = ""; return nil })
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.salt = nil
	s.mu.Unlock()
	return s.Scrambles.ScrambleReset(ctx)
}

// scrambleSalt is the key for the scramble map's hashes, made the first time.
func (s *Service) scrambleSalt(ctx context.Context) ([]byte, error) {
	s.mu.Lock()
	if s.salt != nil {
		k := s.salt
		s.mu.Unlock()
		return k, nil
	}
	s.mu.Unlock()
	var key []byte
	_, err := s.updateAgents(ctx, func(c *agentsCfg) error {
		if c.Salt != "" {
			plain, err := s.box.Open(c.Salt)
			if err == nil {
				key, err = hex.DecodeString(plain)
			}
			if err == nil && len(key) == 32 {
				return nil
			}
			// Unreadable (the key file changed): start a new map.
		}
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return err
		}
		sealed, err := s.box.Seal(hex.EncodeToString(key))
		if err != nil {
			return err
		}
		c.Salt = sealed
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.salt = key
	s.mu.Unlock()
	return key, nil
}

// --- Budgets and prices ---

// SaveBudgets replaces the budgets. Each gets an ID if it has none.
func (s *Service) SaveBudgets(ctx context.Context, list []Budget) error {
	_, err := s.updateAgents(ctx, func(c *agentsCfg) error {
		seen := map[string]bool{}
		for i := range list {
			b := &list[i]
			switch b.Scope {
			case "worker":
				id, err := strconv.ParseInt(strings.TrimSpace(b.Target), 10, 64)
				if _, ok := c.worker(id); err != nil || !ok {
					return ErrNoWorker
				}
				b.Target = strconv.FormatInt(id, 10) // as budgetCheck compares it
			case "task":
				if !knownTask(b.Target) {
					return InputError("There's no task called " + b.Target + ".")
				}
			default:
				return InputError("A budget is for a worker or a task.")
			}
			if seen[b.Scope+":"+b.Target] {
				return InputError("A worker or task can have one budget.")
			}
			seen[b.Scope+":"+b.Target] = true
			if b.Unit != "usd" && b.Unit != "tokens" {
				return InputError("A budget is in dollars or tokens.")
			}
			if b.Period != "day" && b.Period != "week" && b.Period != "month" {
				return InputError("A budget is for a day, a week or a month.")
			}
			if !(b.Amount > 0) || b.Amount > 1e12 {
				return InputError("Give each budget an amount above zero.")
			}
			if b.PerRun < 0 || b.PerRun > b.Amount {
				return InputError("A per-run cap is between zero (none) and the budget.")
			}
			if b.Unit == "tokens" {
				b.Amount, b.PerRun = float64(int64(b.Amount)), float64(int64(b.PerRun))
			}
			if b.ID == 0 {
				c.NextBudget++
				b.ID = c.NextBudget
			}
		}
		c.Budgets = list
		// Warnings already sent stay sent; only those of budgets that are gone are forgotten.
		// The keys are "<budget id>:<level>".
		for k := range c.Warned {
			id, _, _ := strings.Cut(k, ":")
			found := false
			for _, b := range list {
				found = found || strconv.FormatInt(b.ID, 10) == id
			}
			if !found {
				delete(c.Warned, k)
			}
		}
		return nil
	})
	return err
}

// SavePrices replaces the price list.
func (s *Service) SavePrices(ctx context.Context, list []Price) error {
	seen := map[string]bool{}
	for i := range list {
		p := &list[i]
		p.Model = strings.TrimSpace(p.Model)
		if !cloudModelRe.MatchString(p.Model) {
			return InputError("Give each price a model ID, as the service names it.")
		}
		if seen[strings.ToLower(p.Model)] {
			return InputError("The model " + p.Model + " has two prices.")
		}
		seen[strings.ToLower(p.Model)] = true
		if p.Input < 0 || p.Output < 0 || p.Input > 10000 || p.Output > 10000 {
			return InputError("Prices are dollars per million tokens, from 0 to 10,000.")
		}
	}
	sort.Slice(list, func(i, j int) bool { return strings.ToLower(list[i].Model) < strings.ToLower(list[j].Model) })
	_, err := s.updateAgents(ctx, func(c *agentsCfg) error { c.Prices = list; return nil })
	return err
}

// priceFor prices a worker's calls: free on this server, from the list otherwise.
func priceFor(c agentsCfg, w Worker) func(in, out int64) (float64, bool) {
	if w.Provider == ProviderLocal {
		return func(int64, int64) (float64, bool) { return 0, true }
	}
	for _, p := range c.Prices {
		if strings.EqualFold(p.Model, w.Model) {
			p := p
			return func(in, out int64) (float64, bool) {
				return (float64(in)*p.Input + float64(out)*p.Output) / 1e6, true
			}
		}
	}
	return nil
}

// periodStart is when a budget's current period began: today, this week (from Monday) or
// this month, in the server's time zone.
func periodStart(period string, now time.Time) time.Time {
	y, m, d := now.Date()
	day := time.Date(y, m, d, 0, 0, 0, 0, now.Location())
	switch period {
	case "week":
		back := (int(day.Weekday()) + 6) % 7
		return day.AddDate(0, 0, -back)
	case "month":
		return time.Date(y, m, 1, 0, 0, 0, 0, now.Location())
	}
	return day
}

// periodEnd is when it resets.
func periodEnd(period string, start time.Time) time.Time {
	switch period {
	case "week":
		return start.AddDate(0, 0, 7)
	case "month":
		return start.AddDate(0, 1, 0)
	}
	return start.AddDate(0, 0, 1)
}

func budgetUsed(b Budget, u storage.AIUsage) float64 {
	if b.Unit == "tokens" {
		return float64(u.Tokens())
	}
	return u.CostUSD
}

func budgetAmount(b Budget, v float64) string {
	if b.Unit == "tokens" {
		return fmt.Sprintf("%s tokens", groupDigits(int64(v)))
	}
	return money(v)
}

func groupDigits(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func periodWord(p string) string {
	switch p {
	case "week":
		return "weekly"
	case "month":
		return "monthly"
	}
	return "daily"
}

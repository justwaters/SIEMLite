package ai

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"siemlite/pkg/storage"
)

// WorkerView is a worker as the Agents page shows it.
type WorkerView struct {
	Worker
	Configured bool            `json:"configured"`
	Ready      bool            `json:"ready"`
	Cloud      bool            `json:"cloud"`
	Status     string          `json:"status"` // a sentence: ready, downloading, waiting for Ollama, no key
	Tasks      []string        `json:"tasks"`  // the tasks it does
	Usage      storage.AIUsage `json:"usage"`  // this month
}

// TaskView is a task as the Agents page shows it.
type TaskView struct {
	TaskInfo
	Worker  int64           `json:"worker"`
	Enabled bool            `json:"enabled"`
	State   string          `json:"state"` // ready, off, no_worker, not_set_up, waiting, paused
	Reason  string          `json:"reason,omitempty"`
	Usage   storage.AIUsage `json:"usage"` // this month
}

// BudgetView is a budget with what has been used of it this period.
type BudgetView struct {
	Budget
	Label    string  `json:"label"` // what it is for, in words
	Used     float64 `json:"used"`
	Start    int64   `json:"start"`
	Resets   int64   `json:"resets"`
	State    string  `json:"state"`              // ok, warn (80% or more), out
	Unpriced int     `json:"unpriced"`           // runs in the period whose cost isn't known (dollar budgets undercount them)
	Forecast int64   `json:"forecast,omitempty"` // when it runs out at this period's rate, if before it resets
	// Uncounted says why a dollar budget can't count its runs (a model with no price), if it can't.
	Uncounted string `json:"uncounted,omitempty"`
}

// AgentsView is everything the Agents page shows.
type AgentsView struct {
	Workers   []WorkerView     `json:"workers"`
	Tasks     []TaskView       `json:"tasks"`
	Masking   Masking          `json:"masking"`
	Budgets   []BudgetView     `json:"budgets"`
	Prices    []Price          `json:"prices"`
	Thinking  []string         `json:"thinking_levels"`
	Scrambled map[string]int64 `json:"scrambled"` // values with stand-ins, by kind
	Stable    bool             `json:"stable"`    // scrambling keeps its stand-ins (a map is kept)
	MonthFrom int64            `json:"month_from"`
	Providers View             `json:"providers"`
}

// Overview gathers the Agents page.
func (s *Service) Overview(ctx context.Context) (AgentsView, error) {
	prov, err := s.Get(ctx)
	if err != nil {
		return AgentsView{}, err
	}
	c, err := s.agents(ctx)
	if err != nil {
		return AgentsView{}, err
	}
	st, err := s.current(ctx)
	if err != nil {
		return AgentsView{}, err
	}
	now := time.Now()
	month := periodStart("month", now)
	byWorker, byTask := map[int64]storage.AIUsage{}, map[string]storage.AIUsage{}
	if s.Runs != nil {
		if byWorker, byTask, err = s.Runs.AIUsageSince(ctx, month.UnixMilli()); err != nil {
			return AgentsView{}, err
		}
	}
	v := AgentsView{Masking: c.Masking, Prices: c.Prices, Thinking: ThinkingLevels, MonthFrom: month.UnixMilli(),
		Providers: prov, Stable: s.Scrambles != nil, Workers: []WorkerView{}, Tasks: []TaskView{}, Budgets: []BudgetView{}}
	if v.Scrambled, err = s.ScrambleCounts(ctx); err != nil {
		return AgentsView{}, err
	}
	s.mu.Lock()
	pull := s.pull
	for _, w := range c.Workers {
		wv := WorkerView{Worker: w, Configured: workerConfigured(st, w), Usage: byWorker[w.ID], Tasks: []string{}}
		_, wv.Cloud = cloudService(w.Provider)
		wv.Ready = wv.Configured && s.readyLocked(st, w)
		switch {
		case !wv.Configured && wv.Cloud:
			svc, _ := cloudService(w.Provider)
			wv.Status = "No " + svc.Name + " API key is saved."
		case !wv.Configured:
			wv.Status = "Ollama's address isn't set."
		case wv.Ready:
			wv.Status = "Ready."
		case pull != nil && pull.Model == w.Model && pull.Running && pull.Total > 0:
			wv.Status = fmt.Sprintf("Downloading the model, %d%%.", pull.Completed*100/pull.Total)
		case pull != nil && pull.Model == w.Model && pull.Running:
			wv.Status = "Downloading the model."
		case pull != nil && pull.Model == w.Model && pull.Error != "":
			wv.Status = "The download failed: " + pull.Error
		default:
			wv.Status = "Waiting for Ollama to have the model."
		}
		if ThinkingRefused(w) {
			wv.Status += " The model refused its thinking level, so it is asked without one."
		}
		for _, t := range TaskList {
			if c.Tasks[t.ID].Worker == w.ID {
				wv.Tasks = append(wv.Tasks, t.ID)
			}
		}
		v.Workers = append(v.Workers, wv)
	}
	s.mu.Unlock()
	for _, t := range TaskList {
		ts := c.Tasks[t.ID]
		tv := TaskView{TaskInfo: t, Worker: ts.Worker, Enabled: ts.Enabled, Usage: byTask[t.ID]}
		w, ok := c.worker(ts.Worker)
		switch {
		case !ok:
			tv.State, tv.Reason = "no_worker", "No worker is assigned."
		case !workerConfigured(st, w):
			tv.State, tv.Reason = "not_set_up", "Its worker, "+w.Name+", isn't set up."
		case !ts.Enabled && t.ID != TaskAlerts:
			tv.State = "off"
		default:
			if _, _, err := s.budgetCheck(ctx, c, t.ID, w, false); IsPaused(err) {
				tv.State, tv.Reason = "paused", err.Error()
			} else if err != nil {
				return AgentsView{}, err
			} else if s.WorkerReady(ctx, w) {
				tv.State = "ready"
			} else {
				tv.State, tv.Reason = "waiting", "Waiting for its worker's model to be ready."
			}
		}
		v.Tasks = append(v.Tasks, tv)
	}
	cache := map[int64][2]any{}
	for _, b := range c.Budgets {
		start := periodStart(b.Period, now)
		bv := BudgetView{Budget: b, Start: start.UnixMilli(), Resets: periodEnd(b.Period, start).UnixMilli(), State: "ok"}
		if s.Runs != nil {
			u, ok := cache[bv.Start]
			if !ok {
				bw, bt, err := s.Runs.AIUsageSince(ctx, bv.Start)
				if err != nil {
					return AgentsView{}, err
				}
				u = [2]any{bw, bt}
				cache[bv.Start] = u
			}
			var spent storage.AIUsage
			if b.Scope == "worker" {
				id, _ := strconv.ParseInt(b.Target, 10, 64)
				spent = u[0].(map[int64]storage.AIUsage)[id]
			} else {
				spent = u[1].(map[string]storage.AIUsage)[b.Target]
			}
			bv.Used, bv.Unpriced = budgetUsed(b, spent), spent.Unpriced
		}
		var w Worker
		var hasWorker bool
		if b.Scope == "worker" {
			id, _ := strconv.ParseInt(b.Target, 10, 64)
			w, hasWorker = c.worker(id)
			bv.Label = "Worker: " + w.Name
		} else {
			w, hasWorker = c.taskWorker(b.Target)
			bv.Label = "Task: " + TaskName(b.Target)
		}
		if b.Unit == "usd" && hasWorker && !costKnown(c, w) {
			bv.Uncounted = "The model " + w.Model + " has no price and its service doesn't report cost, so its runs count as $0 and this budget can't stop it. Add its price under Prices, or use a token budget."
		}
		switch {
		case bv.Used >= b.Amount:
			bv.State = "out"
		case bv.Used >= 0.8*b.Amount:
			bv.State = "warn"
		}
		// At this period's rate so far, when would it run out?
		if elapsed := now.Sub(start); bv.Used > 0 && bv.Used < b.Amount && elapsed > time.Hour {
			rate := bv.Used / elapsed.Seconds()
			at := now.Add(time.Duration((b.Amount - bv.Used) / rate * float64(time.Second)))
			if at.Before(time.UnixMilli(bv.Resets)) {
				bv.Forecast = at.UnixMilli()
			}
		}
		v.Budgets = append(v.Budgets, bv)
	}
	return v, nil
}

// costKnown reports whether a worker's runs have a cost: reported by the service (OpenRouter),
// free (this server), or priced from the list.
func costKnown(c agentsCfg, w Worker) bool {
	return w.Provider == ProviderCloud || w.Provider == ProviderLocal || priceFor(c, w) != nil
}

package ai

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"siemlite/pkg/storage"
)

// RunStore keeps the runs (storage.Repository). Without one nothing is recorded and budgets
// don't apply.
type RunStore interface {
	AddAIRun(ctx context.Context, x storage.AIRun) (int64, error)
	AIUsageSince(ctx context.Context, sinceMs int64) (map[int64]storage.AIUsage, map[string]storage.AIUsage, error)
}

// ErrPaused is a task that may not run now because a budget is used up.
type ErrPaused struct{ Reason string }

func (e ErrPaused) Error() string { return e.Reason }

// Input marks it as something the person can act on (raise the budget), not a failure.
func (e ErrPaused) Input() {}

// IsPaused reports whether err is a budget pause.
func IsPaused(err error) bool {
	var p ErrPaused
	return errors.As(err, &p)
}

// run is a task's run in progress: who does it, and what it has used so far.
type run struct {
	s       *Service
	task    string
	w       Worker
	by      string
	started time.Time
	m       *meter

	mu   sync.Mutex
	done bool
}

type runKey struct{}

func runFrom(ctx context.Context) *run {
	r, _ := ctx.Value(runKey{}).(*run)
	return r
}

// Begin starts a run of a task by its worker: it checks the task has a worker that is set up,
// that it's on (unless evenIfOff), and that no budget stops it. The context it returns counts
// what the run uses; finish records the run with what it handled and how it ended.
func (s *Service) Begin(ctx context.Context, task, by string, evenIfOff bool) (context.Context, func(items int, msg string, err error), error) {
	if s == nil {
		return ctx, func(int, string, error) {}, ErrOff
	}
	c, err := s.agents(ctx)
	if err != nil {
		return ctx, nil, err
	}
	st, err := s.current(ctx)
	if err != nil {
		return ctx, nil, err
	}
	ts := c.Tasks[task]
	w, ok := c.taskWorker(task)
	if !ok || !workerConfigured(st, w) {
		return ctx, nil, ErrOff
	}
	if !ts.Enabled && !evenIfOff && task != TaskAlerts {
		return ctx, nil, ErrOff
	}
	r := &run{s: s, task: task, w: w, by: by, started: time.Now(), m: &meter{}}
	r.m.capTokens, r.m.capUSD, err = s.budgetCheck(ctx, c, task, w, true)
	if err != nil {
		if IsPaused(err) {
			r.finish(0, "", err)
		}
		return ctx, nil, err
	}
	return context.WithValue(ctx, runKey{}, r), r.finish, nil
}

// finish records the run once.
func (r *run) finish(items int, msg string, err error) {
	r.mu.Lock()
	if r.done {
		r.mu.Unlock()
		return
	}
	r.done = true
	r.mu.Unlock()
	if r.s.Runs == nil {
		return
	}
	u := r.m.usage()
	if u.Calls == 0 && (errors.Is(err, ErrNotReady) || errors.Is(err, ErrOff)) {
		return // nothing was asked: a model still downloading isn't a run
	}
	model, _ := describe(r.w)
	x := storage.AIRun{Task: r.task, WorkerID: r.w.ID, WorkerName: r.w.Name, Model: model, StartedAt: r.started.UnixMilli(),
		EndedAt: time.Now().UnixMilli(), Status: "ok", Items: items, InputTokens: u.InputTokens, OutputTokens: u.OutputTokens,
		CostUSD: u.CostUSD, CostKnown: u.CostKnown || u.InputTokens+u.OutputTokens == 0, Message: msg, By: r.by}
	switch {
	case IsPaused(err):
		x.Status, x.Message = "refused", err.Error()
	case err != nil:
		x.Status, x.Message = "error", err.Error()
	}
	if len(x.Message) > 500 {
		x.Message = trimUTF8(x.Message, 500)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, e := r.s.Runs.AddAIRun(ctx, x); e != nil {
		r.s.log.Warn("couldn't record an AI run", "task", r.task, "err", e)
	}
	if x.Status != "refused" && u.InputTokens+u.OutputTokens > 0 {
		if c, e := r.s.agents(ctx); e == nil {
			_, _, _ = r.s.budgetCheck(ctx, c, r.task, r.w, true) // warns when a budget passes 80% or runs out
		}
	}
}

// budgetCheck applies a task's and its worker's budgets: an error when one is used up, else
// the per-run caps (the smaller of each unit). It warns once a period at 80%, and when one runs out.
func (s *Service) budgetCheck(ctx context.Context, c agentsCfg, task string, w Worker, warn bool) (capTokens int64, capUSD float64, err error) {
	if s.Runs == nil || len(c.Budgets) == 0 {
		return 0, 0, nil
	}
	now := time.Now()
	type usage struct {
		byWorker map[int64]storage.AIUsage
		byTask   map[string]storage.AIUsage
	}
	cache := map[int64]usage{}
	var paused error
	for _, b := range c.Budgets {
		var who string
		switch {
		case b.Scope == "worker" && b.Target == strconv.FormatInt(w.ID, 10):
			who = "The worker " + w.Name
		case b.Scope == "task" && b.Target == task:
			who = TaskName(task)
		default:
			continue
		}
		start := periodStart(b.Period, now)
		u, ok := cache[start.UnixMilli()]
		if !ok {
			bw, bt, e := s.Runs.AIUsageSince(ctx, start.UnixMilli())
			if e != nil {
				return 0, 0, e
			}
			u = usage{bw, bt}
			cache[start.UnixMilli()] = u
		}
		var spent storage.AIUsage
		if b.Scope == "worker" {
			spent = u.byWorker[w.ID]
		} else {
			spent = u.byTask[task]
		}
		used := budgetUsed(b, spent)
		resets := periodEnd(b.Period, start)
		if used >= b.Amount {
			what := "every task it does waits"
			if b.Scope == "task" {
				what = "it waits"
			}
			reason := fmt.Sprintf("Paused: %s has used its %s budget (%s of %s); %s until %s, or until the budget is raised.",
				who, periodWord(b.Period), budgetAmount(b, used), budgetAmount(b, b.Amount), what, resets.Format("Jan 2"))
			if warn {
				s.warnBudget(ctx, b, start, "100", reason, true)
			}
			if paused == nil {
				paused = ErrPaused{Reason: reason}
			}
			continue
		}
		if warn && used >= 0.8*b.Amount {
			s.warnBudget(ctx, b, start, "80", fmt.Sprintf("%s has used %s of its %s budget of %s; it pauses when the budget runs out.",
				who, budgetAmount(b, used), periodWord(b.Period), budgetAmount(b, b.Amount)), false)
		}
		if b.PerRun > 0 {
			if b.Unit == "tokens" && (capTokens == 0 || int64(b.PerRun) < capTokens) {
				capTokens = int64(b.PerRun)
			}
			if b.Unit == "usd" && (capUSD == 0 || b.PerRun < capUSD) {
				capUSD = b.PerRun
			}
		}
	}
	return capTokens, capUSD, paused
}

// warnBudget tells people, once per budget, level and period.
func (s *Service) warnBudget(ctx context.Context, b Budget, start time.Time, level, msg string, out bool) {
	key := strconv.FormatInt(b.ID, 10) + ":" + level
	fresh := false
	_, err := s.updateAgents(ctx, func(c *agentsCfg) error {
		if c.Warned[key] == start.UnixMilli() {
			return errAlready
		}
		c.Warned[key], fresh = start.UnixMilli(), true
		return nil
	})
	if err != nil || !fresh {
		return
	}
	s.log.Warn("AI budget", "message", msg)
	if s.OnBudget != nil {
		s.OnBudget(ctx, msg, out)
	}
}

var errAlready = errors.New("already warned")

// --- Opening a worker's model ---

// chatterFor opens the model of the worker doing a task, counted on the run in ctx (if any) and
// scrambled if the worker scrambles. A nil Service is off, and so is a task with no worker set
// up; unless evenIfOff, so is a task that's switched off.
func (s *Service) chatterFor(ctx context.Context, task string, evenIfOff bool) (chatter, Worker, error) {
	if s == nil {
		return nil, Worker{}, ErrOff
	}
	c, err := s.agents(ctx)
	if err != nil {
		return nil, Worker{}, err
	}
	st, err := s.current(ctx)
	if err != nil {
		return nil, Worker{}, err
	}
	w, ok := c.taskWorker(task)
	if !ok || !workerConfigured(st, w) || (!c.Tasks[task].Enabled && !evenIfOff && task != TaskAlerts) {
		return nil, Worker{}, ErrOff
	}
	ch, err := s.open(ctx, st, w)
	if err != nil {
		return nil, w, err
	}
	if r := runFrom(ctx); r != nil {
		ch = &metered{next: ch, m: r.m, price: priceFor(c, w)}
	}
	if w.Scramble {
		if s.Scrambles != nil {
			ch = s.newStableMasker(ch, c.Masking)
		} else {
			ch = newMasker(ch)
		}
	}
	return ch, w, nil
}

// open is a worker's model, unscrambled and uncounted.
func (s *Service) open(ctx context.Context, st stored, w Worker) (chatter, error) {
	if svc, cloud := cloudService(w.Provider); cloud {
		key, err := s.box.Open(st.Keys[svc.ID])
		if err != nil {
			return nil, InputError("The saved " + svc.Name + " key can't be read on this server; enter it again on the Agents page.")
		}
		return s.withThinkingFallback(s.cloudChatter(svc, key, w.Model, w.Thinking, st.AllowFree),
			func() chatter { return s.cloudChatter(svc, key, w.Model, "off", st.AllowFree) }, w), nil
	}
	s.mu.Lock()
	ready := s.ready[st.OllamaURL+"|"+w.Model]
	s.mu.Unlock()
	if !ready {
		return nil, ErrNotReady
	}
	o := newOllama(st.OllamaURL, w.Model)
	o.thinking = w.Thinking
	return s.withThinkingFallback(o, func() chatter { return newOllama(st.OllamaURL, w.Model) }, w), nil
}

// noThinking remembers models that refused a thinking level ("provider|model"), so they are
// asked without one from then on.
var noThinking sync.Map

func thinkingKey(w Worker) string { return w.Provider + "|" + w.Model }

// ThinkingRefused reports whether a worker's model has refused its thinking level, and so runs without one.
func ThinkingRefused(w Worker) bool {
	_, refused := noThinking.Load(thinkingKey(w))
	return refused && w.Thinking != "" && w.Thinking != "off"
}

// withThinkingFallback asks with the worker's thinking level and, if the service refuses the
// request (a 400, as when the model can't think), asks again without it and remembers that.
func (s *Service) withThinkingFallback(with chatter, without func() chatter, w Worker) chatter {
	if w.Thinking == "" || w.Thinking == "off" {
		return with
	}
	if ThinkingRefused(w) {
		return without()
	}
	return &thinkingFallback{s: s, with: with, without: without, w: w}
}

type thinkingFallback struct {
	s       *Service
	with    chatter
	without func() chatter
	w       Worker
}

func (t *thinkingFallback) chat(ctx context.Context, msgs []map[string]string, schema any) (string, error) {
	out, err := t.with.chat(ctx, msgs, schema)
	var se *serviceError
	if err == nil || !errors.As(err, &se) || (se.status != http.StatusBadRequest && se.status != http.StatusUnprocessableEntity) {
		return out, err
	}
	out2, err2 := t.without().chat(ctx, msgs, schema)
	if err2 != nil {
		return out, err // the thinking level wasn't the trouble
	}
	if _, had := noThinking.LoadOrStore(thinkingKey(t.w), true); !had {
		t.s.log.Warn("a model refused its thinking level; it is asked without one", "worker", t.w.Name, "model", t.w.Model, "level", t.w.Thinking, "err", err)
	}
	return out2, nil
}

// once runs fn as a whole run of task when ctx isn't already part of one.
func (s *Service) once(ctx context.Context, task, by string, evenIfOff bool, fn func(ctx context.Context) (int, string, error)) error {
	if runFrom(ctx) != nil {
		_, _, err := fn(ctx)
		return err
	}
	rctx, finish, err := s.Begin(ctx, task, by, evenIfOff)
	if err != nil {
		return err
	}
	items, msg, err := fn(rctx)
	finish(items, msg, err)
	return err
}

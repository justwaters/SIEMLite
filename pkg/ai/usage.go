package ai

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// Every call to a model reports the tokens it used (and its cost, when the service says), and
// a meter adds them up for the run it belongs to. A meter can also hold a cap for one run, so a
// run that has used its share stops before its next call.

// callUsage is what one call to a model reported.
type callUsage struct {
	in, out int64
	cost    *float64 // in US dollars, when the service reports it
}

type callKey struct{}

// reportUsage is how a model's client says what a call used.
func reportUsage(ctx context.Context, in, out int64, cost *float64) {
	if c, ok := ctx.Value(callKey{}).(*callUsage); ok {
		c.in += in
		c.out += out
		if cost != nil {
			v := *cost
			if c.cost != nil {
				v += *c.cost
			}
			c.cost = &v
		}
	}
}

// Usage is what a run used.
type Usage struct {
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CostUSD      float64 `json:"cost_usd"`
	CostKnown    bool    `json:"cost_known"` // every call's cost is known (reported, priced, or free)
	Calls        int     `json:"calls"`
}

// meter adds up a run's calls.
type meter struct {
	mu        sync.Mutex
	u         Usage
	unpriced  bool
	capTokens int64   // 0: no cap
	capUSD    float64 // 0: no cap
}

func (m *meter) usage() Usage {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.u
	u.CostKnown = !m.unpriced
	return u
}

// errRunCap stops a run that has used what one run may.
var errRunCap = InputError("This run reached the most one run may use (its budget's per-run cap), so it stopped.")

func (m *meter) check() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.capTokens > 0 && m.u.InputTokens+m.u.OutputTokens >= m.capTokens {
		return errRunCap
	}
	if m.capUSD > 0 && m.u.CostUSD >= m.capUSD {
		return errRunCap
	}
	return nil
}

// metered counts a model's calls on the meter, pricing them when the service doesn't.
type metered struct {
	next  chatter
	m     *meter
	price func(in, out int64) (float64, bool) // nil or false: no price known
}

func (mt *metered) chat(ctx context.Context, msgs []map[string]string, schema any) (string, error) {
	if err := mt.m.check(); err != nil {
		return "", err
	}
	cu := &callUsage{}
	out, err := mt.next.chat(context.WithValue(ctx, callKey{}, cu), msgs, schema)
	mt.m.mu.Lock()
	mt.m.u.Calls++
	mt.m.u.InputTokens += cu.in
	mt.m.u.OutputTokens += cu.out
	switch {
	case cu.cost != nil:
		mt.m.u.CostUSD += *cu.cost
	case mt.price != nil:
		if c, ok := mt.price(cu.in, cu.out); ok {
			mt.m.u.CostUSD += c
		} else if cu.in+cu.out > 0 {
			mt.m.unpriced = true
		}
	case cu.in+cu.out > 0:
		mt.m.unpriced = true
	}
	mt.m.mu.Unlock()
	return out, err
}

// Thinking levels a worker can ask for. Off leaves it to the model.
var ThinkingLevels = []string{"off", "low", "medium", "high"}

func validThinking(t string) bool {
	for _, l := range ThinkingLevels {
		if l == t {
			return true
		}
	}
	return false
}

// thinkingBudget is the tokens a level allows the model to think, for services that take a number.
func thinkingBudget(level string) int {
	switch level {
	case "low":
		return 1024
	case "medium":
		return 4096
	case "high":
		return 12288
	}
	return 0
}

func money(v float64) string {
	switch {
	case v == 0:
		return "$0"
	case v < 0.01:
		return "under $0.01"
	}
	return strings.TrimSuffix(strings.TrimSuffix(fmt.Sprintf("$%.2f", v), "0"), ".0")
}

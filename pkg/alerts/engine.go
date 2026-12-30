// Package alerts evaluates alert rules against newly stored events.
//
// Each check looks only at events stored since the last one (tracked by
// arrival number, so backfilled events with old timestamps still count). For each
// enabled rule it finds the groups (an IP, user or host) with new matching
// events; a group that already has an open or acknowledged alert gets it
// updated, otherwise the group's matches within the rule's window are
// counted and an alert opens when they reach the threshold.
package alerts

import (
	"context"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"siemlite/pkg/search"
	"siemlite/pkg/storage"
)

const checkpointKey = "alert_checkpoint"

// clockSlack (ms) is how far ahead of the clock a close may be stamped and still count: the clock
// may have been set back a little. One further ahead was made while the clock was wrong.
const clockSlack = 60_000

// Store is the storage the engine needs.
type Store interface {
	ListRules(ctx context.Context) ([]storage.Rule, error)
	MaxEventSeq(ctx context.Context) (int64, error)
	TopEventSeq(ctx context.Context) (int64, error)
	NewMatches(ctx context.Context, ru storage.Rule, afterSeq, maxSeq int64) ([]storage.RuleGroup, error)
	WindowCounts(ctx context.Context, ru storage.Rule, groups []storage.RuleGroup, afterSeq, window, maxSeq int64) (map[string]storage.WindowStat, error)
	ActiveAlertGroups(ctx context.Context, ruleID int64) (map[string]bool, error)
	RaiseAlerts(ctx context.Context, ru storage.Rule, raises []storage.AlertRaise, nowMs int64) ([]bool, error)
	TravelLogins(ctx context.Context, ru storage.Rule, afterSeq, maxSeq int64) ([]storage.Login, error)
	PreviousLogin(ctx context.Context, ru storage.Rule, user string, beforeMs, beforeSeq, lookbackMs int64) (*storage.Login, error)
	CountSourceEvents(ctx context.Context, sourceID, from, to, afterSeq int64) (int64, error)
	ListSources(ctx context.Context) ([]storage.Source, error)
	CountRuleEvents(ctx context.Context, ru storage.Rule, groupValue string, startMs, endMs int64) (int64, error)
	AlertsOfRule(ctx context.Context, ruleID int64) ([]storage.Alert, error)
	SetAlertCount(ctx context.Context, id, count, nowMs int64) error
	SetAlertStatus(ctx context.Context, id int64, status, by, note string, nowMs int64) (*storage.Alert, error)
	RaiseVolumeAlert(ctx context.Context, ru storage.Rule, count, first, last, seen, nowMs int64) (bool, error)
	LastVolumeClose(ctx context.Context, ruleID, latestMs int64) (storage.VolumeClose, error)
	Setting(ctx context.Context, key, def string) (string, error)
	SetSetting(ctx context.Context, key, value string) error
}

// Engine checks rules. Check is safe to call concurrently; runs serialize.
type Engine struct {
	store Store
	log   *slog.Logger
	now   func() time.Time
	mu    sync.Mutex
	// started is when this engine began: a "fewer than" rule can't tell a
	// quiet source from SIEMLite having been off, so it waits a whole window.
	started time.Time
	// onOpen is told about every alert that opens (see SetNotifier).
	onOpen func(context.Context, Opened)
	// block strikes the address of an alert whose rule names a block list (see SetBlocker).
	block Blocker
}

// Blocker strikes ip on the rule's block list for the alert that just opened and says what that
// did, for people to read (blocked until when, or why not). It also keeps that with the alert.
type Blocker func(ctx context.Context, ru storage.Rule, ip string) string

// Opened is an alert that has just opened, for whoever wants to announce it.
type Opened struct {
	Rule  storage.Rule
	Group string
	Count int64
	// Detail says what happened when the rule has more to tell than a count (the two places of
	// an improbable travel alert); empty otherwise.
	Detail string
	// Block says what striking the address on the rule's block list did; empty when the rule
	// has no block list.
	Block string
}

// SetBlocker makes fn strike the address of every alert that opens for a rule grouped by an
// address with a block list. It runs on the engine's goroutine before the notifier.
func (e *Engine) SetBlocker(fn Blocker) {
	e.mu.Lock()
	e.block = fn
	e.mu.Unlock()
}

// SetNotifier makes fn run for every alert that opens, after it is stored. It runs on the
// engine's goroutine, so it must return quickly (hand slow work to another goroutine).
func (e *Engine) SetNotifier(fn func(context.Context, Opened)) {
	e.mu.Lock()
	e.onOpen = fn
	e.mu.Unlock()
}

func (e *Engine) opened(ctx context.Context, o Opened) {
	if e.block != nil && o.Rule.BlockListID != nil && o.Group != "" && (o.Rule.GroupBy == "src_ip" || o.Rule.GroupBy == "dst_ip") {
		o.Block = e.block(ctx, o.Rule, o.Group)
	}
	if e.onOpen != nil {
		e.onOpen(ctx, o)
	}
}

// New returns an engine.
func New(store Store, log *slog.Logger) *Engine {
	if log == nil {
		log = slog.Default()
	}
	return &Engine{store: store, log: log, now: time.Now, started: time.Now()}
}

// Result summarizes one check.
type Result struct {
	Opened  int
	Updated int
}

// Check evaluates every enabled rule against events stored since the last
// check.
func (e *Engine) Check(ctx context.Context) (Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var res Result
	cpStr, err := e.store.Setting(ctx, checkpointKey, "0")
	if err != nil {
		return res, err
	}
	cp, _ := strconv.ParseInt(cpStr, 10, 64)
	// Events up to maxID are all stored. One numbered below a checkpoint can
	// still be on its way (another process, or a batch still storing,
	// numbered it first), so checkpoints only move up to maxID, never past
	// it, and never back: a checkpoint above maxID is waiting for such a
	// batch. Only one above every number handed out means a restore went
	// back in time.
	maxID, err := e.store.MaxEventSeq(ctx)
	if err != nil {
		return res, err
	}
	top, err := e.store.TopEventSeq(ctx)
	if err != nil {
		return res, err
	}
	cp = min(cp, top)
	rules, err := e.store.ListRules(ctx)
	if err != nil {
		return res, err
	}
	now := e.now().UnixMilli()
	// Each rule keeps its own checkpoint, so a rule that fails (a broken
	// search, a database error) looks at the same events again next time
	// instead of skipping them, without holding the others back. A new rule
	// starts where the last check ended.
	for _, ru := range rules {
		key := checkpointKey + ":" + strconv.FormatInt(ru.ID, 10)
		from := cp
		if v, err := e.store.Setting(ctx, key, ""); err != nil {
			return res, err
		} else if v != "" {
			from, _ = strconv.ParseInt(v, 10, 64)
		}
		from = min(from, top)
		if ru.IsVolume() { // judged by the clock, not by new events: see checkVolume
			continue
		}
		through := maxID
		if ru.Enabled && from < maxID {
			var err error
			if isTravelRule(ru) {
				through, err = e.checkTravel(ctx, ru, from, maxID, now, &res)
			} else if ru.IsRepeat() {
				err = e.checkRepeat(ctx, ru, from, maxID, now, &res)
			} else {
				err = e.checkRule(ctx, ru, from, maxID, now, &res)
			}
			if err != nil {
				e.log.Warn("alert rule failed; it will look at these events again", "rule", ru.Name, "err", err)
				// Pin where it must start again (a new rule would otherwise
				// start from the overall checkpoint, which moves on).
				if err := e.store.SetSetting(ctx, key, strconv.FormatInt(from, 10)); err != nil {
					return res, err
				}
				continue
			}
		}
		// A switched-off rule moves along too, so switching it back on
		// doesn't raise alerts for everything that happened meanwhile.
		if err := e.store.SetSetting(ctx, key, strconv.FormatInt(max(from, through), 10)); err != nil {
			return res, err
		}
	}
	e.checkVolume(ctx, rules, now, &res)
	return res, e.store.SetSetting(ctx, checkpointKey, strconv.FormatInt(max(cp, maxID), 10))
}

// checkVolume runs the rules that watch how much a source sends: it counts the
// source's events in the last window and raises an alert when there are more
// than (or fewer than) the rule's number. It runs on every check, since
// silence is the absence of new events. A rule that fails is logged and tried
// again at the next check.
func (e *Engine) checkVolume(ctx context.Context, rules []storage.Rule, now int64, res *Result) {
	for _, ru := range rules {
		if !ru.IsVolume() || !ru.Enabled || ru.SourceID == nil { // a deleted source leaves nothing to watch
			continue
		}
		window := int64(ru.WindowMinutes) * 60_000
		under := ru.Kind == storage.RuleVolumeUnder
		// Judge "fewer than" only once the rule and SIEMLite have both been
		// there for a whole window, or a new rule (or a restart) would say the
		// source went quiet.
		if under && now-max(ru.UpdatedAt, e.started.UnixMilli()) < window {
			continue
		}
		// Closing an alert settles the burst or silence it was about, or the
		// same one, still in the window, would open it again at every check.
		// A "more than" rule counts only the events that arrived since the
		// close, whatever time they carry; a "fewer than" rule waits a whole
		// window after it, as after an edit. The clock is read again: the check
		// may have been running for a while, and a close meanwhile isn't one
		// from the future.
		closed, err := e.store.LastVolumeClose(ctx, ru.ID, e.now().UnixMilli()+clockSlack)
		if err != nil {
			e.log.Warn("alert rule failed", "rule", ru.Name, "err", err)
			continue
		}
		from, after := now-window, closed.Seq
		if under {
			if from <= closed.At {
				continue
			}
			after = 0
		}
		n, err := e.store.CountSourceEvents(ctx, *ru.SourceID, from, now, after)
		if err != nil {
			e.log.Warn("alert rule failed", "rule", ru.Name, "err", err)
			continue
		}
		if (under && n >= int64(ru.Threshold)) || (!under && n <= int64(ru.Threshold)) {
			continue
		}
		opened, err := e.store.RaiseVolumeAlert(ctx, ru, n, from, now, closed.Action, now)
		if err != nil {
			e.log.Warn("alert rule failed", "rule", ru.Name, "err", err)
			continue
		}
		if opened {
			res.Opened++
			e.log.Info("alert opened", "rule", ru.Name, "events", n)
			e.opened(ctx, Opened{Rule: ru, Count: n})
		} else {
			res.Updated++
		}
	}
}

// checkRule runs one rule over the events with arrival numbers in (from, maxID].
func (e *Engine) checkRule(ctx context.Context, ru storage.Rule, from, maxID, now int64, res *Result) error {
	ru, err := e.prepare(ctx, ru)
	if err != nil {
		return err
	}
	groups, err := e.store.NewMatches(ctx, ru, from, maxID)
	if err != nil {
		return err
	}
	window := int64(ru.WindowMinutes) * 60_000
	stats, err := e.store.WindowCounts(ctx, ru, groups, from, window, maxID)
	if err != nil {
		return err
	}
	active, err := e.store.ActiveAlertGroups(ctx, ru.ID)
	if err != nil {
		return err
	}
	// All of a rule's alerts for this range are raised in one step: if it fails,
	// none were counted and the same range can be checked again.
	var raises []storage.AlertRaise
	for _, g := range groups {
		st := stats[g.Value]
		if st.Count == 0 || (!active[g.Value] && st.Count < int64(ru.Threshold)) {
			continue
		}
		raises = append(raises, storage.AlertRaise{Value: g.Value, NewCount: g.New, WindowCount: st.Count,
			First: st.First, Last: max(st.Last, g.NewMax), Counted: true, Floor: st.Floor})
	}
	if len(raises) == 0 {
		return nil
	}
	opened, err := e.store.RaiseAlerts(ctx, ru, raises, now)
	if err != nil {
		return err
	}
	for i, a := range raises {
		if opened[i] {
			res.Opened++
			e.log.Info("alert opened", "rule", ru.Name, "group", a.Value, "events", a.WindowCount)
			e.opened(ctx, Opened{Rule: ru, Group: a.Value, Count: a.WindowCount})
		} else {
			res.Updated++
		}
	}
	return nil
}

// prepare reads the field terms out of a rule's search, as the search box does:
// "action=ingest.late" matches what the event is, not words in its text. The
// words left over are the full-text search.
func (e *Engine) prepare(ctx context.Context, ru storage.Rule) (storage.Rule, error) {
	words, conds, threat, err := search.ParseTerms(ctx, e.store, ru.Query, false, nil)
	if err != nil {
		return ru, err
	}
	ru.Query, ru.Conds, ru.ThreatOnly = words, conds, ru.ThreatOnly || threat
	return ru, nil
}

// Run checks every interval until ctx is done.
func (e *Engine) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if _, err := e.Check(ctx); err != nil && ctx.Err() == nil {
			e.log.Error("alert check failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

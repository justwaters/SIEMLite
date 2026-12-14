// Package blocklist keeps the block lists a firewall polls: dynamic lists that alerts fill with
// "three strikes" escalation, and manual lists an admin keeps by hand.
//
// A dynamic entry is an address with a level (1 to 5) and the time its block ends. A strike while
// the address is blocked changes nothing. Otherwise the level goes up by one (at most 5) and the
// address is blocked for the ladder's duration at that level. The level decays: when a block at
// level N has ended and no strike arrives within the duration of level N+1 (level 5's for N = 5),
// the entry is forgotten and the next strike starts again at level 1. All of this is computed from
// the stored level and end time when it is read, so no timer has to run for a block to end; a
// periodic sweep only reports ended blocks and deletes decayed entries.
package blocklist

import (
	"errors"
	"fmt"
	"time"
)

// MaxLevel is the highest level.
const MaxLevel = 5

// Ladder is how long an address is blocked at levels 1 to 5.
type Ladder [MaxLevel]time.Duration

// DefaultLadder is 1 hour, 1 day, 1 week, 1 month (30 days) and 1 year (365 days).
var DefaultLadder = Ladder{time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour, 365 * 24 * time.Hour}

// Dur is the block duration at level (clamped to 1..5).
func (l Ladder) Dur(level int) time.Duration {
	return l[min(max(level, 1), MaxLevel)-1]
}

// Grace is how long after a block at level ends a strike still escalates from it: level+1's
// duration, or level 5's for level 5.
func (l Ladder) Grace(level int) time.Duration { return l.Dur(min(level+1, MaxLevel)) }

// Validate checks every duration is at least a minute, at most ten years, and none is shorter than the one before.
func (l Ladder) Validate() error {
	for i, d := range l {
		switch {
		case d < time.Minute:
			return fmt.Errorf("level %d must block for at least a minute", i+1)
		case d > 10*365*24*time.Hour:
			return fmt.Errorf("level %d must block for at most ten years", i+1)
		case i > 0 && d < l[i-1]:
			return errors.New("each level must block at least as long as the one before")
		}
	}
	return nil
}

// Seconds is the ladder in whole seconds, as stored.
func (l Ladder) Seconds() []int64 {
	out := make([]int64, MaxLevel)
	for i, d := range l {
		out[i] = int64(d / time.Second)
	}
	return out
}

// LadderFromSeconds reads a stored ladder; a missing or bad one gives the default.
func LadderFromSeconds(s []int64) Ladder {
	if len(s) != MaxLevel {
		return DefaultLadder
	}
	var l Ladder
	for i, v := range s {
		l[i] = time.Duration(v) * time.Second
	}
	if l.Validate() != nil {
		return DefaultLadder
	}
	return l
}

// State is a dynamic entry: its level (0 when it has none) and when its block ends (or ended).
type State struct {
	Level int
	Until time.Time
}

// Active reports whether the address is blocked at now.
func (s State) Active(now time.Time) bool { return s.Level > 0 && now.Before(s.Until) }

// Decayed reports whether the level has run out at now: the block ended and no strike came within the grace.
func (s State) Decayed(l Ladder, now time.Time) bool {
	return s.Level > 0 && !now.Before(s.Until.Add(l.Grace(s.Level)))
}

// Effective is the state as it stands at now: a decayed level is 0.
func (s State) Effective(l Ladder, now time.Time) State {
	if s.Level <= 0 || s.Decayed(l, now) {
		return State{}
	}
	return s
}

// Strike is what a strike at now does: the new state, or ignored when the address is blocked
// already (the state is then unchanged).
func (s State) Strike(l Ladder, now time.Time) (next State, ignored bool) {
	if s.Active(now) {
		return s, true
	}
	level := min(s.Effective(l, now).Level+1, MaxLevel)
	return State{Level: level, Until: now.Add(l.Dur(level))}, false
}

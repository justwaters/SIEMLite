// Package search combines time-window, OCSF field and FTS5 filters.
package search

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"siemlite/pkg/storage"
)

const (
	DefaultLimit = 100
	MaxLimit     = 1000
	// MaxWindow is how deep a search reads: offset plus limit. Each day read holds that many
	// hits in memory, so an unbounded offset costs memory in proportion to the stored events.
	// The UI loads 100 at a time and stops here.
	MaxWindow = storage.MaxSearchWindow
)

// InvalidQueryError marks a caller mistake (bad bounds, malformed FTS5
// syntax) as opposed to an internal failure.
type InvalidQueryError struct{ Reason string }

func (e *InvalidQueryError) Error() string { return "invalid query: " + e.Reason }

// Query is a unified search request. Zero values mean "no constraint".
type Query struct {
	Start, End time.Time

	CategoryUID *int
	ClassUID    *int
	SeverityID  *int
	SrcIP       string
	DstIP       string
	UserName    string
	Source      string
	Host        string
	Country     string  // ISO country code of either endpoint
	ASN         int     // autonomous system number of either endpoint
	ThreatOnly  bool    // only events that matched threat intel
	SourceID    int64   // one source; 0 = any
	SourceIDs   []int64 // any of these sources; empty = any (combines with SourceID)

	// Restrict limits results to AllowedSources (a restricted user).
	Restrict       bool
	AllowedSources []int64

	// Text is an FTS5 expression, e.g. `failed AND "invalid user"`, which may
	// also hold field terms such as src_ip=10.0.0.1,10.0.0.2 (see terms.go).
	Text string

	Limit  int // default 100, max 1000
	Offset int
}

// Result is a page of matching events, newest first.
type Result struct {
	Events []storage.Record `json:"events"`
	Count  int              `json:"count"`
	Limit  int              `json:"limit"`
	Offset int              `json:"offset"`
	TookMs float64          `json:"took_ms"`
}

// Engine executes searches against a repository.
type Engine struct {
	repo *storage.Repository
}

// NewEngine returns an Engine over repo.
func NewEngine(repo *storage.Repository) *Engine { return &Engine{repo: repo} }

// Search validates q and runs it.
func (e *Engine) Search(ctx context.Context, q Query) (*Result, error) {
	if q.Limit == 0 {
		q.Limit = DefaultLimit
	}
	switch {
	case q.Limit < 0 || q.Limit > MaxLimit:
		return nil, &InvalidQueryError{fmt.Sprintf("limit must be between 1 and %d", MaxLimit)}
	case q.Offset < 0:
		return nil, &InvalidQueryError{"offset must not be negative"}
	case q.Offset > MaxWindow || q.Limit > MaxWindow-q.Offset: // not offset+limit > MaxWindow: that can overflow
		return nil, &InvalidQueryError{fmt.Sprintf("offset plus limit must not be more than %d: a search reads that many events from each day, so narrow it with a time range or a filter instead of paging deeper", MaxWindow)}
	case !q.Start.IsZero() && !q.End.IsZero() && q.End.Before(q.Start):
		return nil, &InvalidQueryError{"end is before start"}
	}

	words, conds, threat, err := e.parseTerms(ctx, q.Text, &q)
	if err != nil {
		return nil, err
	}
	q.Text, q.ThreatOnly = words, q.ThreatOnly || threat

	f := storage.Filter{
		Conds:          conds,
		CategoryUID:    q.CategoryUID,
		ClassUID:       q.ClassUID,
		SeverityID:     q.SeverityID,
		SrcIP:          q.SrcIP,
		DstIP:          q.DstIP,
		UserName:       q.UserName,
		Source:         q.Source,
		Host:           q.Host,
		Country:        strings.ToUpper(strings.TrimSpace(q.Country)),
		ASN:            q.ASN,
		ThreatOnly:     q.ThreatOnly,
		SourceID:       q.SourceID,
		SourceIDs:      q.SourceIDs,
		Restrict:       q.Restrict,
		AllowedSources: q.AllowedSources,
		Match:          strings.TrimSpace(q.Text),
		Limit:          q.Limit,
		Offset:         q.Offset,
	}
	if !q.Start.IsZero() {
		f.StartMs = q.Start.UnixMilli()
	}
	if !q.End.IsZero() {
		f.EndMs = q.End.UnixMilli()
	}

	began := time.Now()
	events, err := e.repo.Search(ctx, f)
	if err != nil {
		if isFTSSyntaxError(err) {
			return nil, &InvalidQueryError{"malformed full-text expression: " + err.Error()}
		}
		return nil, err
	}
	return &Result{
		Events: events,
		Count:  len(events),
		Limit:  q.Limit,
		Offset: q.Offset,
		TookMs: float64(time.Since(began).Microseconds()) / 1000,
	}, nil
}

// isFTSSyntaxError recognizes SQLite errors caused by a bad MATCH expression.
func isFTSSyntaxError(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "fts5:") ||
		strings.Contains(msg, "no such column") ||
		strings.Contains(msg, "unterminated string")
}

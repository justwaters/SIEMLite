package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Original lines are cleared a while after they arrive (see RawKeep), so
// parser samples come from a source's newest events. These bound the work:
// only the newest sampleDays of day files are read, and in each at most
// sampleRowsPerDay of the source's newest events are looked at, however many
// of them have had their line cleared.
const (
	sampleDays       = 7
	sampleRowsPerDay = 10000
)

// newestOfSource is a day's newest events of one source, at most
// sampleRowsPerDay of them, for the queries below to filter.
const newestOfSource = `(SELECT raw_data, timestamp, id FROM events WHERE source_id = ? ORDER BY timestamp DESC, id DESC LIMIT ?)`

// recentDays calls fn with each of the newest day files, newest first, until
// fn returns false or an error.
func (r *Repository) recentDays(fn func(db *sql.DB) (more bool, err error)) error {
	d := r.db.days
	d.move.RLock()
	defer d.move.RUnlock()
	since := time.Now().Add(-sampleDays * 24 * time.Hour).UnixMilli()
	for _, s := range d.span(since, 0) {
		if s.day == 0 { // events from before day files: their lines are long cleared
			continue
		}
		db, err := s.reader()
		if err != nil {
			return err
		}
		if more, err := fn(db); err != nil || !more {
			return err
		}
	}
	return nil
}

// CountSourceLines counts a source's recent events that still have their
// original line, stopping at upTo. A result of upTo means "upTo or more".
func (r *Repository) CountSourceLines(ctx context.Context, sourceID int64, upTo int) (int, error) {
	total := 0
	err := r.recentDays(func(db *sql.DB) (bool, error) {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+newestOfSource+` WHERE raw_data <> ''`,
			sourceID, sampleRowsPerDay).Scan(&n); err != nil {
			return false, err
		}
		total += n
		return total < upTo, nil
	})
	if err != nil {
		return 0, fmt.Errorf("count source lines: %w", err)
	}
	return min(total, upTo), nil
}

// RecentSourceLines returns up to n of a source's newest original lines,
// newest first.
func (r *Repository) RecentSourceLines(ctx context.Context, sourceID int64, n int) ([]string, error) {
	var out []string
	err := r.recentDays(func(db *sql.DB) (bool, error) {
		rows, err := db.QueryContext(ctx, `SELECT raw_data FROM `+newestOfSource+
			` WHERE raw_data <> '' ORDER BY timestamp DESC, id DESC LIMIT ?`, sourceID, sampleRowsPerDay, n-len(out))
		if err != nil {
			return false, err
		}
		defer rows.Close()
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				return false, err
			}
			out = append(out, line)
		}
		return len(out) < n, rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("recent source lines: %w", err)
	}
	return out, nil
}

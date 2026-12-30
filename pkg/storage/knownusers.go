package storage

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// knownUserDays is how many of the newest days of events KnownUsers looks through.
const knownUserDays = 31

// maxNamesPerDay is how many different user names of a day KnownUsers compares in any case.
const maxNamesPerDay = 5000

// KnownUsers returns which of the candidates are user names of events in the newest days, in any
// case, spelled as the events have them. Each is looked up as written in the user name index; then
// the different names of each day are stepped through in that index, for the ones written in another
// case (the index can't look those up). Both are quick however many events there are. Past
// maxNamesPerDay names in a day only the exact spelling is found, and a name of one or two
// characters only counts as written, as when scrambling (ai.Names).
func (r *Repository) KnownUsers(ctx context.Context, candidates []string) ([]string, error) {
	const perQuery = 500
	d := r.db.days
	d.move.RLock()
	defer d.move.RUnlock()
	left := map[string]bool{}
	folded := map[string]bool{}
	for _, c := range candidates {
		if c != "" {
			left[c] = true
			if utf8.RuneCountInString(c) > 2 {
				folded[strings.ToLower(c)] = true
			}
		}
	}
	found := map[string]bool{}
	var out []string
	shards := d.span(0, 0)
	for _, s := range shards[:min(len(shards), knownUserDays)] {
		if len(left) == 0 && len(folded) == 0 {
			break
		}
		db, err := s.reader()
		if err != nil {
			return nil, err
		}
		names := make([]string, 0, len(left))
		for c := range left {
			names = append(names, c)
		}
		for chunk := range slices.Chunk(names, perQuery) {
			args := make([]any, len(chunk))
			for i, c := range chunk {
				args[i] = c
			}
			rows, err := db.QueryContext(ctx, `SELECT DISTINCT user_name FROM events WHERE user_name IN (?`+strings.Repeat(",?", len(chunk)-1)+`)`, args...)
			if err != nil {
				return nil, fmt.Errorf("known users: %w", err)
			}
			for rows.Next() {
				var u string
				if err := rows.Scan(&u); err != nil {
					rows.Close()
					return nil, err
				}
				if left[u] {
					delete(left, u)
					found[u] = true
					out = append(out, u)
				}
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return nil, err
			}
		}
		names, err = dayUsers(ctx, db, maxNamesPerDay)
		if err != nil {
			return nil, err
		}
		for _, u := range names {
			if !found[u] && folded[strings.ToLower(u)] {
				found[u] = true
				out = append(out, u)
			}
		}
	}
	return out, nil
}

// dayUsers returns up to limit of the different user names in a day, one index seek for each.
func dayUsers(ctx context.Context, db *sql.DB, limit int) ([]string, error) {
	rows, err := db.QueryContext(ctx, `WITH RECURSIVE names(u, n) AS (
			SELECT (SELECT MIN(user_name) FROM events WHERE user_name > ''), 1
			UNION ALL
			SELECT (SELECT MIN(user_name) FROM events WHERE user_name > names.u), n + 1 FROM names WHERE u IS NOT NULL AND n < ?)
		SELECT u FROM names WHERE u IS NOT NULL`, limit)
	if err != nil {
		return nil, fmt.Errorf("known users: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

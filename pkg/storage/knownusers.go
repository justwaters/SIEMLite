package storage

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// knownUserDays is how many of the newest days of events KnownUsers looks through.
const knownUserDays = 31

// KnownUsers returns which of the candidates are user names of events in the newest days, in any
// case, spelled as the events have them. Each is looked up as written in the user name index; then
// the different names of each day are stepped through in that index, for the ones written in another
// case (the index can't look those up). Both are quick however many events there are: a step takes
// about 2 µs. An ASCII name of one or two characters only counts as written, as when scrambling
// (ai.Names).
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
			if f := foldName(c); !shortASCII(f) {
				folded[f] = true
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
		if err := eachUser(ctx, db, func(u string) {
			if !found[u] && folded[foldName(u)] {
				found[u] = true
				out = append(out, u)
			}
		}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// eachUser calls fn with each different user name in a day, one index seek for each.
func eachUser(ctx context.Context, db *sql.DB, fn func(string)) error {
	rows, err := db.QueryContext(ctx, `WITH RECURSIVE names(u) AS (
			SELECT (SELECT MIN(user_name) FROM events WHERE user_name > '')
			UNION ALL
			SELECT (SELECT MIN(user_name) FROM events WHERE user_name > names.u) FROM names WHERE u IS NOT NULL)
		SELECT u FROM names WHERE u IS NOT NULL`)
	if err != nil {
		return fmt.Errorf("known users: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return err
		}
		fn(u)
	}
	return rows.Err()
}

// foldName is one spelling for every case and accent encoding of a user name.
func foldName(s string) string {
	return strings.Map(FoldRune, norm.NFC.String(s))
}

func shortASCII(s string) bool {
	return len(s) <= 2 && !strings.ContainsFunc(s, func(r rune) bool { return r >= utf8.RuneSelf })
}

// FoldRune is one character for all the cases of r, the way (?i) in a pattern compares them.
func FoldRune(r rune) rune {
	if r < utf8.RuneSelf {
		if 'a' <= r && r <= 'z' {
			r -= 'a' - 'A'
		}
		return r
	}
	low := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		low = min(low, f)
	}
	return low
}

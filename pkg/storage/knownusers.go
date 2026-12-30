package storage

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// knownUserDays is how many of the newest days of events KnownUsers looks through.
const knownUserDays = 31

// KnownUsers returns which of the candidates are user names of events, exactly as written, in the
// newest days. Each is looked up in the user name index, so it is quick however many events there are.
func (r *Repository) KnownUsers(ctx context.Context, candidates []string) ([]string, error) {
	const perQuery = 500
	d := r.db.days
	d.move.RLock()
	defer d.move.RUnlock()
	left := map[string]bool{}
	for _, c := range candidates {
		if c != "" {
			left[c] = true
		}
	}
	var out []string
	shards := d.span(0, 0)
	for _, s := range shards[:min(len(shards), knownUserDays)] {
		if len(left) == 0 {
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
					out = append(out, u)
				}
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

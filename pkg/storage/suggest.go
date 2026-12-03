package storage

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// suggestColumns are the event columns each suggestible search field reads. Every field
// listed reads only event columns, so the one place that limits a restricted user's view
// is sourceWhere below.
var suggestColumns = map[string][]string{
	"ip":      {"e.src_ip", "e.dst_ip"},
	"src_ip":  {"e.src_ip"},
	"dst_ip":  {"e.dst_ip"},
	"user":    {"e.user_name"},
	"host":    {"e.host"},
	"program": {"e.source"},
	"country": {"e.src_country", "e.dst_country"},
}

// SuggestableField reports whether SuggestValues can list values for a search field.
func SuggestableField(field string) bool { _, ok := suggestColumns[field]; return ok }

// suggestDays is how many of the newest days of events are looked through.
const suggestDays = 14

// SuggestValues lists up to limit values of a search field that start with prefix (case does
// not matter), the most common first, from the newest days of events. Only events f lets
// through are read (Restrict and AllowedSources), so a user limited to some sources is never
// offered a value that appears only in other sources.
func (r *Repository) SuggestValues(ctx context.Context, field, prefix string, limit int, f Filter) ([]string, error) {
	cols, ok := suggestColumns[field]
	if !ok {
		return nil, fmt.Errorf("no suggestions for %q", field)
	}
	d := r.db.days
	d.move.RLock()
	defer d.move.RUnlock()
	shards := d.span(0, 0)
	if len(shards) > suggestDays {
		shards = shards[:suggestDays]
	}
	esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(prefix) + "%"
	counts := map[string]int64{}
	for _, s := range shards {
		if ctx.Err() != nil {
			break
		}
		db, err := s.reader()
		if err != nil {
			return nil, err
		}
		where, args := sourceWhere(f, nil, nil)
		if lw, la := d.legacyWhere(s); lw != "" {
			where, args = append(where, lw), append(args, la...)
		}
		var parts []string
		var all []any
		for _, c := range cols {
			w := append([]string{c + " LIKE ? ESCAPE '\\'"}, where...)
			parts = append(parts, fmt.Sprintf(`SELECT %s AS v, COUNT(*) AS n FROM events e%s GROUP BY 1`, c, whereSQL(w)))
			all = append(all, esc)
			all = append(all, args...)
		}
		rows, err := db.QueryContext(ctx, `SELECT v, SUM(n) FROM (`+strings.Join(parts, " UNION ALL ")+`) GROUP BY v ORDER BY 2 DESC LIMIT ?`, append(all, limit*4)...)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			return nil, fmt.Errorf("suggest %s: %w", field, err)
		}
		for rows.Next() {
			var v string
			var n int64
			if err := rows.Scan(&v, &n); err != nil {
				rows.Close()
				return nil, err
			}
			counts[v] += n
		}
		rows.Close()
	}
	out := make([]string, 0, len(counts))
	for v := range counts {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if counts[out[i]] != counts[out[j]] {
			return counts[out[i]] > counts[out[j]]
		}
		return out[i] < out[j]
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

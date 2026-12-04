package storage

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"
)

// IPReport is what the logs say about one IP address in a time window: how often it
// appears over time, in which sources, and at what severities.
type IPReport struct {
	Total      int64         `json:"total"`
	BySeverity map[int]int64 `json:"by_severity"`
	Buckets    []Bucket      `json:"buckets"` // oldest first, every bucket present; Threats is not used
	BySource   []NamedCount  `json:"by_source"`
}

// IPReport counts the events between startMs and endMs that have ip as the source or the
// destination, in buckets of bucketMs, honouring f's source limits (other filters are ignored).
func (r *Repository) IPReport(ctx context.Context, ip string, startMs, endMs, bucketMs int64, f Filter) (*IPReport, error) {
	d := r.db.days
	d.move.RLock()
	defer d.move.RUnlock()
	shards := d.span(startMs, endMs-1)

	var (
		mu       sync.Mutex
		firstErr error
		bySev    = map[int]int64{}
		buckets  = map[int64]int64{}
		bySource = map[int64]int64{}
	)
	ipCond, ipArgs := condSQL(Cond{Field: "ip", Values: []string{ip}})
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, s := range shards {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			sev, bk, src, err := r.ipReportShard(ctx, s, startMs, endMs, bucketMs, f, ipCond, ipArgs)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			for k, v := range sev {
				bySev[k] += v
			}
			for k, v := range bk {
				buckets[k] += v
			}
			for k, v := range src {
				bySource[k] += v
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, fmt.Errorf("ip report: %w", firstErr)
	}

	out := &IPReport{BySeverity: bySev, BySource: []NamedCount{}}
	for _, n := range bySev {
		out.Total += n
	}
	for i := int64(0); startMs+i*bucketMs < endMs; i++ {
		out.Buckets = append(out.Buckets, Bucket{Start: startMs + i*bucketMs, Count: buckets[i]})
	}
	names, err := r.sourceNames(ctx)
	if err != nil {
		return nil, err
	}
	for id, n := range bySource {
		out.BySource = append(out.BySource, NamedCount{ID: id, Name: SourceLabel(names, id), Count: n})
	}
	slices.SortFunc(out.BySource, func(a, b NamedCount) int {
		if a.Count != b.Count {
			return cmp.Compare(b.Count, a.Count)
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return out, nil
}

func (r *Repository) ipReportShard(ctx context.Context, s *shard, startMs, endMs, bucketMs int64, f Filter, ipCond string, ipArgs []any) (sev map[int]int64, bk, src map[int64]int64, err error) {
	db, err := s.reader()
	if err != nil {
		return nil, nil, nil, err
	}
	where, args := sourceWhere(f, []string{"e.timestamp >= ?", "e.timestamp < ?", ipCond}, nil)
	args = append(append([]any{startMs, endMs}, ipArgs...), args...)
	if lw, la := r.db.days.legacyWhere(s); lw != "" {
		where, args = append(where, lw), append(args, la...)
	}
	cond := whereSQL(where)
	sev, bk, src = map[int]int64{}, map[int64]int64{}, map[int64]int64{}

	q := func(query string, scan func() []any, each func()) error {
		rows, err := db.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := rows.Scan(scan()...); err != nil {
				return err
			}
			each()
		}
		return rows.Err()
	}
	var sv int
	var n, b, id int64
	if err := q(`SELECT e.severity_id, COUNT(*) FROM events e`+cond+` GROUP BY 1`,
		func() []any { return []any{&sv, &n} }, func() { sev[sv] = n }); err != nil {
		return nil, nil, nil, err
	}
	if err := q(fmt.Sprintf(`SELECT (e.timestamp - %d) / %d, COUNT(*) FROM events e%s GROUP BY 1`, startMs, bucketMs, cond),
		func() []any { return []any{&b, &n} }, func() { bk[b] = n }); err != nil {
		return nil, nil, nil, err
	}
	if err := q(`SELECT COALESCE(e.source_id, 0), COUNT(*) FROM events e`+cond+` GROUP BY 1`,
		func() []any { return []any{&id, &n} }, func() { src[id] = n }); err != nil {
		return nil, nil, nil, err
	}
	return sev, bk, src, nil
}

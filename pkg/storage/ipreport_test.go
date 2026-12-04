package storage

import (
	"context"
	"testing"
	"time"
)

// The report counts events with the address as source or destination, per bucket, source and
// severity, and a restricted view counts only its own sources.
func TestIPReportCountsAndRespectsTheSourceLimit(t *testing.T) {
	ctx := context.Background()
	_, repo := openTemp(t)
	now := time.Now().Truncate(time.Hour).Add(30 * time.Minute).UnixMilli() // inside the current hour
	var recs []Record
	add := func(source int64, sev int, src, dst string, ageMs int64) {
		recs = append(recs, Record{Timestamp: now - ageMs, CategoryUID: 1, ClassUID: 1001, SeverityID: sev, RawData: "x",
			SrcIP: src, DstIP: dst, SourceID: source})
	}
	add(1, 3, "203.0.113.5", "10.0.0.1", 0)
	add(1, 3, "203.0.113.5", "10.0.0.1", 1000)
	add(2, 5, "10.0.0.9", "203.0.113.5", 2000)           // the address as the destination
	add(2, 1, "203.0.113.50", "10.0.0.1", 3000)          // a different address that starts the same
	add(1, 1, "203.0.113.5", "10.0.0.1", 3*3600*1000+10) // three hours earlier
	if err := repo.InsertBatch(ctx, recs); err != nil {
		t.Fatal(err)
	}
	hour := int64(time.Hour / time.Millisecond)
	end := time.UnixMilli(now).Truncate(time.Hour).Add(time.Hour).UnixMilli()
	start := end - 6*hour

	rep, err := repo.IPReport(ctx, "203.0.113.5", start, end, hour, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Total != 4 {
		t.Errorf("total = %d, want 4", rep.Total)
	}
	if rep.BySeverity[3] != 2 || rep.BySeverity[5] != 1 || rep.BySeverity[1] != 1 {
		t.Errorf("by severity = %v", rep.BySeverity)
	}
	if len(rep.Buckets) != 6 || rep.Buckets[5].Count != 3 || rep.Buckets[2].Count != 1 || rep.Buckets[0].Count != 0 {
		t.Errorf("buckets = %+v", rep.Buckets)
	}
	if len(rep.BySource) != 2 || rep.BySource[0].ID != 1 || rep.BySource[0].Count != 3 || rep.BySource[1].Count != 1 {
		t.Errorf("by source = %+v", rep.BySource)
	}

	only2, err := repo.IPReport(ctx, "203.0.113.5", start, end, hour, Filter{Restrict: true, AllowedSources: []int64{2}})
	if err != nil {
		t.Fatal(err)
	}
	if only2.Total != 1 || len(only2.BySource) != 1 || only2.BySource[0].ID != 2 || only2.BySeverity[3] != 0 {
		t.Errorf("source 2 only = %+v", only2)
	}
	none, err := repo.IPReport(ctx, "203.0.113.5", start, end, hour, Filter{Restrict: true})
	if err != nil {
		t.Fatal(err)
	}
	if none.Total != 0 || len(none.BySource) != 0 {
		t.Errorf("no sources allowed = %+v", none)
	}
}

package retention_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"siemlite/pkg/retention"
	"siemlite/pkg/storage"
)

func TestCleanerDeletesExpiredAndKeepsFTSInSync(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo := storage.NewRepository(db)

	now := time.Now()
	var recs []storage.Record
	for i := range 25 {
		age := 60 * 24 * time.Hour // expired
		if i%5 == 0 {
			age = time.Hour // fresh
		}
		recs = append(recs, storage.Record{
			Timestamp: now.Add(-age).UnixMilli(), CategoryUID: 3, ClassUID: 3002,
			SeverityID: 1, RawData: "login attempt for tester",
		})
	}
	if err := repo.InsertBatch(ctx, recs); err != nil {
		t.Fatal(err)
	}

	// BatchSize 7 forces several delete/vacuum rounds.
	n, err := retention.New(repo, retention.Config{RetentionDays: 30, BatchSize: 7}).RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 20 {
		t.Fatalf("deleted %d, want 20", n)
	}

	got, err := repo.Search(ctx, storage.Filter{Match: "tester", Limit: 100})
	if err != nil {
		t.Fatalf("fts search after delete: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("fts returned %d rows, want 5", len(got))
	}
}

// One run deletes the whole days before the cutoff and the older events of the day it falls in,
// even when the whole days are fewer events than a batch: nothing older than the retention period
// is left for another day.
func TestCleanerTrimsTheDayTheCutoffFallsIn(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo := storage.NewRepository(db)
	base := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	var recs []storage.Record
	for d := 0; d < 10; d++ {
		for h := 0; h < 24; h++ {
			recs = append(recs, storage.Record{Timestamp: base.Add(time.Duration(d*24+h) * time.Hour).UnixMilli(), CategoryUID: 1, ClassUID: 1001,
				SeverityID: 1, RawData: "an event"})
		}
	}
	if err := repo.InsertBatch(ctx, recs); err != nil {
		t.Fatal(err)
	}
	cutoff := base.Add(6*24*time.Hour + 12*time.Hour) // noon on the 7th day
	c := retention.New(repo, retention.Config{RetentionDays: 30, Now: func() time.Time { return cutoff.AddDate(0, 0, 30) }})
	n, err := c.RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := db.CountEvents(ctx, "e.timestamp < ?", cutoff.UnixMilli()); n != 6*24+12 || left != 0 {
		t.Errorf("deleted %d (want %d); %d events older than the cutoff left", n, 6*24+12, left)
	}
	if all, _ := db.CountEvents(ctx, "1"); all != 4*24-12 {
		t.Errorf("%d events kept, want %d", all, 4*24-12)
	}
}

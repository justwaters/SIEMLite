package storage

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestKnownUsersLooksNamesUpInTheIndex(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, Options{Path: filepath.Join(t.TempDir(), "siemlite.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo := NewRepository(db)
	day := int64(24 * time.Hour / time.Millisecond)
	now := time.Now().UnixMilli()
	if err := repo.InsertBatch(ctx, []Record{{Timestamp: now, UserName: "jdoe", Message: "a"}, {Timestamp: now - 3*day, UserName: "bob", Message: "b"}}); err != nil {
		t.Fatal(err)
	}
	got, err := repo.KnownUsers(ctx, []string{"bob", "nobody-here", "jdoe", "", "JDOE"})
	slices.Sort(got)
	if err != nil || !slices.Equal(got, []string{"bob", "jdoe"}) {
		t.Errorf("got %v, %v", got, err)
	}
	// Another case than the events have, in any alphabet, except for a name too short to tell.
	if err := repo.InsertBatch(ctx, []Record{{Timestamp: now, UserName: "KWalker", Message: "c"}, {Timestamp: now, UserName: "ÉMILIE", Message: "d"},
		{Timestamp: now, UserName: "Al", Message: "e"}, {Timestamp: now, UserName: "Zoe\u0301", Message: "g"}, {Timestamp: now, UserName: "Ян", Message: "h"}, {Timestamp: now, UserName: "kwalker2", Message: "f"}}); err != nil {
		t.Fatal(err)
	}
	got, err = repo.KnownUsers(ctx, []string{"kwalker", "Émilie", "émilie", "al", "zo\u00e9", "ян"})
	slices.Sort(got)
	if err != nil || !slices.Equal(got, []string{"KWalker", "Zoe\u0301", "ÉMILIE", "Ян"}) {
		t.Errorf("in another case: %v, %v", got, err)
	}
	r, err := db.days.span(0, 0)[0].reader()
	if err != nil {
		t.Fatal(err)
	}
	var a, b, c int
	var plan string
	if err := r.QueryRow(`EXPLAIN QUERY PLAN SELECT DISTINCT user_name FROM events WHERE user_name IN (?,?)`, "a", "b").Scan(&a, &b, &c, &plan); err != nil || !strings.Contains(plan, "idx_events_user") {
		t.Errorf("plan %q, %v", plan, err)
	}
}

// A day with very many events and names is still quick: one index seek for each name.
func BenchmarkEachUser(b *testing.B) {
	db, err := Open(context.Background(), Options{Path: filepath.Join(b.TempDir(), "siemlite.db")})
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UnixMilli()
	recs := make([]Record, 100_000)
	for i := range recs {
		recs[i] = Record{Timestamp: now, UserName: fmt.Sprintf("user-%d", i%10_000), Message: "m"}
	}
	if err := NewRepository(db).InsertBatch(context.Background(), recs); err != nil {
		b.Fatal(err)
	}
	r, err := db.days.span(0, 0)[0].reader()
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		n := 0
		if err := eachUser(context.Background(), r, func(string) { n++ }); err != nil || n != 10_000 {
			b.Fatal(n, err)
		}
	}
}

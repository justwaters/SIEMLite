package storage

import (
	"context"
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

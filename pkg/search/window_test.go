package search

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"siemlite/pkg/storage"
)

// A page deeper than MaxWindow is refused with a clear 400-type error, however large the
// offset (a huge offset costs memory linear in the stored events, a near-maximum one overflows
// offset+limit), and the deepest allowed page still works.
func TestSearchOffsetWindow(t *testing.T) {
	e, repo := setup(t)
	ctx := context.Background()
	now := time.Now().UnixMilli()
	var recs []storage.Record
	for i := range 20 {
		recs = append(recs, storage.Record{Timestamp: now - int64(i), Message: "hello", RawData: "hello"})
	}
	if err := repo.InsertBatch(ctx, recs); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ offset, limit int }{
		{1_000_000_000, 1}, {math.MaxInt, 1}, {math.MaxInt - 5, 100}, {MaxWindow, 1}, {MaxWindow - 99, 100},
	} {
		var bad *InvalidQueryError
		if _, err := e.Search(ctx, Query{Text: "hello", Offset: c.offset, Limit: c.limit}); !errors.As(err, &bad) {
			t.Errorf("offset %d limit %d: err = %v, want an InvalidQueryError", c.offset, c.limit, err)
		}
	}
	res, err := e.Search(ctx, Query{Text: "hello", Offset: MaxWindow - 100, Limit: 100})
	if err != nil || len(res.Events) != 0 {
		t.Errorf("deepest page: %v, %v", res, err)
	}
	res, err = e.Search(ctx, Query{Offset: 5, Limit: 10})
	if err != nil || len(res.Events) != 10 {
		t.Errorf("a normal page: %v, %v", res, err)
	}
}

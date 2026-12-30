package storage

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A day file SIEMLite was stopped while making (empty, or with no tables yet) doesn't stop it starting:
// the file is finished and takes events. The same goes for the main database.
func TestUnfinishedFilesAreFinishedAtStart(t *testing.T) {
	bg := context.Background()
	path := filepath.Join(t.TempDir(), "siemlite.db")
	cancelled, cancel := context.WithCancel(bg)
	cancel()
	if db, err := Open(cancelled, Options{Path: path}); err == nil {
		db.Close()
		t.Fatal("opened with a cancelled context")
	}
	db, err := Open(bg, Options{Path: path})
	if err != nil {
		t.Fatalf("main database left unfinished: %v", err)
	}
	now := time.Now().UnixMilli()
	rec := Record{Timestamp: now, CategoryUID: 3, ClassUID: 3002, SeverityID: 3, Message: "hello"}
	// Stopped between numbering the events and storing them, as at shutdown.
	ctx, stop := context.WithCancel(bg)
	db.days.afterAllocate = stop
	if err := NewRepository(db).InsertBatch(ctx, []Record{rec}); err == nil {
		t.Fatal("stored with a cancelled context")
	}
	db.Close()
	// And one with a header but no tables.
	old := filepath.Join(EventsDir(path), "2020-01-02.db")
	if err := os.WriteFile(old, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := openPool(dayDSN(old, false), 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`CREATE TABLE x (a); DROP TABLE x`); err != nil {
		t.Fatal(err)
	}
	d.Close()

	db, err = Open(bg, Options{Path: path})
	if err != nil {
		t.Fatalf("an unfinished day file stopped the start: %v", err)
	}
	defer db.Close()
	repo := NewRepository(db)
	earlier := rec
	earlier.Timestamp = time.Date(2020, 1, 2, 12, 0, 0, 0, time.UTC).UnixMilli()
	if err := repo.InsertBatch(bg, []Record{rec, earlier}); err != nil {
		t.Fatal(err)
	}
	if got, err := repo.Search(bg, Filter{Limit: 10, Match: "hello"}); err != nil || len(got) != 2 {
		t.Errorf("found %d events, err %v", len(got), err)
	}
}

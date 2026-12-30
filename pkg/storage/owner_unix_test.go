//go:build unix

package storage

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Run as root (sudo siemlite ...), what SIEMLite makes in the data folder gets the folder's owner, so
// the service's user can open it. Existing files keep theirs, and nothing is done when not root.
func TestFilesMadeAsRootGetTheFoldersOwner(t *testing.T) {
	oldEuid, oldChown := geteuid, chown
	t.Cleanup(func() { geteuid, chown = oldEuid, oldChown })
	var made []string
	chown = func(f *os.File, uid, gid int) error {
		wantUID, wantGID, _ := folderOwner(filepath.Dir(f.Name()))
		if uid != wantUID || gid != wantGID {
			t.Errorf("%s given to %d:%d, want %d:%d", f.Name(), uid, gid, wantUID, wantGID)
		}
		made = append(made, filepath.Base(f.Name()))
		return nil
	}
	run := func(euid int, path string) []string {
		t.Helper()
		geteuid, made = func() int { return euid }, nil
		db, err := Open(context.Background(), Options{Path: path})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if err := NewRepository(db).InsertBatch(context.Background(), []Record{{Timestamp: time.Date(2024, 5, 6, 7, 0, 0, 0, time.UTC).UnixMilli(), CategoryUID: 3, ClassUID: 3002, SeverityID: 3, Message: "x"}}); err != nil {
			t.Fatal(err)
		}
		return made
	}
	path := filepath.Join(t.TempDir(), "siemlite.db")
	if got, want := run(0, path), []string{"siemlite.db", filepath.Base(EventsDir(path)), "2024-05-06.db"}; !slices.Equal(got, want) {
		t.Errorf("as root: %v, want %v", got, want)
	}
	if got := run(0, path); len(got) != 0 {
		t.Errorf("files that were there: %v", got)
	}
	if got := run(501, filepath.Join(t.TempDir(), "siemlite.db")); len(got) != 0 {
		t.Errorf("not root: %v", got)
	}
}

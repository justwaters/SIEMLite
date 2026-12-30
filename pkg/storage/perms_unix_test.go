//go:build unix

package storage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Whatever the process umask is (022 for most services outside systemd), the database, its
// -wal and -shm files and every day's events file are readable by the owner only.
func TestDatabaseFilesAreOwnerOnly(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "siemlite.db")
	// A database an older version made, readable by everyone, is tightened too.
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := Open(ctx, Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	repo := NewRepository(db)
	now := time.Now().UnixMilli()
	if err := repo.InsertBatch(ctx, []Record{
		{Timestamp: now, CategoryUID: 6, ClassUID: 6003, SeverityID: 1, RawData: "today"},
		{Timestamp: now - 3*24*3600*1000, CategoryUID: 6, ClassUID: 6003, SeverityID: 1, RawData: "earlier"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Search(ctx, Filter{Limit: 10}); err != nil {
		t.Fatal(err)
	}
	var files []string
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	var dayFiles, sidecars int
	for _, p := range files {
		if info, err := os.Stat(p); err == nil && info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s is %v", p, info.Mode().Perm())
		}
		if strings.HasPrefix(filepath.Base(p), "20") && strings.HasSuffix(p, ".db") {
			dayFiles++
		}
		if strings.HasSuffix(p, "-wal") || strings.HasSuffix(p, "-shm") {
			sidecars++
		}
	}
	if dayFiles < 2 || sidecars < 2 {
		t.Errorf("expected day files and -wal/-shm files to check, found %v", files)
	}
}

package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"siemlite/pkg/storage"
)

type env struct {
	t    *testing.T
	dir  string
	path string
	db   *storage.DB
	repo *storage.Repository
	m    *Manager
	now  time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, dir: t.TempDir(), now: time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)}
	e.path = filepath.Join(e.dir, "siemlite.db")
	e.open()
	return e
}

func (e *env) open() {
	e.t.Helper()
	db, err := storage.Open(context.Background(), storage.Options{Path: e.path})
	if err != nil {
		e.t.Fatal(err)
	}
	e.db, e.repo = db, storage.NewRepository(db)
	m, err := New(filepath.Join(e.dir, "backups"), db, e.repo, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	m.now = func() time.Time { return e.now }
	e.m = m
}

func (e *env) addEvent(text string) {
	e.t.Helper()
	if err := e.repo.InsertBatch(context.Background(), []storage.Record{{Timestamp: 1, CategoryUID: 6, ClassUID: 6003, SeverityID: 1, RawData: text}}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) events() []string {
	recs, err := e.repo.Search(context.Background(), storage.Filter{Limit: 100})
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, r := range recs {
		out = append(out, r.RawData)
	}
	return out
}

func TestCreateRestoreRoundTrip(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.addEvent("before")
	b, err := e.m.Create(ctx, Manual)
	if err != nil {
		t.Fatal(err)
	}
	if b.Kind != Manual || b.Size == 0 || !strings.HasSuffix(b.Name, "-manual.tar.gz") {
		t.Errorf("backup = %+v", b)
	}
	e.addEvent("after")

	e.now = e.now.Add(time.Minute)
	safety, err := e.m.StageRestore(ctx, b.Name)
	if err != nil {
		t.Fatal(err)
	}
	if safety.Kind != BeforeRestore {
		t.Errorf("safety backup = %+v", safety)
	}
	// Nothing changes until the restart applies the restore.
	if got := e.events(); len(got) != 2 {
		t.Errorf("events before restart = %v", got)
	}
	e.db.Close()
	applied, err := ApplyPendingRestore(e.path, nil)
	if err != nil || applied == nil || applied.Backup != b.Name || applied.SavedAs != safety.Name {
		t.Fatalf("apply = %+v, %v", applied, err)
	}
	e.open()
	defer e.db.Close()
	if got := e.events(); len(got) != 1 || got[0] != "before" {
		t.Errorf("events after restore = %v", got)
	}
	// The safety backup still has both events: the restore can be undone.
	list, _ := e.m.List()
	if len(list) != 2 || list[0].Kind != BeforeRestore {
		t.Errorf("list = %+v", list)
	}
	if applied, _ := ApplyPendingRestore(e.path, nil); applied != nil {
		t.Error("restore applied twice")
	}
}

func TestUploadChecksFiles(t *testing.T) {
	e := newEnv(t)
	defer e.db.Close()
	ctx := context.Background()
	e.addEvent("x")
	b, _ := e.m.Create(ctx, Manual)
	f, _ := e.m.Open(b.Name)
	gz, _ := readAll(f)

	if up, err := e.m.Upload(ctx, bytes.NewReader(gz)); err != nil || up.Kind != Uploaded {
		t.Errorf("upload gzip backup = %+v, %v", up, err)
	}
	// A plain .db file is accepted too.
	if err := e.db.SnapshotTo(ctx, filepath.Join(e.dir, "snap")); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(e.dir, "snap", storage.MainFile)
	raw, _ := os.ReadFile(plain)
	e.now = e.now.Add(time.Second)
	if _, err := e.m.Upload(ctx, bytes.NewReader(raw)); err != nil {
		t.Errorf("upload plain db: %v", err)
	}
	if _, err := e.m.Upload(ctx, strings.NewReader("not a database at all")); err == nil {
		t.Error("junk accepted")
	}
	// A backup from a newer SIEMLite is refused.
	_ = e.db.SnapshotTo(ctx, filepath.Join(e.dir, "snap2"))
	newer := filepath.Join(e.dir, "snap2", storage.MainFile)
	nd, _ := sql.Open("sqlite", newer)
	nd.Exec(`PRAGMA user_version = 999`)
	nd.Close()
	raw, _ = os.ReadFile(newer)
	if _, err := e.m.Upload(ctx, bytes.NewReader(raw)); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Errorf("newer backup: %v", err)
	}
	list, _ := e.m.List()
	if len(list) != 3 {
		t.Errorf("rejected uploads left files: %+v", list)
	}
}

func TestNamesAndDelete(t *testing.T) {
	e := newEnv(t)
	defer e.db.Close()
	b, _ := e.m.Create(context.Background(), Manual)
	for _, bad := range []string{"../siemlite.db", "siemlite.db", "", "siemlite-20261003-120000-manual.db.gz/../../x"} {
		if err := e.m.Delete(bad); err != ErrNotFound {
			t.Errorf("Delete(%q) = %v", bad, err)
		}
	}
	// Two backups in the same second get distinct names.
	b2, _ := e.m.Create(context.Background(), Manual)
	if b2.Name == b.Name {
		t.Error("duplicate backup name")
	}
	if err := e.m.Delete(b.Name); err != nil {
		t.Fatal(err)
	}
	if list, _ := e.m.List(); len(list) != 1 {
		t.Errorf("after delete: %+v", list)
	}
}

func TestScheduleAndPrune(t *testing.T) {
	e := newEnv(t)
	defer e.db.Close()
	ctx := context.Background()
	if e.m.Due(ctx) {
		t.Error("due while automatic backups are off")
	}
	if err := e.m.SetSettings(ctx, Settings{IntervalHours: 5, Keep: 2}); err == nil {
		t.Error("odd interval accepted")
	}
	if err := e.m.SetSettings(ctx, Settings{IntervalHours: 24, Keep: 2}); err != nil {
		t.Fatal(err)
	}
	if !e.m.Due(ctx) {
		t.Error("not due with no automatic backups yet")
	}
	e.m.Create(ctx, Manual)
	for i := 0; i < 4; i++ {
		if _, err := e.m.Create(ctx, Automatic); err != nil {
			t.Fatal(err)
		}
		if e.m.Due(ctx) {
			t.Errorf("due right after a backup")
		}
		e.now = e.now.Add(25 * time.Hour)
		if !e.m.Due(ctx) {
			t.Errorf("not due a day later")
		}
	}
	list, _ := e.m.List()
	auto, manual := 0, 0
	for _, b := range list {
		switch b.Kind {
		case Automatic:
			auto++
		case Manual:
			manual++
		}
	}
	if auto != 2 || manual != 1 {
		t.Errorf("after pruning: %d automatic, %d manual (want 2, 1)", auto, manual)
	}
}

func readAll(f *os.File) ([]byte, error) {
	defer f.Close()
	var buf bytes.Buffer
	_, err := buf.ReadFrom(f)
	return buf.Bytes(), err
}

// A backup from before day files (one gzipped database with its events in
// it) restores, and its events are moved into day files on start.
func TestRestoreOldFormat(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.addEvent("current")
	// Make an old-style backup: the main database with an event in its own
	// events table, gzipped and named .db.gz.
	snap := filepath.Join(e.dir, "old")
	if err := e.db.SnapshotTo(ctx, snap); err != nil {
		t.Fatal(err)
	}
	old, _ := sql.Open("sqlite", filepath.Join(snap, storage.MainFile))
	if _, err := old.Exec(`INSERT INTO events (timestamp, category_uid, class_uid, severity_id, raw_data) VALUES (86400000 * 20000, 6, 6003, 1, 'from the old backup')`); err != nil {
		t.Fatal(err)
	}
	old.Close()
	raw, _ := os.ReadFile(filepath.Join(snap, storage.MainFile))
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(raw)
	zw.Close()
	name := "siemlite-20261001-000000-manual.db.gz"
	if err := os.WriteFile(filepath.Join(e.m.Dir(), name), gz.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := e.m.StageRestore(ctx, name); err != nil {
		t.Fatal(err)
	}
	e.db.Close()
	if _, err := ApplyPendingRestore(e.path, nil); err != nil {
		t.Fatal(err)
	}
	e.open()
	defer e.db.Close()
	if !e.db.MovingEvents() {
		t.Error("the old backup's events aren't waiting to be moved")
	}
	if got := e.events(); len(got) != 1 || got[0] != "from the old backup" {
		t.Errorf("events before moving = %v", got)
	}
	if err := e.db.MoveLegacyEvents(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if got, days := e.events(), e.db.Days(); len(got) != 1 || got[0] != "from the old backup" || len(days) != 1 || days[0] != "2024-10-04" {
		t.Errorf("events after moving = %v in days %v", got, days)
	}
}

// An archive can only hold the expected files: nothing in it can be written
// outside the folder it is unpacked into.
func TestArchiveRejectsOtherNames(t *testing.T) {
	e := newEnv(t)
	defer e.db.Close()
	ctx := context.Background()
	if err := e.db.SnapshotTo(ctx, filepath.Join(e.dir, "s")); err != nil {
		t.Fatal(err)
	}
	main, _ := os.ReadFile(filepath.Join(e.dir, "s", storage.MainFile))
	for _, bad := range []string{"../escape.db", "events/../../escape.db", "/etc/x", "events/notaday.db", "other.txt"} {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(zw)
		for _, n := range []string{storage.MainFile, bad} {
			tw.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: int64(len(main)), Typeflag: tar.TypeReg})
			tw.Write(main)
		}
		tw.Close()
		zw.Close()
		if _, err := e.m.Upload(ctx, &buf); err == nil || !strings.Contains(err.Error(), "unexpected") {
			t.Errorf("archive with %q: %v", bad, err)
		}
	}
	if _, err := os.Stat(filepath.Join(e.dir, "escape.db")); err == nil {
		t.Error("a file was written outside the backups folder")
	}
}

// TestRestoreEndsEverySession: a backup holds the sessions open when it was made. Restoring it must not bring them back
// (one may have been ended since, by signing out, a password change or deleting the account): everyone signs in again.
// Agent and source tokens are credentials an admin made, not sessions, so they are kept.
func TestRestoreEndsEverySession(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	uid, err := e.repo.CreateUser(ctx, "alice", "hash", "standard", 1)
	if err != nil {
		t.Fatal(err)
	}
	far := e.now.Add(24 * time.Hour).UnixMilli()
	if err := e.repo.CreateSession(ctx, "alice-session", uid, 1, far); err != nil {
		t.Fatal(err)
	}
	if _, err := e.repo.CreateAgentToken(ctx, "triage", "read", "agent-hash", "root", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := e.repo.CreateTokenSource(ctx, "web", "source-hash", nil, false, 1); err != nil {
		t.Fatal(err)
	}
	b, err := e.m.Create(ctx, Manual)
	if err != nil {
		t.Fatal(err)
	}
	// Alice signs out after the backup was made.
	if err := e.repo.DeleteSession(ctx, "alice-session"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.StageRestore(ctx, b.Name); err != nil {
		t.Fatal(err)
	}
	e.db.Close()
	if _, err := ApplyPendingRestore(e.path, nil); err != nil {
		t.Fatal(err)
	}
	e.open()
	defer e.db.Close()
	if u, err := e.repo.FindSession(ctx, "alice-session", e.now.UnixMilli()); err == nil {
		t.Errorf("a session ended before the restore works again, for %s", u.Username)
	}
	var n int
	if err := e.db.Write.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d sessions after a restore (%v), want none", n, err)
	}
	if tok, err := e.repo.FindAgentToken(ctx, "agent-hash"); err != nil || tok.Name != "triage" {
		t.Errorf("agent token after the restore = %+v, %v", tok, err)
	}
	if src, err := e.repo.FindActiveToken(ctx, "source-hash"); err != nil || src.Name != "web" {
		t.Errorf("source token after the restore = %+v, %v", src, err)
	}
	if u, err := e.repo.GetUser(ctx, uid); err != nil || u.Username != "alice" {
		t.Errorf("the account after the restore = %+v, %v", u, err)
	}
}

// TestApplyRestoreDropsStaleWAL: the old database's -wal/-shm are gone after a
// restore, so they can't be replayed onto the restored file, and no
// ".before-restore" leftovers remain.
func TestApplyRestoreDropsStaleWAL(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.addEvent("before")
	b, err := e.m.Create(ctx, Manual)
	if err != nil {
		t.Fatal(err)
	}
	e.addEvent("after")
	if _, err := e.m.StageRestore(ctx, b.Name); err != nil {
		t.Fatal(err)
	}
	e.db.Close()
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.WriteFile(e.path+suffix, []byte("stale wal from the old database"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ApplyPendingRestore(e.path, nil); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(e.path + suffix); !os.IsNotExist(err) {
			t.Errorf("%s of the old database survived the restore (%v)", suffix, err)
		}
	}
	left, _ := filepath.Glob(e.path + "*.before-restore")
	if more, _ := filepath.Glob(storage.EventsDir(e.path) + "*.before-restore"); len(left)+len(more) > 0 {
		t.Errorf("old files left behind: %v %v", left, more)
	}
	e.open()
	defer e.db.Close()
	if got := e.events(); len(got) != 1 || got[0] != "before" {
		t.Errorf("events after restore = %v", got)
	}
}

// TestBadStagedRestoreLeavesLiveDatabaseAlone: a staged snapshot that fails
// its check is set aside, and the live database, with its WAL, is untouched.
func TestBadStagedRestoreLeavesLiveDatabaseAlone(t *testing.T) {
	e := newEnv(t)
	e.addEvent("live")
	e.db.Close()
	before, err := os.ReadFile(e.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.path+"-wal", []byte("live wal"), 0o600); err != nil {
		t.Fatal(err)
	}
	pending := PendingPath(e.path)
	if err := os.MkdirAll(pending, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pending, storage.MainFile), []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	applied, err := ApplyPendingRestore(e.path, nil)
	if err == nil || applied != nil {
		t.Fatalf("apply = %+v, %v; want an error", applied, err)
	}
	after, _ := os.ReadFile(e.path)
	if !bytes.Equal(before, after) {
		t.Error("live database changed by a rejected restore")
	}
	if w, _ := os.ReadFile(e.path + "-wal"); string(w) != "live wal" {
		t.Error("live WAL removed by a rejected restore")
	}
	if _, err := os.Stat(pending + ".rejected"); err != nil {
		t.Error("rejected snapshot not set aside:", err)
	}
}

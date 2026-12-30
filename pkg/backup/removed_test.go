package backup

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"siemlite/pkg/storage"
)

const jane = "oid-jane"

func (e *env) microsoft(oid, name, role string) int64 {
	e.t.Helper()
	id, err := e.repo.CreateExternalUser(context.Background(), "entra", oid, name, role, 1)
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *env) remove(id int64) {
	e.t.Helper()
	if err := e.repo.DeleteUserByID(context.Background(), id, "root"); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) backup() Backup {
	e.t.Helper()
	b, err := e.m.Create(context.Background(), Manual)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

func (e *env) stage(b Backup) {
	e.t.Helper()
	if _, err := e.m.StageRestore(context.Background(), b.Name); err != nil {
		e.t.Fatal(err)
	}
	e.db.Close()
}

func (e *env) restore(b Backup) *RestoreInfo {
	e.t.Helper()
	e.stage(b)
	return e.apply()
}

func (e *env) apply() *RestoreInfo {
	e.t.Helper()
	info, err := ApplyPendingRestore(e.path, nil)
	if err != nil || info == nil {
		e.t.Fatalf("apply = %+v, %v", info, err)
	}
	e.open()
	e.t.Cleanup(func() { e.db.Close() })
	return info
}

// stillOut checks that the person has no account and can't get a new one.
func (e *env) stillOut(oid string) {
	e.t.Helper()
	ctx := context.Background()
	if u, err := e.repo.FindExternalUser(ctx, "entra", oid); !errors.Is(err, storage.ErrUserNotFound) {
		e.t.Errorf("a removed person has an account after the restore: %+v, %v", u, err)
	}
	if _, err := e.repo.CreateExternalUser(ctx, "entra", oid, "back@example.com", "standard", 1); !errors.Is(err, storage.ErrAccountRemoved) {
		e.t.Errorf("a removed person signing in after the restore = %v, want refused", err)
	}
}

func alter(t *testing.T, path string, stmts ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// TestRestoreKeepsRemovedPeopleOut: someone removed after the backup was made stays out once it is restored, whether or
// not it holds their account.
func TestRestoreKeepsRemovedPeopleOut(t *testing.T) {
	e := newEnv(t)
	e.repo.CreateUser(context.Background(), "root", "h", "admin", 1)
	inIt := e.microsoft(jane, "jane@example.com", "standard")
	b := e.backup()
	after := e.microsoft("oid-ann", "ann@example.com", "standard")
	e.remove(inIt)
	e.remove(after)
	info := e.restore(b)
	e.stillOut(jane)
	e.stillOut("oid-ann")
	if !slices.Equal(info.RemovedAgain, []string{"jane@example.com"}) || info.NoAdmin || info.RemovalsUnread != "" {
		t.Errorf("info = %+v", info)
	}
	if l, err := e.repo.ListRemovedAccounts(context.Background()); err != nil || len(l) != 2 || l[0].RemovedBy != "root" {
		t.Errorf("listed after the restore = %+v, %v", l, err)
	}
}

// TestRestoreKeepsPeopleAllowedAgain: the backup lists someone as removed, and they were allowed since: they stay allowed.
// Someone only the backup knows about (a restore onto a new server) stays removed.
func TestRestoreKeepsPeopleAllowedAgain(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.repo.CreateUser(ctx, "root", "h", "admin", 1)
	e.remove(e.microsoft(jane, "jane@example.com", "standard"))
	b := e.backup()
	l, _ := e.repo.ListRemovedAccounts(ctx)
	if _, err := e.repo.AllowRemovedAccount(ctx, l[0].ID); err != nil {
		t.Fatal(err)
	}
	fresh := restoreInto(t, e, b)
	defer fresh.db.Close()
	fresh.stillOut(jane)

	e.restore(b)
	if l, _ := e.repo.ListRemovedAccounts(ctx); len(l) != 0 {
		t.Errorf("someone allowed again is listed as removed after the restore: %+v", l)
	}
	// Signed in again, the account in a backup made then is kept.
	id := e.microsoft(jane, "jane@example.com", "standard")
	if info := e.restore(e.backup()); len(info.RemovedAgain) != 0 {
		t.Errorf("someone allowed again lost their account in a restore: %+v", info)
	}
	// Removed once more, she is out again.
	e.remove(id)
	e.stillOut(jane)
}

// TestRestoreDeletesRemovedAdmins: removed people stay out even if they are the backup's only enabled admins, and the
// restored database then says it needs an admin; not if it has another.
func TestRestoreDeletesRemovedAdmins(t *testing.T) {
	for _, other := range []bool{false, true} {
		ctx := context.Background()
		e := newEnv(t)
		if other {
			e.repo.CreateUser(ctx, "boss", "h", "admin", 1)
		}
		a, b := e.microsoft(jane, "jane@example.com", "admin"), e.microsoft("oid-ann", "ann@example.com", "admin")
		if err := e.repo.SetUserDisabled(ctx, e.microsoft("oid-off", "off@example.com", "admin"), true); err != nil {
			t.Fatal(err)
		}
		old := e.backup()
		e.repo.CreateUser(ctx, "root", "h", "admin", 1)
		e.remove(a)
		e.remove(b)
		info := e.restore(old)
		e.stillOut(jane)
		e.stillOut("oid-ann")
		if info.NoAdmin == other || len(info.RemovedAgain) != 2 {
			t.Errorf("another admin %v: info = %+v", other, info)
		}
		if l, _ := e.repo.ListRemovedAccounts(ctx); len(l) != 2 {
			t.Errorf("listed as removed = %+v, want both", l)
		}
		if v, err := e.repo.Setting(ctx, storage.NeedsAdminKey, ""); err != nil || (v == storage.NeedsAdmin) == other {
			t.Errorf("another admin %v: the needs-an-admin setting = %q, %v", other, v, err)
		}
	}
}

// TestRestoreOldBackupKeepsRemovedPeopleOut: a backup from before removed accounts were remembered.
func TestRestoreOldBackupKeepsRemovedPeopleOut(t *testing.T) {
	for _, c := range []struct {
		name  string
		stmts []string
		again int
	}{
		{"v29", []string{`DROP TABLE removed_accounts`, `PRAGMA user_version = 29`}, 1},
		{"no Microsoft accounts yet", []string{`DROP TABLE removed_accounts`, `DELETE FROM users WHERE auth_provider <> 'local'`,
			`DROP INDEX idx_users_external`, `ALTER TABLE users DROP COLUMN external_id`}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.repo.CreateUser(context.Background(), "root", "h", "admin", 1)
			id := e.microsoft(jane, "jane@example.com", "standard")
			b := e.backup()
			e.remove(id)
			e.stage(b)
			main := filepath.Join(PendingPath(e.path), storage.MainFile)
			alter(t, main, c.stmts...)
			if c.again == 0 { // too partial a downgrade to open: look at the file itself
				info, err := ApplyPendingRestore(e.path, nil)
				if err != nil || len(info.RemovedAgain) != 0 {
					t.Fatalf("apply = %+v, %v", info, err)
				}
				if l, err := storage.ReadRemovedAccounts(context.Background(), e.path); err != nil || len(l) != 1 || l[0].ExternalID != jane {
					t.Errorf("carried = %+v, %v", l, err)
				}
				return
			}
			if info := e.apply(); len(info.RemovedAgain) != c.again {
				t.Errorf("info = %+v", info)
			}
			e.stillOut(jane)
		})
	}
}

// TestRestoreWhenTheLiveListCantBeRead: a live database that is damaged, or too old to have the list, doesn't stop a
// restore, and the backup's own list is kept.
func TestRestoreWhenTheLiveListCantBeRead(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, path string){
		"damaged": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(strings.Repeat("not a database", 100)), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"before v30": func(t *testing.T, path string) {
			alter(t, path, `DROP TABLE removed_accounts`, `PRAGMA user_version = 29`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.repo.CreateUser(context.Background(), "root", "h", "admin", 1)
			e.remove(e.microsoft(jane, "jane@example.com", "standard"))
			e.stage(e.backup())
			spoil(t, e.path)
			if info := e.apply(); info.RemovalsUnread == "" {
				t.Errorf("info = %+v, want why the list wasn't read", info)
			}
			e.stillOut(jane)
		})
	}
}

// TestInterruptedRestoreKeepsRemovals: a removal that is still only in the live database's WAL (SIEMLite was killed) is
// carried; and at whichever step a restore fails or is cut off, trying again still keeps the person out.
func TestInterruptedRestoreKeepsRemovals(t *testing.T) {
	e := newEnv(t)
	e.repo.CreateUser(context.Background(), "root", "h", "admin", 1)
	id := e.microsoft(jane, "jane@example.com", "standard")
	b := e.backup()
	if _, err := e.m.StageRestore(context.Background(), b.Name); err != nil {
		t.Fatal(err)
	}
	e.remove(id) // after staging, before the restart
	saved := map[string][]byte{}
	for _, s := range []string{"", "-wal"} {
		data, err := os.ReadFile(e.path + s)
		if err != nil {
			t.Fatal(err)
		}
		saved[s] = data
	}
	if len(saved["-wal"]) == 0 {
		t.Fatal("nothing is in the WAL, so this tests nothing")
	}
	e.db.Close()
	os.Remove(e.path + "-shm")
	for s, data := range saved {
		if err := os.WriteFile(e.path+s, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// The swap fails: the main file can't be moved aside over a folder that can't be emptied.
	block := e.path + ".before-restore"
	if err := os.MkdirAll(filepath.Join(block, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(block, "x", "f"), nil, 0o600)
	os.Chmod(filepath.Join(block, "x"), 0o500)
	if info, err := ApplyPendingRestore(e.path, nil); err == nil {
		t.Skipf("the swap couldn't be made to fail here (%+v)", info)
	}
	os.Chmod(filepath.Join(block, "x"), 0o700)
	for s, data := range saved { // the live database is as it was
		if now, _ := os.ReadFile(e.path + s); !slices.Equal(now, data) {
			t.Errorf("the live database's %q file changed in a failed restore", s)
		}
	}

	// Cut off just after the live database was moved aside: there is nothing left to read the list from.
	for _, s := range []string{"", "-wal", "-shm"} {
		os.Remove(e.path + s)
	}
	e.apply()
	e.stillOut(jane)
}

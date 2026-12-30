package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"siemlite/pkg/auth"
	"siemlite/pkg/backup"
	"siemlite/pkg/storage"
)

func TestFlagsFromEnv(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	city := fs.String("geoip-city", "", "")
	days := fs.Int("retention-days", 30, "")
	verbose := fs.Bool("verbose", true, "")
	var feeds feedFlag
	fs.Var(&feeds, "intel-feed", "")

	t.Setenv("SIEMLITE_GEOIP_CITY", "/geoip/City.mmdb")
	t.Setenv("SIEMLITE_RETENTION_DAYS", "90")
	t.Setenv("SIEMLITE_VERBOSE", "false")
	t.Setenv("SIEMLITE_INTEL_FEED", "a=https://a.example/list\n  b=https://b.example/list")
	if err := flagsFromEnv(fs); err != nil {
		t.Fatal(err)
	}
	if err := fs.Parse([]string{"-retention-days", "7"}); err != nil {
		t.Fatal(err)
	}
	if *city != "/geoip/City.mmdb" || *days != 7 || *verbose || len(feeds) != 2 || feeds[1].Name != "b" {
		t.Errorf("city=%q days=%d verbose=%v feeds=%+v", *city, *days, *verbose, feeds)
	}

	t.Setenv("SIEMLITE_RETENTION_DAYS", "lots")
	if err := flagsFromEnv(fs); err == nil {
		t.Error("bad value accepted")
	}
}

func TestKeysEnableDisableDelete(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "t.db")
	db, repo, err := openForCLI(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	id, token, err := auth.CreateKey(ctx, repo, "app", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	syslog, _ := repo.BuiltinSource(ctx, storage.SourceSyslog)
	db.Close()

	keys := func(cmd string, sid int64) error {
		return runKeys([]string{cmd, "-db", dbPath, "-id", strconv.FormatInt(sid, 10)})
	}
	state := func() (enabled bool, found bool) {
		db, repo, err := openForCLI(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		_, err = repo.FindActiveToken(ctx, auth.HashKey(token))
		return err == nil, err == nil || !errors.Is(err, storage.ErrSourceNotFound)
	}

	for _, cmd := range []string{"disable", "revoke"} { // revoke is the old name for disable
		if err := keys("enable", id); err != nil {
			t.Fatal(err)
		}
		if on, _ := state(); !on {
			t.Fatal("enable didn't accept the token")
		}
		if err := keys(cmd, id); err != nil {
			t.Fatal(err)
		}
		if on, _ := state(); on {
			t.Fatalf("%s left the token working", cmd)
		}
	}
	if err := keys("enable", syslog.ID); err == nil || !strings.Contains(err.Error(), "built-in") {
		t.Errorf("enable built-in = %v", err)
	}
	if err := keys("delete", syslog.ID); err == nil {
		t.Error("deleted a built-in source")
	}
	if err := keys("delete", 9999); err == nil {
		t.Error("deleted a missing source")
	}
	if err := keys("delete", id); err != nil {
		t.Fatal(err)
	}
	if err := keys("enable", id); err == nil {
		t.Error("enabled a deleted source")
	}

	// Each change is in the INTERNAL log.
	db, repo, err = openForCLI(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	recs, err := repo.Search(ctx, storage.Filter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, r := range recs {
		for _, a := range []string{"source.enable", "source.disable", "source.delete"} {
			if strings.Contains(string(r.Fields), `"action":"`+a+`"`) {
				seen[a]++
			}
		}
	}
	if seen["source.enable"] != 2 || seen["source.disable"] != 2 || seen["source.delete"] != 1 {
		t.Errorf("audit events = %v", seen)
	}
}

// TestSigninReset: the way back in when no one can sign in to lift the
// restrictions.
func TestSigninReset(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "t.db")
	db, repo, err := openForCLI(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.SaveSigninSettings(context.Background(), repo, auth.SigninSettings{AdminLocalOnly: true, EntraOnly: true}); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := runSignin([]string{"show", "-db", dbPath}); err != nil {
		t.Fatal(err)
	}
	if err := runSignin([]string{"reset", "-db", dbPath}); err != nil {
		t.Fatal(err)
	}
	db, repo, err = openForCLI(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if st, err := auth.LoadSigninSettings(context.Background(), repo); err != nil || st != (auth.SigninSettings{}) {
		t.Errorf("after reset = %+v %v", st, err)
	}
	if runSignin(nil) == nil || runSignin([]string{"bogus"}) == nil {
		t.Error("bad usage accepted")
	}
}

// TestUsersDeleteSaysMicrosoftAccountsAreBlocked: deleting a Microsoft account from the command line says, there and in
// the audit log, that the person can't sign in again; deleting a local account doesn't.
func TestUsersDeleteSaysMicrosoftAccountsAreBlocked(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "t.db")
	db, repo, err := openForCLI(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	repo.CreateUser(ctx, "root", "h", "admin", 1)
	repo.CreateUser(ctx, "sam", "h", "standard", 1)
	if _, err := repo.CreateExternalUser(ctx, "entra", "oid-jane", "jane.doe@example.com", "standard", 1); err != nil {
		t.Fatal(err)
	}
	db.Close()

	del := func(name string) string {
		t.Helper()
		return captureStdout(t, func() error { return runUsers([]string{"delete", "-db", dbPath, "-username", name}) })
	}
	const blocked = "can't sign in with Microsoft again"
	if out := del("Jane.Doe@example.com"); !strings.Contains(out, blocked) || !strings.Contains(out, "Users page") {
		t.Errorf("deleting a Microsoft account printed %q", out)
	}
	if out := del("sam"); strings.Contains(out, "Microsoft") {
		t.Errorf("deleting a local account printed %q", out)
	}

	if db, repo, err = openForCLI(dbPath); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	recs, err := repo.Search(ctx, storage.Filter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	var said, deletes int
	for _, r := range recs {
		if strings.Contains(r.Message, "deleted the user") {
			deletes++
			if strings.Contains(r.Message, blocked) {
				said++
			}
		}
	}
	if deletes != 2 || said != 1 {
		t.Errorf("%d deletions in the audit log, %d saying the person is blocked; want 2 and 1", deletes, said)
	}
}

// TestRestoredEntry: the audit entry for a restore says what became of removed accounts.
func TestRestoredEntry(t *testing.T) {
	plain := restoredEntry(&backup.RestoreInfo{Backup: "b", SavedAs: "s"}, "")
	if strings.Contains(plain.Message, "emoved") || len(plain.Fields) != 3 {
		t.Errorf("a plain restore = %+v", plain)
	}
	e := restoredEntry(&backup.RestoreInfo{Backup: "b", SavedAs: "s", RemovedAgain: []string{"jane", "ann"}, NoAdmin: true, RemovalsUnread: "broken"}, "admin-2")
	for _, want := range []string{"stay removed: jane, ann", "created a new admin account, admin-2.", "couldn't be read"} {
		if !strings.Contains(e.Message, want) {
			t.Errorf("the entry doesn't say %q: %s", want, e.Message)
		}
	}
	if e.Fields["removed"] != "jane, ann" || e.Fields["new_admin"] != "admin-2" || e.Fields["removals_unread"] != "broken" {
		t.Errorf("fields = %v", e.Fields)
	}
}

// captureStdout returns what f prints.
func captureStdout(t *testing.T, f func() error) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	err = f()
	os.Stdout = stdout
	w.Close()
	out, _ := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// restoreWithoutJane backs up a database where jane, a Microsoft account, is an admin, along with the local accounts in
// users (name to role), removes her, and restores the backup, up to the database being open again.
func restoreWithoutJane(t *testing.T, users map[string]string) *storage.Repository {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "siemlite.db")
	db, repo, err := openForCLI(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for name, role := range users {
		if _, err := repo.CreateUser(ctx, name, "h", role, 1); err != nil {
			t.Fatal(err)
		}
	}
	id, err := repo.CreateExternalUser(ctx, "entra", "oid-jane", "jane.doe@example.com", "admin", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := backup.New(filepath.Join(filepath.Dir(dbPath), "backups"), db, repo, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.Create(ctx, backup.Manual)
	if err != nil {
		t.Fatal(err)
	}
	repo.CreateUser(ctx, "successor", "h", "admin", 1)
	if err := repo.DeleteUserByID(ctx, id, "successor"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.StageRestore(ctx, b.Name); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := backup.ApplyPendingRestore(dbPath, nil); err != nil {
		t.Fatal(err)
	}
	if db, repo, err = openForCLI(dbPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return repo
}

// bootstrap runs a start-up's bootstrapAdminUser and returns the admin it says a restore needed, and what it printed.
func bootstrap(t *testing.T, repo *storage.Repository) (name, out string) {
	t.Helper()
	out = captureStdout(t, func() (err error) { name, err = bootstrapAdminUser(context.Background(), repo); return err })
	return name, out
}

// checkNewAdmin checks that want was made, that the printed password signs in, and that a later start does nothing.
func checkNewAdmin(t *testing.T, repo *storage.Repository, want, name, out string) {
	t.Helper()
	ctx := context.Background()
	_, rest, _ := strings.Cut(out, "password: ")
	password, _, _ := strings.Cut(rest, "\n")
	if name != want || password == "" || !strings.Contains(out, "username: "+want+"\n") {
		t.Fatalf("new admin = %q, want %q; printed:\n%s", name, want, out)
	}
	_, u, err := auth.New(repo, nil).Login(ctx, "192.0.2.1", want, password)
	if err != nil || u.Role != auth.RoleAdmin {
		t.Errorf("signing in as the new admin = %+v, %v", u, err)
	}
	if n, err := repo.CountEnabledAdmins(ctx, storage.ProviderLocal); err != nil || n != 1 {
		t.Errorf("%d local admins, %v; want 1", n, err)
	}
	if again, out := bootstrap(t, repo); again != "" || out != "" {
		t.Errorf("the next start made %q again, printing %q", again, out)
	}
}

// TestRestoreWithoutItsOnlyAdminMakesANewOne: the backup's only admin was removed since, so they stay out and a new admin
// is made. What is needed is in the database, so it doesn't matter that the start which applied the restore was cut off.
func TestRestoreWithoutItsOnlyAdminMakesANewOne(t *testing.T) {
	auth.HashCost = 4
	ctx := context.Background()
	for _, c := range []struct {
		name, want string
		users      map[string]string
	}{
		{"no other user", "admin", nil},
		{"other users", "admin", map[string]string{"sam": "standard"}},
		{"name taken", "admin-3", map[string]string{"Admin": "standard", "admin-2": "standard"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			repo := restoreWithoutJane(t, c.users)
			name, out := bootstrap(t, repo)
			checkNewAdmin(t, repo, c.want, name, out)
			if _, err := repo.FindExternalUser(ctx, "entra", "oid-jane"); !errors.Is(err, storage.ErrUserNotFound) {
				t.Errorf("the removed admin has an account: %v", err)
			}
			if _, err := repo.CreateExternalUser(ctx, "entra", "oid-jane", "jane.doe@example.com", "admin", 1); !errors.Is(err, storage.ErrAccountRemoved) {
				t.Errorf("the removed admin signing in = %v, want refused", err)
			}
		})
	}
}

// TestInterruptedNewAdminIsFinished: a start cut off after picking the name, before or after making the account (whose
// password nobody saw), is finished by the next one, without a second account.
func TestInterruptedNewAdminIsFinished(t *testing.T) {
	auth.HashCost = 4
	ctx := context.Background()
	for _, made := range []bool{false, true} {
		repo := restoreWithoutJane(t, map[string]string{"admin": "standard"})
		if err := repo.SetSetting(ctx, storage.NeedsAdminKey, "admin-2"); err != nil {
			t.Fatal(err)
		}
		if made {
			if _, err := auth.CreateUser(ctx, repo, "admin-2", "a password nobody saw", auth.RoleAdmin); err != nil {
				t.Fatal(err)
			}
		}
		name, out := bootstrap(t, repo)
		checkNewAdmin(t, repo, "admin-2", name, out)
	}
}

// TestNoNewAdminWhenThereIsOne: none is made if the backup has another enabled admin, if one was made from the command
// line first, or at an ordinary start, even one without an admin.
func TestNoNewAdminWhenThereIsOne(t *testing.T) {
	ctx := context.Background()
	none := func(what string, repo *storage.Repository) {
		t.Helper()
		before, _ := repo.CountUsers(ctx)
		name, out := bootstrap(t, repo)
		if after, _ := repo.CountUsers(ctx); name != "" || out != "" || after != before {
			t.Errorf("%s: made %q, printing %q", what, name, out)
		}
	}
	none("another admin", restoreWithoutJane(t, map[string]string{"boss": "admin"}))
	repo := restoreWithoutJane(t, nil)
	repo.CreateUser(ctx, "byhand", "h", "admin", 1)
	none("made by hand", repo)
	db, repo, err := openForCLI(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo.CreateUser(ctx, "sam", "h", "standard", 1)
	none("an ordinary start", repo)
}

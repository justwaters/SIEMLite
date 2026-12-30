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
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout := os.Stdout
		os.Stdout = w
		err = runUsers([]string{"delete", "-db", dbPath, "-username", name})
		os.Stdout = stdout
		w.Close()
		out, _ := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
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
	plain := restoredEntry(&backup.RestoreInfo{Backup: "b", SavedAs: "s"})
	if strings.Contains(plain.Message, "emoved") || len(plain.Fields) != 3 {
		t.Errorf("a plain restore = %+v", plain)
	}
	e := restoredEntry(&backup.RestoreInfo{Backup: "b", SavedAs: "s", RemovedAgain: []string{"jane", "ann"}, KeptAdmin: "bob", RemovalsUnread: "broken"})
	for _, want := range []string{"stay removed: jane, ann", "bob had been removed, but was kept", "couldn't be read"} {
		if !strings.Contains(e.Message, want) {
			t.Errorf("the entry doesn't say %q: %s", want, e.Message)
		}
	}
	if e.Fields["removed"] != "jane, ann" || e.Fields["kept_admin"] != "bob" || e.Fields["removals_unread"] != "broken" {
		t.Errorf("fields = %v", e.Fields)
	}
}

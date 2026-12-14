package storage

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"testing"
)

// Alerts acknowledged or closed before the history existed get the one action their row
// remembers, and open ones get none; later actions add to the history in order.
func TestAlertActionsBackfillAndHistory(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "siemlite.db")
	const ts = 1_793_000_000_000
	db, err := Open(ctx, Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	repo := NewRepository(db)
	mk := func(title string) int64 {
		a, _, err := repo.RaiseManualAlert(ctx, Alert{RuleName: title, Severity: 3, Count: 1, Note: "n"}, ts)
		if err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	open, acked, closed := mk("open one"), mk("acked one"), mk("closed one")
	if _, err := repo.SetAlertStatus(ctx, acked, AlertAcknowledged, "alice", "", ts+1); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.SetAlertStatus(ctx, closed, AlertClosed, "jane.doe2", "Test traffic.", ts+2); err != nil {
		t.Fatal(err)
	}
	db.Close()

	// Back to schema 25: no history table, the alerts as they were.
	raw, err := sql.Open("sqlite", dsn(path, false))
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range append(append(slices.Clone(downgrades[28]), downgrades[25]...), `PRAGMA user_version = 25`) {
		if _, err := raw.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	raw.Close()

	db, err = Open(ctx, Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo = NewRepository(db)
	want := map[int64][]AlertAction{
		open:   {},
		acked:  {{Status: AlertAcknowledged, By: "alice", At: ts + 1}},
		closed: {{Status: AlertClosed, By: "jane.doe2", Note: "Test traffic.", At: ts + 2}},
	}
	for id, w := range want {
		_, got, err := repo.GetAlert(ctx, id)
		if err != nil || len(got) != len(w) || (len(w) == 1 && got[0] != w[0]) {
			t.Errorf("alert %d actions = %+v (%v), want %+v", id, got, err, w)
		}
	}
	// New actions add to the history, oldest first, and a reopened alert keeps what came before.
	for i, st := range []string{AlertAcknowledged, AlertClosed, AlertOpen} {
		note := ""
		if st == AlertClosed {
			note = "Done."
		}
		if _, err := repo.SetAlertStatus(ctx, acked, st, "john.doe3", note, ts+10+int64(i)); err != nil {
			t.Fatal(err)
		}
	}
	_, got, _ := repo.GetAlert(ctx, acked)
	if len(got) != 4 || got[0].By != "alice" || got[3].Status != AlertOpen || got[2].Note != "Done." {
		t.Errorf("history = %+v", got)
	}
	if _, _, err := repo.GetAlert(ctx, 99999); err != ErrAlertNotFound {
		t.Errorf("a missing alert = %v", err)
	}
}

package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"siemlite/pkg/storage"
)

// TestTakeIsAtomic: concurrent attempts can't get past the limit between
// being checked and being counted.
func TestTakeIsAtomic(t *testing.T) {
	l := newLoginLimiter(maxFailures)
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l.take("7") {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != maxFailures {
		t.Errorf("%d attempts allowed, want %d", got, maxFailures)
	}
	l.reset("7")
	if !l.take("7") {
		t.Error("still blocked after a reset")
	}
}

// TestParallelLoginsAreLimited: guesses sent at once can't all be tested
// before the first failure is counted.
func TestParallelLoginsAreLimited(t *testing.T) {
	HashCost = bcrypt.MinCost
	ctx := context.Background()
	db, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo := storage.NewRepository(db)
	a := New(repo, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, err := CreateUser(ctx, repo, "alice", "correct horse battery", RoleStandard); err != nil {
		t.Fatal(err)
	}
	var tested, refused atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := a.Login(ctx, "192.0.2.9", "alice", "wrong"); err == ErrTooManyAttempts {
				refused.Add(1)
			} else {
				tested.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := tested.Load(); got > maxFailures {
		t.Errorf("%d passwords were tested at once, the limit is %d", got, maxFailures)
	}
}

// TestOwnSignInForgivesOnlyItsOwnFailures: signing in to your own account forgives the wrong passwords this address typed
// for that account, not its guesses at other people's. Otherwise an insider could guess 9 times at colleagues, sign in as
// themselves, and go on guessing for ever without the address ever reaching its limit.
func TestOwnSignInForgivesOnlyItsOwnFailures(t *testing.T) {
	HashCost = bcrypt.MinCost
	ctx := context.Background()
	db, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo := storage.NewRepository(db)
	a := New(repo, slog.New(slog.NewTextHandler(io.Discard, nil)))
	const own = "mallory's own password"
	for _, name := range []string{"mallory", "alice"} {
		if _, err := CreateUser(ctx, repo, name, own+" for "+name, RoleStandard); err != nil {
			t.Fatal(err)
		}
	}
	const addr = "192.0.2.66"
	guesses := 0
	for round := 0; round < 5; round++ {
		for i := 0; i < maxFailures-1; i++ {
			_, _, err := a.Login(ctx, addr, "alice", fmt.Sprintf("guess %d", guesses))
			if errors.Is(err, ErrTooManyAttempts) {
				if guesses > maxFailures {
					t.Errorf("the address was locked out only after %d guesses at another account, the limit is %d", guesses, maxFailures)
				}
				return
			}
			guesses++
		}
		if _, _, err := a.Login(ctx, addr, "mallory", own+" for mallory"); err != nil && !errors.Is(err, ErrTooManyAttempts) {
			t.Fatalf("mallory's own sign-in: %v", err)
		}
	}
	t.Errorf("%d guesses at another account from one address, interleaved with signing in to its own, and never locked out", guesses)
}

// TestOwnTyposAreForgiven: someone who mistypes their own password a few times and then gets it right starts afresh.
func TestOwnTyposAreForgiven(t *testing.T) {
	HashCost = bcrypt.MinCost
	ctx := context.Background()
	db, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo := storage.NewRepository(db)
	a := New(repo, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, err := CreateUser(ctx, repo, "alice", "correct horse battery", RoleStandard); err != nil {
		t.Fatal(err)
	}
	const addr = "192.0.2.67"
	for round := 0; round < 3; round++ {
		for i := 0; i < maxFailures-1; i++ {
			if _, _, err := a.Login(ctx, addr, "Alice", "typo"); !errors.Is(err, ErrBadCredentials) {
				t.Fatalf("round %d typo %d: %v", round, i, err)
			}
		}
		if _, _, err := a.Login(ctx, addr, "alice", "correct horse battery"); err != nil {
			t.Fatalf("round %d: the right password after typos: %v", round, err)
		}
	}
}

// TestForgiveStaysInItsWindow: an attempt counted just before its address's window ended is noted, and forgiven, only
// there. It used to take a count off the next window, so another account's failures in it could be forgiven.
func TestForgiveStaysInItsWindow(t *testing.T) {
	l := newLoginLimiter(maxFailures)
	const addr = "192.0.2.68"
	old, _ := l.takeIn(addr) // mallory's own attempt, not noted yet
	l.entries[addr].first = time.Now().Add(-failureWindow - time.Second)
	next, _ := l.takeIn(addr) // a guess at alice starts a new window
	l.note(addr, next, "alice")
	l.note(addr, old, "mallory")
	l.forgive(addr, old, "mallory")
	if e := l.entries[addr]; e != next || e.count != 1 || e.on["alice"] != 1 || len(e.on) != 1 {
		t.Errorf("the new window after an old attempt was forgiven = %+v, want alice's one failure", e)
	}
	l.forgive(addr, next, "alice")
	if l.size() != 0 {
		t.Error("an attempt wasn't forgiven in its own window")
	}
}

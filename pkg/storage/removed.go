package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// removedAccountsTable is schema v30's table. It is also added to a backup from
// before v30 as it is restored (CarryRemovedAccounts), before the upgrades run
// on it, so it must stay as v30 made it: change the table with a later upgrade.
const removedAccountsTable = `CREATE TABLE IF NOT EXISTS removed_accounts (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			auth_provider TEXT NOT NULL,
			external_id   TEXT NOT NULL,
			username      TEXT NOT NULL DEFAULT '',
			display_name  TEXT NOT NULL DEFAULT '',
			removed_by    TEXT NOT NULL DEFAULT '',
			removed_at    INTEGER NOT NULL,
			allowed_at    INTEGER NOT NULL DEFAULT 0,
			UNIQUE (auth_provider, external_id)
		)`

// NeedsAdminKey is the setting that a restore leaves when deleting removed
// people's accounts left no enabled admin. It holds NeedsAdmin until the start
// that makes a new admin picks its user name, then that name until its password
// has been shown, and then "".
const (
	NeedsAdminKey = "restore_needs_admin"
	NeedsAdmin    = "yes"
)

// ErrNoRemovedAccounts means a database is from before removed accounts were
// remembered (schema v30), so it doesn't know who was removed.
var ErrNoRemovedAccounts = errors.New("the database is from before removed accounts were remembered")

// ReadRemovedAccounts reads who was removed, and who was allowed again since,
// from the main database file at path, without changing it. The file needn't be
// open or upgraded; ErrNoRemovedAccounts means it is too old to know.
func ReadRemovedAccounts(ctx context.Context, path string) ([]RemovedAccount, error) {
	conn, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	var n int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'removed_accounts'`).Scan(&n); err != nil {
		return nil, fmt.Errorf("read removed accounts: %w", err)
	}
	if n == 0 {
		return nil, ErrNoRemovedAccounts
	}
	return removedAccounts(ctx, conn, `ORDER BY id`)
}

func removedAccounts(ctx context.Context, db *sql.DB, rest string) ([]RemovedAccount, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, auth_provider, external_id, username, display_name, removed_by, removed_at, allowed_at
		FROM removed_accounts `+rest)
	if err != nil {
		return nil, fmt.Errorf("list removed accounts: %w", err)
	}
	defer rows.Close()
	out := []RemovedAccount{}
	for rows.Next() {
		var a RemovedAccount
		if err := rows.Scan(&a.ID, &a.Provider, &a.ExternalID, &a.Username, &a.DisplayName, &a.RemovedBy, &a.RemovedAt, &a.AllowedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CarryRemovedAccounts puts list (from ReadRemovedAccounts on the database being
// replaced) into the main database file at path, which nothing else may have
// open: a restore about to be put in place. What list says about a person wins
// over what the file says; people it doesn't mention are left as they are.
// Accounts the file still has for removed people are deleted, and their names
// returned, whoever they are. If that leaves no enabled admin, noAdmin is true
// and the setting NeedsAdminKey is stored in the file, so that the next start
// makes one even if it is interrupted. All of it happens or none does, and doing
// it twice changes nothing more.
func CarryRemovedAccounts(ctx context.Context, path string, list []RemovedAccount) (deleted []string, noAdmin bool, err error) {
	if len(list) == 0 {
		return nil, false, nil
	}
	conn, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(DELETE)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, removedAccountsTable); err != nil {
		return nil, false, fmt.Errorf("carry removed accounts: %w", err)
	}
	// Before v13 every account used a password, so there is none to look for.
	var external int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('users') WHERE name = 'external_id'`).Scan(&external); err != nil {
		return nil, false, fmt.Errorf("carry removed accounts: %w", err)
	}
	adminGone := false
	for _, a := range list {
		if _, err := tx.ExecContext(ctx, `INSERT INTO removed_accounts (auth_provider, external_id, username, display_name, removed_by, removed_at, allowed_at)
			VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (auth_provider, external_id) DO UPDATE SET username = excluded.username,
			display_name = excluded.display_name, removed_by = excluded.removed_by, removed_at = excluded.removed_at, allowed_at = excluded.allowed_at`,
			a.Provider, a.ExternalID, a.Username, a.DisplayName, a.RemovedBy, a.RemovedAt, a.AllowedAt); err != nil {
			return nil, false, fmt.Errorf("carry removed accounts: %w", err)
		}
		if a.AllowedAt != 0 || external == 0 {
			continue
		}
		var id int64
		var name, role string
		var disabled bool
		err := tx.QueryRowContext(ctx, `SELECT id, username, role, disabled FROM users WHERE auth_provider = ? AND external_id = ?`, a.Provider, a.ExternalID).
			Scan(&id, &name, &role, &disabled)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		} else if err != nil {
			return nil, false, fmt.Errorf("find a removed account: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id); err != nil {
			return nil, false, fmt.Errorf("delete a removed account: %w", err)
		}
		deleted = append(deleted, name)
		adminGone = adminGone || role == "admin" && !disabled
	}
	if adminGone {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0`).Scan(&n); err != nil {
			return nil, false, fmt.Errorf("count admins: %w", err)
		}
		if noAdmin = n == 0; noAdmin {
			if _, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
				NeedsAdminKey, NeedsAdmin); err != nil {
				return nil, false, fmt.Errorf("note that an admin is needed: %w", err)
			}
		}
	}
	return deleted, noAdmin, tx.Commit()
}

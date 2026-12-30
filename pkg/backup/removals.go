package backup

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"siemlite/pkg/storage"
)

// carryRemovals carries the live database's removed accounts into the staged
// one. A live database that can't be read (it may be why there is a restore)
// doesn't stop the restore: that is logged and noted in info.
func carryRemovals(live, staged string, info *RestoreInfo, log *slog.Logger) error {
	if _, err := os.Stat(live); errors.Is(err, os.ErrNotExist) {
		return nil // nothing is replaced, or an interrupted restore already carried them
	}
	list, err := storage.ReadRemovedAccounts(context.Background(), live)
	if err != nil {
		info.RemovalsUnread = err.Error()
		log.Warn("restore: the accounts removed from the current database couldn't be carried over; the backup's own list of removed accounts is used", "err", err)
		return nil
	}
	if info.RemovedAgain, info.NoAdmin, err = storage.CarryRemovedAccounts(context.Background(), staged, list); err != nil {
		return fmt.Errorf("couldn't carry over the removed accounts: %w", err)
	}
	if len(info.RemovedAgain) > 0 {
		log.Warn("restore: accounts an admin had removed were deleted from the backup's users", "users", strings.Join(info.RemovedAgain, ", "))
	}
	if info.NoAdmin {
		log.Warn("restore: that left no enabled admin, so a new admin account is made at this start")
	}
	return nil
}

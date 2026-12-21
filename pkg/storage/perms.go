package storage

import (
	"errors"
	"os"
)

// ownerOnly makes sure the SQLite file at path exists and is readable by its owner only,
// along with the -wal and -shm files beside it. A new file is created 0600 first, whatever the
// process umask is, and SQLite gives its -wal and -shm the mode of the database file; files an
// older version made with the umask's mode (0644) are tightened. Failures are ignored: SQLite
// reports a file it can't use itself, and a file system with no modes has nothing to set.
func ownerOnly(path string) {
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
		f.Close()
	} else if !errors.Is(err, os.ErrExist) {
		return
	}
	tighten(path)
}

// tighten sets the mode of path and its -wal and -shm files to 0600 where they exist.
func tighten(path string) {
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if info, err := os.Stat(p); err == nil && info.Mode().Perm() != 0o600 {
			_ = os.Chmod(p, 0o600)
		}
	}
}

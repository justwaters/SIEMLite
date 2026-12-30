package storage

import (
	"errors"
	"os"
	"path/filepath"
)

// ownerOnly makes sure the SQLite file at path exists and is readable by its owner only,
// along with the -wal and -shm files beside it. A new file is created 0600 first, whatever the
// process umask is, and SQLite gives its -wal and -shm the mode of the database file; files an
// older version made with the umask's mode (0644) are tightened. Failures are ignored: SQLite
// reports a file it can't use itself, and a file system with no modes has nothing to set.
func ownerOnly(path string) {
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
		ownAsFolder(f, path)
		f.Close()
	} else if !errors.Is(err, os.ErrExist) {
		return
	}
	tighten(path)
}

// ownAsFolder gives a file or folder this process just made the owner of the folder it is in, when
// running as root: a command run with sudo that makes the database or a new day's file would
// otherwise leave one that the service's user can't open. (SQLite gives its -wal and -shm files the
// database file's owner itself.) f is the open file, and still has to belong to this process's user:
// the service's user can write to the folder, so it could swap something else in at path, or change
// what a new folder's name leads to before it is opened.
func ownAsFolder(f *os.File, path string) {
	if geteuid() != 0 || !madeByUs(f) {
		return
	}
	if uid, gid, ok := folderOwner(filepath.Dir(path)); ok {
		_ = chown(f, uid, gid)
	}
}

// What ownAsFolder uses, replaced by tests (which don't run as root).
var (
	geteuid = os.Geteuid
	chown   = (*os.File).Chown
)

// makeFolder makes a folder only its owner can use, if it isn't there.
func makeFolder(path string) error {
	if err := os.Mkdir(path, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil // (if it isn't a folder, reading it says so)
		}
		return os.MkdirAll(path, 0o700)
	}
	if f, err := openFolder(path); err == nil {
		ownAsFolder(f, path)
		f.Close()
	}
	return nil
}

// tighten sets the mode of path and its -wal and -shm files to 0600 where they exist.
func tighten(path string) {
	if geteuid() == 0 {
		// As root, a folder another user can write to (or change the way to) could have a link to any
		// file swapped in. Leave those to the service, which runs as that user and does this itself.
		// (Opening the file to check it first would be no better: closing it again drops SQLite's
		// locks on it.)
		if !onlyRootWrites(filepath.Dir(path)) {
			return
		}
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if info, err := os.Stat(p); err == nil && info.Mode().Perm() != 0o600 {
			_ = os.Chmod(p, 0o600)
		}
	}
}

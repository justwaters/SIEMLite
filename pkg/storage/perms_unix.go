//go:build unix

package storage

import (
	"os"
	"path/filepath"
	"syscall"
)

// folderOwner is the user and group a folder belongs to.
func folderOwner(dir string) (uid, gid int, ok bool) {
	info, err := os.Stat(dir)
	if err != nil {
		return 0, 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

// openFolder opens a folder, but not a link to one, nor anything else (a file, a pipe).
func openFolder(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
}

// madeByUs reports whether an open file or folder belongs to the user this process runs as.
func madeByUs(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

// onlyRootWrites reports whether nobody but root can change what dir, or any folder on the way to
// it, holds: each is a real folder of root's that others can't write to. On the way there it may be one they can only add to (/tmp).
func onlyRootWrites(dir string) bool {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	for holds := true; ; holds = false { // the first is the one that holds the files
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			return false
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm()&0o022 != 0 && (holds || info.Mode()&os.ModeSticky == 0) {
			return false
		}
		up := filepath.Dir(dir)
		if up == dir {
			return true
		}
		dir = up
	}
}

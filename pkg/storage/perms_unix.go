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

// ownedByFolder reports whether path is a regular file, not a link, with the owner of its folder.
func ownedByFolder(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	uid, _, found := folderOwner(filepath.Dir(path))
	return ok && found && int(st.Uid) == uid
}

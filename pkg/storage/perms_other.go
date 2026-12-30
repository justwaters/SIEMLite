//go:build !unix

package storage

import "os"

// folderOwner has no answer here: files don't have a Unix owner.
func folderOwner(string) (uid, gid int, ok bool) { return 0, 0, false }

func openFolder(path string) (*os.File, error) { return os.Open(path) }

func madeByUs(*os.File) bool { return false }

func onlyRootWrites(string) bool { return true }

//go:build unix

package store

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// fileOwner returns the numeric owner and group of the file described by info.
func fileOwner(info os.FileInfo) (uid, gid int, ok bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(stat.Uid), int(stat.Gid), true
}

// copyOwner gives the file at to the owner and group of the file at from. It
// fails rather than leaving the owner unchanged when the owner cannot be read,
// because callers use it to keep a root-owned replacement from taking over.
func copyOwner(from, to string) error {
	info, err := os.Stat(from)
	if err != nil {
		return err
	}
	uid, gid, ok := fileOwner(info)
	if !ok {
		return fmt.Errorf("read owner of %s", from)
	}
	return os.Chown(to, uid, gid)
}

// matchOwner gives the open file the owner and group of the file at from. It
// changes nothing when they already match, when no file exists at from, as on
// the first start of a new installation, or when from belongs to root, which
// does not tell which account the service uses. The change applies to the open
// file, and only to a regular file without other hard links, so it cannot affect
// any other file.
func matchOwner(file *os.File, from string) error {
	source, err := os.Stat(from)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	target, err := file.Stat()
	if err != nil {
		return err
	}
	uid, gid, ok := fileOwner(source)
	stat, targetOK := target.Sys().(*syscall.Stat_t)
	if !ok || !targetOK {
		return fmt.Errorf("read owner of %s", from)
	}
	if uid == 0 || (int(stat.Uid) == uid && int(stat.Gid) == gid) {
		return nil
	}
	if !target.Mode().IsRegular() || stat.Nlink != 1 {
		return fmt.Errorf("%s is not a regular file with a single link", file.Name())
	}
	return file.Chown(uid, gid)
}

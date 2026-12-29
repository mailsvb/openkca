//go:build unix

package auth

import (
	"os"
	"path/filepath"
	"syscall"
)

// ownAsFolder gives path, made by root, the owner of the folder it is in.
func ownAsFolder(path string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	fi, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 && st.Gid == 0 {
		return nil
	}
	return os.Chown(path, int(st.Uid), int(st.Gid))
}

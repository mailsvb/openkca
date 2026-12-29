package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// errNoReplace means that a file cannot be replaced by a new one: its
// folder is not writable, its owner cannot be kept, or it is a mount of its
// own (a single file mounted into a container).
var errNoReplace = errors.New("the file cannot be replaced")

// WriteFile writes the configuration file at file so that a failure (a full
// disk, a crash) never leaves a part of it: the text goes to a new file
// next to it, which then takes its place. Where that is not possible the
// file is written in place, and gets its old content back when that fails.
// The file keeps its owner and mode; a new file, and one that is private
// because it holds a secret, is readable by its owner only (except on
// Windows, where the folder's ACLs count). Its mode is set before the text
// is in it.
func WriteFile(file string, data []byte, private bool) error {
	// A link stays: the file it names is written.
	if target, err := filepath.EvalSymlinks(file); err == nil {
		file = target
	}
	fi, err := os.Stat(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	mode := os.FileMode(0o600)
	if err == nil {
		mode = fi.Mode().Perm()
		if private && runtime.GOOS != "windows" && mode&0o077 != 0 {
			mode = 0o600
		}
	} else {
		fi = nil
	}
	err = replaceFile(file, data, mode, fi)
	if fi != nil && errors.Is(err, errNoReplace) {
		return overwriteFile(file, data, mode)
	}
	return err
}

// replaceFile writes data to a new file and renames it to file. old is the
// file there now, nil for none; its owner is kept.
func replaceFile(file string, data []byte, mode os.FileMode, old os.FileInfo) (err error) {
	dir := filepath.Dir(file)
	tmp, err := os.CreateTemp(dir, ".openkca-config-*") // mode 0600
	if err != nil {
		return fmt.Errorf("%w: %w", errNoReplace, err)
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if old != nil {
		if err := keepOwner(tmp, old); err != nil {
			return fmt.Errorf("%w: %w", errNoReplace, err)
		}
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(mode); err != nil {
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), file); err != nil {
		return fmt.Errorf("%w: %w", errNoReplace, err)
	}
	// The new name is on disk once the folder is; not every system can
	// sync one.
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// overwriteFile writes data over file without emptying it first, and puts
// its old content back when that fails.
func overwriteFile(file string, data []byte, mode os.FileMode) error {
	old, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && runtime.GOOS != "windows" && fi.Mode().Perm() != mode {
		if err := f.Chmod(mode); err != nil {
			return err
		}
	}
	put := func(b []byte) error {
		if _, err := f.WriteAt(b, 0); err != nil {
			return err
		}
		if err := f.Truncate(int64(len(b))); err != nil {
			return err
		}
		return f.Sync()
	}
	if err := put(data); err != nil {
		if rerr := put(old); rerr != nil {
			return errors.Join(err, fmt.Errorf("restoring %s: %w", file, rerr))
		}
		return err
	}
	return nil
}

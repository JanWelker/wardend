//go:build unix

package server

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

type fileLock interface{ Close() error }

// lockDataDir takes an exclusive, non-blocking flock on dir/name. held is
// false when another process (or another open of the file) holds it. The
// lock ends when the file is closed or the process exits.
func lockDataDir(dir, name string) (f fileLock, held bool, err error) {
	fh, err := os.OpenFile(filepath.Join(dir, name), os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // G304: the data directory and a fixed name
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(fh.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // G115: a file descriptor fits an int
		fh.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return fh, true, nil
}

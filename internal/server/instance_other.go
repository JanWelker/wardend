//go:build !unix

package server

type fileLock interface{ Close() error }

type noLock struct{}

func (noLock) Close() error { return nil }

// lockDataDir does not check on systems without flock.
func lockDataDir(string, string) (fileLock, bool, error) { return noLock{}, true, nil }

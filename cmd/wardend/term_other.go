//go:build !linux

package main

import "os"

// Released binaries and images are Linux only. Elsewhere `wardend hash`
// reads stdin as a pipe; typed input is echoed.
func isTerminal(*os.File) bool { return false }

func readHidden(f *os.File) (string, error) { return readLine(f) }

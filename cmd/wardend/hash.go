package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/JanWelker/wardend/internal/crypto"
)

const (
	minAdminPassword = 12   // characters, not bytes
	maxAdminPassword = 1024 // bytes; Argon2id takes any length, this only bounds the read
)

const hashUsage = "usage: wardend hash   (type the admin password twice, it is not shown)\n" +
	"       echo '<admin password, 12+ characters, spaces allowed>' | wardend hash"

// hashCommand prints the Argon2id PHC string for WARDEND_ADMIN_TOKEN. From a
// terminal it asks twice without echoing; from a pipe it reads the first
// line whole, so a passphrase with spaces works in scripts
// (`echo '...' | wardend hash`, as documented).
func hashCommand(stdin *os.File, out, errw io.Writer) int {
	var (
		pw  string
		err error
	)
	if isTerminal(stdin) {
		pw, err = promptTwice(stdin, errw)
	} else {
		pw, err = readLine(stdin)
	}
	if err == nil {
		err = checkAdminPassword(pw)
	}
	if err != nil {
		fmt.Fprintln(errw, "wardend hash:", err)
		_, _ = io.WriteString(errw, hashUsage+"\n")
		return 2
	}
	fmt.Fprintln(out, crypto.HashArgon2idPHC(pw))
	return 0
}

func promptTwice(stdin *os.File, errw io.Writer) (string, error) {
	fmt.Fprint(errw, "Admin password (12 or more characters, not shown): ")
	a, err := readHidden(stdin)
	fmt.Fprintln(errw)
	if err != nil {
		return "", err
	}
	fmt.Fprint(errw, "Repeat: ")
	b, err := readHidden(stdin)
	fmt.Fprintln(errw)
	if err != nil {
		return "", err
	}
	if a != b {
		return "", errors.New("the two entries differ")
	}
	return a, nil
}

// readLine returns the first line of r without its line ending; every other
// character, spaces included, is part of the password.
func readLine(r io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(r, maxAdminPassword+2)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("reading stdin: %w", err)
	}
	if !strings.HasSuffix(line, "\n") && len(line) > maxAdminPassword {
		return "", fmt.Errorf("the password is longer than %d bytes", maxAdminPassword)
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if line == "" {
		return "", errors.New("no password on stdin")
	}
	return line, nil
}

func checkAdminPassword(pw string) error {
	if !utf8.ValidString(pw) {
		return errors.New("the password is not valid UTF-8")
	}
	if n := utf8.RuneCountInString(pw); n < minAdminPassword {
		return fmt.Errorf("the password has %d characters, at least %d are needed", n, minAdminPassword)
	}
	return nil
}

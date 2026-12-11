package httpx

import "strings"

// logSafeReplacer removes the characters that let a request-supplied value
// forge or split a log line.
var logSafeReplacer = strings.NewReplacer("\r", "", "\n", "")

// LogSafe strips CR and LF from a request-supplied value before it is logged,
// so a client cannot inject extra log lines.
func LogSafe(s string) string { return logSafeReplacer.Replace(s) }

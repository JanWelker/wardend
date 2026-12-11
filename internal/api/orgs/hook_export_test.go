package orgs

import "testing"

// SetBeforeMemberWrite installs f as the hook that runs immediately before a
// handler writes a membership it decided on earlier in the request, until
// the test ends. Tests in this package must not run in parallel with it.
func SetBeforeMemberWrite(t testing.TB, f func(point, memberID string)) {
	t.Helper()
	beforeMemberWrite.Store(&f)
	t.Cleanup(func() { beforeMemberWrite.Store(nil) })
}

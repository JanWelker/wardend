package orgs

import "testing"

// SetAfterOrgFilesMarked installs f, until the test ends, to run in the
// organization delete transaction after the attachment directories were
// marked; an error fails the deletion.
func SetAfterOrgFilesMarked(t testing.TB, f func() error) {
	t.Helper()
	afterOrgFilesMarked.Store(&f)
	t.Cleanup(func() { afterOrgFilesMarked.Store(nil) })
}

// SetBeforePolicySave installs f, until the test ends, to run in the policy
// save transaction before the policy is written; an error fails the save.
func SetBeforePolicySave(t testing.TB, f func() error) {
	t.Helper()
	beforePolicySave.Store(&f)
	t.Cleanup(func() { beforePolicySave.Store(nil) })
}

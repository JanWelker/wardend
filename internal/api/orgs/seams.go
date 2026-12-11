package orgs

import "sync/atomic"

// Test seams (set through removal_export_test.go; atomic because requests
// run on their own goroutines).
var (
	// afterOrgFilesMarked runs in the organization delete transaction after
	// the attachment directories were marked for removal and may fail it.
	afterOrgFilesMarked atomic.Pointer[func() error]
	// beforePolicySave runs in the policy save transaction before the
	// policy is written and may fail it.
	beforePolicySave atomic.Pointer[func() error]
)

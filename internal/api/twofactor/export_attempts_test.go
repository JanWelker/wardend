package twofactor

// SetCompareHook runs f right before every second factor of a login is
// compared, until restore is called. Production code has no way to set it.
func SetCompareHook(f func()) (restore func()) {
	compareHook.Store(&f)
	return func() { compareHook.Store(nil) }
}

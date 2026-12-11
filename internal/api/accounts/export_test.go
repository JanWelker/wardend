package accounts

// SetBeforeUserRowDelete installs f (nil removes it) to run in the delete
// transaction right before the user row is deleted; an error fails it.
func SetBeforeUserRowDelete(f func() error) {
	if f == nil {
		beforeUserRowDelete.Store(nil)
		return
	}
	beforeUserRowDelete.Store(&f)
}

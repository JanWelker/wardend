package admin

// SetVerifyForTest swaps the PHC verifier and returns a restore function.
func SetVerifyForTest(f func(phc, token string) (bool, error)) func() {
	old := verifyPHC
	verifyPHC = f
	return func() { verifyPHC = old }
}

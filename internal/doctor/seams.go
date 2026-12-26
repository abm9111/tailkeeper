package doctor

import "context"

// SetTouchIDSupported tells doctor whether the Touch ID helper can run on this system and
// returns the function that puts the old answer back. It is a seam for the end-to-end test in
// cmd/tailkeeper, which runs the whole ceremony against the fake helper on every system, and
// for nothing else: without it the answer is platform.TouchID, a constant.
func SetTouchIDSupported(supported bool) (restore func()) {
	was := touchIDSupported
	touchIDSupported = supported
	return func() { touchIDSupported = was }
}

// SetBundleCheck replaces the check of the helper bundle on disk and returns the function that
// puts the old check back. It is a seam for the end-to-end test in cmd/tailkeeper, so that its
// doctor run needs no code-signing tool, and for nothing else.
func SetBundleCheck(check func(ctx context.Context, path, teamID string) error) (restore func()) {
	was := bundleCheck
	bundleCheck = check
	return func() { bundleCheck = was }
}

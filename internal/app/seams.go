package app

import "context"

// SetTouchIDSupported tells this process whether the Touch ID helper can run on this system
// and returns the function that puts the old answer back. It is a seam for the end-to-end test
// in cmd/tailkeeper, which runs the whole ceremony against the fake helper on every system,
// and for nothing else: without it the answer is platform.TouchID, a constant.
func SetTouchIDSupported(supported bool) (restore func()) {
	was := touchIDSupported
	touchIDSupported = supported
	return func() { touchIDSupported = was }
}

// SetTeamIDReader replaces the reader of the Team ID a helper bundle was signed with and
// returns the function that puts the old reader back. It is a seam for the end-to-end test in
// cmd/tailkeeper, so that its setup needs no code-signing tool, and for nothing else.
func SetTeamIDReader(read func(ctx context.Context, path string) (string, error)) (restore func()) {
	was := teamIDOf
	teamIDOf = read
	return func() { teamIDOf = was }
}

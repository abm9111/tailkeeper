// Command helperprobe sleeps long enough for the darwin helper-check tests to
// sign it ad-hoc, start it and verify it by pid. It lives under testdata, so
// go vet ./... and the build ignore it; the tests build it by path.
package main

import "time"

func main() {
	time.Sleep(30 * time.Second)
}

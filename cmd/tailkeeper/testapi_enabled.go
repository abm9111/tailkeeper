//go:build testapi

package main

import "os"

// testAPIBaseURL is read only by a binary built with -tags testapi. The release
// binary has no way to point its API client at another host, because a redirected
// write client would carry a write secret elsewhere.
func testAPIBaseURL() string { return os.Getenv("TAILKEEPER_TEST_API_BASE_URL") }

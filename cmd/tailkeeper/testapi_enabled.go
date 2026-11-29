//go:build testapi

package main

import "os"

// testAPIVariable is the one variable a test build honours. The release build's
// copy is empty, so no release binary carries the name or code that reads it.
const testAPIVariable = "TAILKEEPER_TEST_API_BASE_URL"

// testAPIBaseURL is read only by a binary built with -tags testapi. The release
// binary has no way to point its API client at another host, because a redirected
// write client would carry a write secret elsewhere.
func testAPIBaseURL() string { return os.Getenv(testAPIVariable) }

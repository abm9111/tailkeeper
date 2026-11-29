//go:build testapi

package main

import "os"

// testEnvVariables are the environment variables a binary built with -tags testapi
// honours: the one that names another API host. The release build's list is empty,
// so no release binary carries a name or the code that reads one.
var testEnvVariables = []string{"TAILKEEPER_TEST_API_BASE_URL"}

// testAPIBaseURL is read only by a binary built with -tags testapi. The release
// binary has no way to point its API client at another host, because a redirected
// write client would carry a write secret elsewhere.
func testAPIBaseURL() string { return os.Getenv(testEnvVariables[0]) }

//go:build !testapi

package main

// testEnvVariables is empty in every binary a release builds: the API base URL is
// fixed, and no release binary carries the name of a TAILKEEPER_TEST_* variable or
// the code that reads one.
var testEnvVariables []string

// testAPIBaseURL is empty in every binary a release builds: the API base URL is
// fixed. Only a binary built with -tags testapi, for the executor's end-to-end
// test, can name another host.
func testAPIBaseURL() string { return "" }

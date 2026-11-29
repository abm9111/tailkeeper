//go:build !testapi

package main

// testAPIVariable is empty in every binary a release builds: the API base URL is
// fixed, and no release binary carries the name of the variable a test build
// honours.
const testAPIVariable = ""

// testAPIBaseURL is empty in every binary a release builds: the API base URL is
// fixed. Only a binary built with -tags testapi, for the executor's end-to-end
// test, can name another host.
func testAPIBaseURL() string { return "" }

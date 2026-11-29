//go:build !testapi

package main

// testAPIBaseURL is empty in every binary a release builds: the API base URL is
// fixed. Only a binary built with -tags testapi, for the executor's end-to-end
// test, can name another host.
func testAPIBaseURL() string { return "" }

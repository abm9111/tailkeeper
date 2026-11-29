package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/abm9111/tailkeeper/internal/api/apitest"
)

// A release binary is built without the testapi tag: it neither carries the test
// API variable's name nor sends a request to a host that variable names. Only the
// executor's end-to-end test builds a tagged binary.
func TestReleaseBinaryIgnoresTheTestAPIBaseURL(t *testing.T) {
	if len(testEnvVariables) != 0 {
		t.Fatalf("this test must run against the release variant, whose list of honoured TAILKEEPER_TEST_* variables is empty; it is %v", testEnvVariables)
	}
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"TAILKEEPER_TEST_API_BASE_URL", "TAILKEEPER_TEST_"} {
		if bytes.Contains(data, []byte(name)) {
			t.Fatalf("the release binary carries %s", name)
		}
	}
	f := apitest.New(t)
	env := isolated(t)
	writeConfig(t, env, `{"contexts": {"e2e": {"tailnetId": "T1234CNTRL", "credentials": {"read": {"provider": "env"}}}}}`)
	env = append(env,
		"TAILKEEPER_READ_CLIENT_ID="+apitest.ClientID,
		"TAILKEEPER_READ_CLIENT_SECRET="+apitest.ClientSecret,
		"TAILKEEPER_TEST_API_BASE_URL="+f.URL(),
		"HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "devices", "list")
	cmd.Env = env
	// The request goes to the real API host through a proxy nothing listens on, so
	// it fails; what matters is that it never reached the host the variable named.
	_ = cmd.Run()
	if n := len(f.Requests()); n != 0 {
		t.Errorf("the release binary sent %d requests to the host TAILKEEPER_TEST_API_BASE_URL named", n)
	}
}

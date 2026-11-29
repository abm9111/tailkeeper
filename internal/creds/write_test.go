package creds

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// The write credential comes from the write variables only. A read credential or a
// developer shell's Tailscale token must never be taken for one: the classes are
// separated so a routine-write secret can be revoked on its own.
func TestResolveWriteIgnoresReadAndTSVariables(t *testing.T) {
	_, err := ResolveWrite(context.Background(), config.Provider{Provider: "exec"}, sys(map[string]string{
		EnvClientID: "read-client", EnvClientSecret: "read-secret", EnvAPIKey: "read-key",
		"TS_API_KEY": "user-token", "TAILSCALE_API_KEY": "user-token",
		"TS_CLIENT_SECRET": "user-secret", "TAILSCALE_OAUTH_CLIENT_SECRET": "user-secret",
	}, nil))
	if code(err) != tkerr.CredentialUnavailable {
		t.Fatalf("ResolveWrite took a read or Tailscale variable: err = %v", err)
	}
	w, err := ResolveWrite(context.Background(), config.Provider{Provider: "exec"}, sys(map[string]string{
		EnvWriteClientID: "test-write-client", EnvWriteClientSecret: "test-write-secret",
		EnvClientID: "read-client", EnvClientSecret: "read-secret", "TS_API_KEY": "user-token",
	}, nil))
	if err != nil || w.Kind != KindOAuth || w.ClientID != "test-write-client" ||
		w.ClientSecret.Reveal() != "test-write-secret" || w.Provider != "exec" {
		t.Fatalf("ResolveWrite = %+v, %v", w, err)
	}
}

// No verb, on the credential or on anything holding it, prints the secret.
func TestResolveWriteNeverPrintsSecret(t *testing.T) {
	const secret = "test-write-secret-value"
	w, err := ResolveWrite(context.Background(), config.Provider{Provider: "exec"}, sys(map[string]string{
		EnvWriteClientID: "test-write-client", EnvWriteClientSecret: secret,
	}, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{w.String(), fmt.Sprint(w), fmt.Sprintf("%v", w), fmt.Sprintf("%+v", w), fmt.Sprintf("%#v", w)} {
		if strings.Contains(s, secret) {
			t.Errorf("%q leaked the secret", s)
		}
	}
}

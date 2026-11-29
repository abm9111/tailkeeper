package creds

import (
	"context"
	"errors"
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

// The read class, the user's own Tailscale token and the variables a developer
// shell exports are never read for a write credential. The test records every name
// the resolver asks for, so a future fallback cannot read one quietly.
func TestResolveWriteReadsOnlyTheWriteVariables(t *testing.T) {
	var asked []string
	_, err := ResolveWrite(context.Background(), config.Provider{Provider: "exec"}, System{
		Getenv: func(name string) string {
			asked = append(asked, name)
			return ""
		},
		ReadSecretFile: func(string) ([]byte, error) { return nil, errors.New("no file") },
	})
	if code(err) != tkerr.CredentialUnavailable {
		t.Fatalf("ResolveWrite = %v, want credential_unavailable", err)
	}
	for _, name := range asked {
		if strings.HasPrefix(name, "TS_") || strings.HasPrefix(name, "TAILSCALE_") || strings.HasPrefix(name, "TAILKEEPER_READ_") || name == EnvClientID || name == EnvClientSecret || name == EnvAPIKey {
			t.Errorf("ResolveWrite read %s", name)
		}
	}
	for _, provider := range []string{"env", "file"} {
		read := false
		_, err := ResolveWrite(context.Background(), config.Provider{Provider: provider}, System{
			Getenv: func(string) string { read = true; return "value" },
		})
		e, ok := tkerr.As(err)
		if !ok || e.Code != tkerr.ConfigInvalid {
			t.Errorf("%s provider: err = %v, want config_invalid", provider, err)
		} else if !strings.Contains(e.Message, "before any variable or file is read") {
			t.Errorf("%s provider: message %q does not say the provider is refused before the read", provider, e.Message)
		}
		if read {
			t.Errorf("%s provider: ResolveWrite read an environment variable", provider)
		}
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

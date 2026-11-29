package creds

import (
	"context"
	"fmt"

	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/sanitize"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// Variable names of the write class (spec §7.3). The write credential is read only
// by the child that performs a plan's steps, from these names and no others.
const (
	EnvWriteClientID     = "TAILKEEPER_WRITE_CLIENT_ID"
	EnvWriteClientSecret = "TAILKEEPER_WRITE_CLIENT_SECRET"
)

// Write is a resolved write credential. It is an OAuth client or a federated
// identity: the write class has no API key. Its String method never prints the
// secret and shows only the start of the client ID.
type Write struct {
	Kind         Kind
	ClientID     string // OAuth client or federated identity ID: not a secret
	ClientSecret Secret // OAuth only
	// IDToken is set for a federated credential only: it is nil for OAuth, so a
	// caller checks Kind before it calls it.
	IDToken  func(ctx context.Context) (string, error)
	Provider string // exec or oidc
}

func (w Write) String() string {
	switch w.Kind {
	case KindOAuth:
		return fmt.Sprintf("oauth client %s via %s", sanitize.MaskID(w.ClientID), w.Provider)
	case KindFederated:
		return fmt.Sprintf("federated identity %s via %s", sanitize.MaskID(w.ClientID), w.Provider)
	}
	return "no write credential"
}

// ResolveWrite turns a configured write provider into a Write credential. It reads
// TAILKEEPER_WRITE_CLIENT_ID and TAILKEEPER_WRITE_CLIENT_SECRET and nothing else:
// the read variables and TS_*/TAILSCALE_* belong to other classes or to the
// developer's shell, and taking one for a write credential would erase the split
// between the classes. The configuration refuses env and file for this class; the
// same refusal here keeps a direct caller from reaching them.
func ResolveWrite(ctx context.Context, p config.Provider, sys System) (Write, error) {
	switch p.Provider {
	case "exec":
		return fromWriteVars(sys.Getenv, sys.readCredentialFile, "exec")
	case "oidc":
		r := oidc(p, sys)
		return Write{Kind: r.Kind, ClientID: r.ClientID, IDToken: r.IDToken, Provider: "oidc"}, nil
	case "env":
		return Write{}, tkerr.New(tkerr.ConfigInvalid,
			"the write credential's env provider is refused before any variable or file is read: an environment variable puts the write secret in the resident process",
			"configure the write provider as exec (a wrapper injects the secret into the child) or oidc")
	case "file":
		return Write{}, tkerr.New(tkerr.ConfigInvalid,
			"the write credential's file provider is refused before any variable or file is read: a file the resident process reads is not hardened mode",
			"configure the write provider as exec or oidc")
	}
	return Write{}, tkerr.New(tkerr.ConfigInvalid, fmt.Sprintf("unknown provider %q", p.Provider), "")
}

// fromWriteVars reads the two write variables. Unlike the read class there is no
// re-exec dance here: the write credential reaches only the __exec-plan child,
// whose wrapper has already injected it.
func fromWriteVars(get func(string) string, readFile func(string) ([]byte, error), provider string) (Write, error) {
	id, err := value(EnvWriteClientID, get(EnvWriteClientID), readFile)
	if err != nil {
		return Write{}, err
	}
	secret, err := value(EnvWriteClientSecret, get(EnvWriteClientSecret), readFile)
	if err != nil {
		return Write{}, err
	}
	switch {
	case id != "" && secret != "":
		return Write{Kind: KindOAuth, ClientID: id, ClientSecret: NewSecret(secret), Provider: provider}, nil
	case id != "" || secret != "":
		return Write{}, errPartialWriteCredential
	}
	return Write{}, errNoWriteCredential
}

// fromWriteVars' two "not there (yet)" outcomes.
var (
	errNoWriteCredential = tkerr.New(tkerr.CredentialUnavailable,
		"no write credential: set "+EnvWriteClientID+" and "+EnvWriteClientSecret,
		"set "+EnvWriteClientID+" and "+EnvWriteClientSecret+" where the write provider reads them; "+
			"tailkeeper ignores the read variables and TS_*/TAILSCALE_* on purpose")
	errPartialWriteCredential = tkerr.New(tkerr.CredentialUnavailable,
		"only one of "+EnvWriteClientID+" and "+EnvWriteClientSecret+" is set", "set both")
)

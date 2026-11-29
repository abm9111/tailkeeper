// Package signer verifies and makes OpenSSH signatures with ssh-keygen and fixed
// argument lists: tailkeeper implements no cryptography (design §9.4). An
// allowed_signers file decides which keys may sign, and every line must name the
// namespaces its key may sign in, so a key listed for plans cannot sign a policy
// by accident (design §8.2).
package signer

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// NamespacePlan is the signature namespace of a plan approval.
const NamespacePlan = "tailkeeper-plan"

// Signer is one line of allowed_signers: a principal, the namespaces its key may
// sign in, and the key type.
type Signer struct {
	Principal  string
	Namespaces []string
	KeyType    string
	SK         bool
}

// ParseAllowed reads the lines of an allowed_signers file. Every line that names a
// key must carry a namespaces="..." option; a line without one is refused with
// config_unsafe, because a key with no namespace would sign anything.
func ParseAllowed(b []byte) ([]Signer, error) {
	var out []Signer
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		s, err := parseAllowedLine(line, i+1)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func parseAllowedLine(line string, number int) (Signer, error) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return Signer{}, allowedError(number, "has no key", "")
	}
	principal := strings.Split(fields[0], ",")[0]
	namespaces, haveNamespaces := optionNamespaces(fields[1])
	skip := 0
	if strings.Contains(fields[1], "=") {
		skip = 1
	}
	if !haveNamespaces {
		return Signer{}, allowedError(number, "has no namespaces= option", `add namespaces="`+NamespacePlan+`" to the line`)
	}
	rest := fields[1+skip:]
	if len(rest) < 2 {
		return Signer{}, allowedError(number, "has no key", "")
	}
	keyType := rest[0]
	if _, err := base64.StdEncoding.DecodeString(rest[1]); err != nil {
		return Signer{}, allowedError(number, "has a key that is not base64", "copy the public key line ssh-keygen wrote")
	}
	return Signer{Principal: principal, Namespaces: namespaces, KeyType: keyType, SK: strings.HasPrefix(keyType, "sk-")}, nil
}

// optionNamespaces finds the namespaces option in an allowed_signers options field
// and returns its values. The field is a comma-separated list, and the namespaces
// value is itself a comma-separated list inside quotes.
func optionNamespaces(field string) ([]string, bool) {
	for _, option := range splitOptions(field) {
		name, value, ok := strings.Cut(option, "=")
		if !ok || name != "namespaces" {
			continue
		}
		value = strings.Trim(value, `"`)
		var out []string
		for _, namespace := range strings.Split(value, ",") {
			if namespace = strings.TrimSpace(namespace); namespace != "" {
				out = append(out, namespace)
			}
		}
		return out, len(out) > 0
	}
	return nil, false
}

func splitOptions(field string) []string {
	var out []string
	quoted := false
	start := 0
	for i, r := range field {
		switch {
		case r == '"':
			quoted = !quoted
		case r == ',' && !quoted:
			out = append(out, field[start:i])
			start = i + 1
		}
	}
	return append(out, field[start:])
}

func allowedError(number int, problem, hint string) error {
	return tkerr.New(tkerr.ConfigUnsafe, fmt.Sprintf("allowed_signers line %d %s", number, problem), hint)
}

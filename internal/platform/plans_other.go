//go:build !windows

// Package platform says which of tailkeeper's features this build's operating
// system supports. It is a constant, so a caller's check is compiled away.
package platform

// Plans is whether this build supports plans: a sealed plan file in a directory of
// mode 0700 with files of 0600, signed and verified with ssh-keygen. Every platform
// but Windows does.
const Plans = true

// PlansReason is why plans are not supported here; it is empty where they are.
const PlansReason = ""

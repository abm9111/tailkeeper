//go:build windows

// Package platform says which of tailkeeper's features this build's operating
// system supports. Windows gets plans with hardened mode (M6).
package platform

// Plans is whether this build supports plans. Windows reports no POSIX modes, so
// this slice's plan files cannot be made private there, and it has no ssh-keygen.
const Plans = false

// PlansReason is why plans are not supported here, in words a person reads.
const PlansReason = "plans need private files and ssh-keygen, which tailkeeper does not support on Windows in this slice"

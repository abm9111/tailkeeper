//go:build !darwin

package platform

// TouchID is whether this build can run the Touch ID approver's helper. The helper is a
// macOS app, so only macOS can. It is a constant, so a caller's check is compiled away.
const TouchID = false

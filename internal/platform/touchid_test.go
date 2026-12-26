package platform

import (
	"runtime"
	"testing"
)

// The Touch ID helper is a macOS app: TouchID is true on macOS and nowhere else.
func TestTouchIDIsTrueOnlyOnMacOS(t *testing.T) {
	if want := runtime.GOOS == "darwin"; TouchID != want {
		t.Errorf("TouchID = %v on %s, want %v", TouchID, runtime.GOOS, want)
	}
}

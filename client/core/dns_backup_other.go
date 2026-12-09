//go:build !windows

package core

// RecoverStaleDNS is a no-op outside Windows.
func RecoverStaleDNS() {}

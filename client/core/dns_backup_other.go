//go:build !windows

package core

import "errors"

func PendingDNSRecovery() ([]DNSRecoveryNotice, error) { return nil, nil }

func RestorePendingDNS(string) error {
	return errors.New("восстановление DNS доступно только в Windows")
}

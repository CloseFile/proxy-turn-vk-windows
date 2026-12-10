package core

// DNSRecoveryNotice describes the temporary DNS left by a previous session.
type DNSRecoveryNotice struct {
	ID         string `json:"id"`
	Interface  string `json:"interface"`
	CanRestore bool   `json:"canRestore"`
}
